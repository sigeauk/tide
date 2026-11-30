"""Bulk edit for Rule Health: validate, sync, enable, disable, move or delete many rules at once.

The page keeps the selection in the browser as a list of ``{rule_id, siem_id, space}``. "Select all"
asks ``/ids`` for every rule matching the current filters (not just the loaded page). A confirm dialog
re-checks the selection on the server, and ``/start`` runs it as a background job whose progress the
dialog polls.

Move has no eligibility restriction -- any selected rule can go to any linked destination. The
browser greys buttons out only for "select at least one rule."
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import time
from html import escape
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

from app.api.deps import ActiveClient, DbDep, RequireUser
from app.models.rules import RuleFilters
from app.services.database import validation_key
from app.log import rule_label, client_label

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/rules/bulk-edit", tags=["bulk-edit"])

ACTIONS = {
    "validate": "Validate",
    "sync": "Sync",
    "enable": "Enable",
    "disable": "Disable",
    "move": "Move",
    "delete": "Delete",
    # TIDE's own fixes (Rule Monitoring, #81): only the selected rules they apply to run.
    "own_rule_id": "Give own rule ids to",
    "finish": "Finish in TIDE for",
    "trim_name": "Remove the spaces from",   # names with spaces around them (Rule Monitoring, #113)
    # A GitLab issue for each rule (#106), as its window's Raise issue does.
    "raise_issue": "Raise issues for",
    # Rule tuning, as the rule window's Record outcome… and Mark as tuned… (rule_tuning); Rule Tuning's write.
    "record_outcome": "Record outcome for",
    "mark_tuned": "Mark as tuned",
}
TUNING_ACTIONS = {"record_outcome", "mark_tuned"}
# Which group's Write each action needs (#133; AuthMiddleware leaves bulk edit to these): raising issues
# is tuning, as recording outcomes is; every other action changes the rules.
NO_ACCESS = {"tuning": "Raising issues, recording outcomes and marking rules as tuned need write access to Rule Tuning.",
             "rules": "Changing rules needs write access to Detection rules."}


def needs(action: str) -> str:
    return "tuning" if action in TUNING_ACTIONS or action == "raise_issue" else "rules"


def refusal(user, action: str) -> str:
    """Why ``user`` may not run ``action``, or "" when they may."""
    group = needs(action)
    return NO_ACCESS[group] if user and not user.can_write(group) else ""
MAX_ITEMS = 2000
MAX_ISSUES = 50          # issues one Raise issue run may raise, so a Select all can't flood a project
MAX_TUNING = 500         # rules one Record outcome or Mark as tuned run may change
# A synced rule Kibana no longer has: marked deprecated, and listed when the run ends.
NOT_IN_ELASTIC = "Not in Elastic: marked deprecated."

# One job per client, in memory. A job starts on a click and ends on its own.
_EDIT_JOBS: Dict[str, Dict[str, Any]] = {}


def _render(request: Request, template: str, ctx: Dict[str, Any]) -> HTMLResponse:
    return request.app.state.templates.TemplateResponse(request, template, ctx)


def _parse_items(raw: str) -> List[Dict[str, str]]:
    """Selection from the browser: a JSON list of {rule_id, siem_id, space}, de-duplicated."""
    try:
        data = json.loads(raw or "[]")
    except Exception:
        return []
    items, seen = [], set()
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict) or not entry.get("rule_id"):
            continue
        item = {
            "rule_id": str(entry["rule_id"]),
            "siem_id": str(entry.get("siem_id") or ""),
            "space": str(entry.get("space") or "default"),
        }
        key = (item["rule_id"], item["siem_id"], item["space"])
        if key not in seen:
            seen.add(key)
            items.append(item)
    return items


# Actions that change the rule in Kibana: a Wazuh rule is read from Wazuh and changed there.
KIBANA_WRITES = {"enable", "disable", "move", "delete", "trim_name"}
ALL_WAZUH = "These are Wazuh rules: TIDE reads them from Wazuh, so change them there."


def _without_wazuh(db, action: str, items: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """``items`` less the Wazuh rules, for an action that changes rules in Kibana; all of them otherwise."""
    if action not in KIBANA_WRITES:
        return items
    from app.services.siem_kinds import is_wazuh
    kinds = {sid: is_wazuh(db.get_siem_inventory_item(sid)) for sid in {i["siem_id"] for i in items if i["siem_id"]}}
    return [i for i in items if not kinds.get(i["siem_id"])]


def _eligibility(action: str, count: int) -> Optional[str]:
    """Why ``action`` cannot run on this many selected rules; None when it can.

    Move has no state to check any more -- any selected rule can go to any linked destination."""
    if not count:
        return "Select at least one rule."
    return None


_NONE_ELIGIBLE = {
    "own_rule_id": "None of these rules is a custom rule using one of Elastic's rule ids, so none needs a rule id "
                   "of its own.",
    "finish": "None of these rules has a change left to finish in TIDE.",
    "trim_name": "None of these rules has spaces around its name.",
    "raise_issue": "Every one of these rules already has an open GitLab issue raised for it.",
    "mark_tuned": "None of these rules is marked for tuning.",
}


def _applicable(db, action: str, client_id: str, items: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Of ``items``, the rules TIDE's own fix ``action`` applies to: own_rule_id, a custom rule (not
    deprecated) under one of Elastic's rule ids with no such change already pending; finish, a rule
    with a change Kibana made but TIDE couldn't record (pending_actions); raise_issue, a rule with no
    open issue raised for it (gitlab_issues). Other actions: all of them."""
    if action not in _NONE_ELIGIBLE:
        return items
    if action == "mark_tuned":
        from app.services import rule_tuning
        with db.get_connection() as conn:
            marked = rule_tuning.open_marks(conn, [(i["rule_id"], i["siem_id"], i["space"]) for i in items])
        return [i for i in items if (i["rule_id"], i["siem_id"], i["space"]) in marked]
    if action == "raise_issue":
        from app.services import gitlab_issues
        with db.get_connection() as conn:
            raised = {tuple(k) for i in gitlab_issues.every(conn) if i["state"] == "opened" for k in i["rules"]}
        return [i for i in items if (i["rule_id"], i["siem_id"], i["space"]) not in raised]
    if action == "trim_name":
        from app.services import rule_origins
        out = []
        for item in items:
            rule = db.get_rule_by_id(item["rule_id"], item["space"], siem_id=item["siem_id"] or None, client_id=client_id)
            if (rule and not rule.deprecated and not rule_origins.is_prebuilt(rule.raw_data or {})
                    and rule.name != rule.name.strip() and rule.name.strip()):
                out.append(item)
        return out
    from app.services import pending_actions, rule_origins
    out = []
    for item in items:
        key = (item["rule_id"], item["siem_id"], item["space"])
        pending = pending_actions.for_rule(client_id, key)
        if action == "finish":
            if pending:
                out.append(item)
            continue
        if any(e["kind"] == "own_rule_id" and not e.get("copy_id") for e in pending):
            continue
        rule = db.get_rule_by_id(item["rule_id"], item["space"], siem_id=item["siem_id"] or None, client_id=client_id)
        if not rule or rule.deprecated or rule_origins.is_prebuilt(rule.raw_data or {}):
            continue
        with db.get_connection() as conn:
            if rule_origins.elastic_id_held(conn, rule.raw_data or {}, rule.rule_id):
                out.append(item)
    return out


@router.get("/ids")
def matching_rule_ids(
    db: DbDep,
    user: RequireUser,
    client_id: ActiveClient,
    search: Optional[str] = Query(None),
    space: Optional[str] = Query(None),
    enabled: Optional[str] = Query(None),
    state: List[str] = Query([]),
    linked_to: Optional[str] = Query(None),
    upstream: List[str] = Query([]),
    rule_type: List[str] = Query([]),
    language: List[str] = Query([]),
    min_score: Optional[str] = Query(None),
    max_score: Optional[str] = Query(None),
    validation: List[str] = Query([]),
    tuning: List[str] = Query([]),
    validated_from: Optional[str] = Query(None),
    validated_to: Optional[str] = Query(None),
    updated_from: Optional[str] = Query(None),
    updated_to: Optional[str] = Query(None),
):
    """Every rule matching the Rule Health filters (all pages), as selection items."""
    from app.api.rules import _get_filtered_deduped_rules, _parse_date_bound

    def _int(v):
        return int(v) if v and v.strip().lstrip("-").isdigit() else None

    filters = RuleFilters(
        search=search or None,
        space=space or None,
        enabled=None if not enabled else enabled.lower() == "true",
        state=[s for s in state if s],
        linked_to=linked_to or None,
        upstream=[u for u in upstream if u],
        rule_type=[t for t in rule_type if t],
        language=[l for l in language if l],
        min_score=_int(min_score),
        max_score=_int(max_score),
        validation=[v for v in validation if v],
        tuning=[t for t in tuning if t],
        validated_from=_parse_date_bound(validated_from, end_of_day=False),
        validated_to=_parse_date_bound(validated_to, end_of_day=True),
        updated_from=_parse_date_bound(updated_from, end_of_day=False),
        updated_to=_parse_date_bound(updated_to, end_of_day=True),
    )
    rules = _get_filtered_deduped_rules(db, filters, client_id)
    return JSONResponse([
        {
            "rule_id": r.rule_id,
            "siem_id": r.siem_id or "",
            "space": r.space or "default",
        }
        for r in rules
    ])


@router.post("/dialog", response_class=HTMLResponse)
def bulk_edit_dialog(
    request: Request,
    db: DbDep,
    user: RequireUser,
    client_id: ActiveClient,
    action: str = Form(...),
    items: str = Form("[]"),
):
    """Confirm dialog for ``action`` on the posted selection, with the options that action needs."""
    if action not in ACTIONS:
        return HTMLResponse('<div class="toast toast-danger">Unknown bulk action.</div>', status_code=400)
    job = _EDIT_JOBS.get(client_id)
    if job and job["state"] == "running":
        return _render(request, "components/bulk_edit_dialog.html", {"job": job})
    parsed = _parse_items(items)
    ctx: Dict[str, Any] = {"action": action, "label": ACTIONS[action], "total": len(parsed), "skipped": 0}
    if refusal(user, action):
        ctx["error"] = refusal(user, action)
    elif len(parsed) > MAX_ITEMS or (action in TUNING_ACTIONS and len(parsed) > MAX_TUNING):
        most = MAX_TUNING if action in TUNING_ACTIONS else MAX_ITEMS
        ctx["error"] = f"That is {len(parsed)} rules. {ACTIONS[action]} handles up to {most} at a time; narrow the filters first."
    else:
        ctx["error"] = _eligibility(action, len(parsed))
        if not ctx["error"] and action in KIBANA_WRITES:
            kept = _without_wazuh(db, action, parsed)
            ctx.update(total=len(kept), wazuh_skipped=len(parsed) - len(kept))
            parsed = kept
            if not kept:
                ctx["error"] = ALL_WAZUH
        if not ctx["error"] and action in _NONE_ELIGIBLE:
            applicable = _applicable(db, action, client_id, parsed)
            ctx.update(total=len(applicable), skipped=len(parsed) - len(applicable))
            parsed = applicable
            if not applicable:
                ctx["error"] = _NONE_ELIGIBLE[action]
    if not ctx["error"] and action == "move":
        from app.services.siem_kinds import elastic_only
        destinations = elastic_only(db.get_client_siems(client_id))
        if not destinations:
            ctx["error"] = "No SIEM is linked to this client. Link one under Management, then try again."
        ctx["destinations"] = destinations
    if not ctx["error"] and action == "raise_issue":
        from app.services import gitlab_issues
        ctx["projects"] = gitlab_issues.usable_projects(db, client_id)
        if not ctx["projects"]:
            ctx["error"] = ("No GitLab issues project TIDE can use is linked to this client. Link one on the client's "
                            "page and Test it there, then try again.")
        elif len(parsed) > MAX_ISSUES:
            ctx["error"] = (f"That would raise {len(parsed)} issues. Raise issue raises up to {MAX_ISSUES} at a time: "
                            f"select fewer rules.")
    if not ctx["error"] and action == "record_outcome":
        from app.services import rule_tuning
        ctx.update(outcomes=list(rule_tuning.OUTCOMES.values()), max_alerts=rule_tuning.MAX_ALERTS,
                   max_note=rule_tuning.MAX_NOTE)
    client = db.get_client(client_id) or {}
    ctx.update({
        "items_json": json.dumps(parsed),
        "delete_default": bool(client.get("delete_source_after_promotion", True)),
    })
    return _render(request, "components/bulk_edit_dialog.html", ctx)


def _set_enabled_locally(db, rule_id: str, siem_id: str, space: str, enabled: bool, name: str = "") -> None:
    """Reflect an enable/disable in the tenant cache so the grid is right before the next sync."""
    try:
        with db.get_connection() as conn:
            conn.execute(
                "UPDATE detection_rules SET enabled = ? WHERE rule_id = ? AND siem_id = ? AND space = ?",
                [1 if enabled else 0, rule_id, siem_id, space],
            )
    except Exception as exc:  # the next sync corrects it
        logger.warning("bulk edit: local enabled flag not updated for rule %s: %s", rule_label(name, rule_id), exc)


def _apply_one(db, action: str, user_id: str, username: str, client_id: str,
               item: Dict[str, str], opts: Dict[str, Any]):
    """Apply ``action`` to one rule (blocking). Returns ``(status_code, message, rule_name)``; 200 is success.

    Refreshes only the rule(s) this call actually touched — never the whole client — see
    sync_single_rule / CHANGELOG 5.1.2. A bulk run can span hundreds of rules; none of the others
    changed, so nothing else needs re-checking against Elastic.
    """
    from app import elastic_helper
    from app.api.promotion import _move_rule_sync
    from app.api.rules import sync_single_rule

    rule_id, siem_id, space = item["rule_id"], item["siem_id"], item["space"]

    if action == "move":
        # _move_rule_sync syncs the target row itself (it has to, to be able to link to it) --
        # no need to sync it again here.
        status, message, name, _target_rule_id, _target_scope = _move_rule_sync(
            db, user_id, username, client_id, rule_id, siem_id or None, space,
            opts["target_siem_id"], opts["target_space"], opts["delete_source"], opts["validation_mode"],
        )
        return status, message, name

    if action == "own_rule_id":
        # As the rule window's Give it its own rule id: 202 when Kibana changed but TIDE couldn't record it.
        from app.api.promotion import _own_rule_id_sync
        status, message, _new_id = _own_rule_id_sync(db, user_id, username, client_id, rule_id, siem_id, space)
        return status, message, None

    if action == "raise_issue":
        return _raise_issue(db, client_id, username, item, opts)

    if action == "trim_name":
        from app.api.rules import rename_rule
        rule = db.get_rule_by_id(rule_id, space, siem_id=siem_id or None, client_id=client_id)
        if not rule:
            return 404, "Rule not found.", None
        if rule.name == rule.name.strip():
            return 200, "No spaces around its name.", rule.name
        status, message = rename_rule(db, client_id, rule, rule.name.strip(), user_id, username,
                                      "Took the spaces off its name (Rule Monitoring)")
        return status, message, rule.name.strip()

    if action in TUNING_ACTIONS:
        return _tune(db, client_id, user_id, item, opts)

    if action == "finish":
        from app.services import pending_actions
        pending = pending_actions.for_rule(client_id, (rule_id, siem_id, space))
        if not pending:
            return 404, "Nothing is left to finish for this rule.", None
        results = [pending_actions.finish(db, e, user_id, username) for e in pending]
        status, message, _key = next((r for r in results if r[0] != 200), results[-1])
        return status, message, pending[0].get("name")

    thresholds = db.get_client_validation_thresholds(client_id)
    rule = db.get_rule_by_id(rule_id, space, siem_id=siem_id or None, thresholds=thresholds, client_id=client_id)
    if not rule:
        return 404, "Rule not found.", None

    if action == "validate":
        db.save_validation(validation_key(rule.rule_id, rule.raw_data), rule.name, username)
        if siem_id:
            try:
                reason = f"{username} validated rule"
                db.record_rule_history(
                    rule_id=rule_id, siem_id=siem_id, space=space, client_id=client_id, action="validated",
                    actor_user_id=user_id, actor_name=username, detail={"message": reason, "reason": reason},
                )
            except Exception:
                logger.exception("bulk edit: validation history not written for rule %s", rule_label(rule.name, rule_id))
        return 200, "Validated.", rule.name

    if action == "sync":
        # The rule window's Sync this rule: read again from its SIEM; one Kibana no longer has is
        # marked deprecated (its history kept), and listed when the run ends.
        if not siem_id:
            return 400, "Missing SIEM context.", rule.name
        # Wazuh gives a destination's rules all at once: read each Wazuh destination once a run.
        read = opts.setdefault("_wazuh_read", set())
        wazuh_rule = getattr(rule, "rule_type", "") == "wazuh"
        if wazuh_rule and (siem_id, space) in read:
            after = db.get_rule_by_id(rule_id, space, siem_id=siem_id, client_id=client_id)
            return 200, (NOT_IN_ELASTIC if after and after.deprecated else "Synced."), rule.name
        if wazuh_rule:
            read.add((siem_id, space))
        status, message, done = sync_single_rule(db, client_id, rule_id, siem_id, space, user_id, username)
        if status not in (200, 202):
            return status, message, rule.name
        return 200, (NOT_IN_ELASTIC if done == "deprecated" else "Synced."), rule.name

    if action == "delete":
        # Like the rule window's Delete: from TIDE, and with from_elastic from its SIEM first, so a
        # refused Elastic delete never leaves TIDE without a rule that is still live. Without it,
        # a rule still in Elastic comes back at the next sync. A deprecated rule is already gone there.
        if not siem_id:
            return 400, "Missing SIEM context.", rule.name
        from_elastic = opts.get("from_elastic") and not rule.deprecated
        if from_elastic:
            siem = next((s for s in (db.get_client_siems(client_id) or [])
                         if s.get("id") == siem_id and str(s.get("space") or "default") == space), None)
            if not siem:
                return 400, "Its SIEM is no longer linked to this client, so nothing was deleted.", rule.name
            ok, message = elastic_helper.delete_detection_rule(
                str((rule.raw_data or {}).get("rule_id") or rule_id), space, siem.get("kibana_url"),
                siem.get("api_token_enc"))
            if not ok:
                return 502, f"Elastic refused the delete ({message[:200]}). Nothing was deleted.", rule.name
        if not db.delete_rule(rule_id, siem_id, space, remove_links=opts.get("remove_links", True)):
            return 404, "Rule not found.", rule.name
        where = "Elastic and TIDE" if from_elastic else "TIDE"
        db.record_rule_history(
            rule_id=rule_id, siem_id=siem_id, space=space, client_id=client_id,
            action="deleted", actor_user_id=user_id, actor_name=username,
            detail={"message": f"Rule deleted from {where} (bulk edit).", "enabled": bool(rule.enabled)},
        )
        return 200, f"Deleted from {where}.", rule.name

    # enable / disable
    if not siem_id:
        return 400, "Missing SIEM context.", rule.name
    siem = next((s for s in (db.get_client_siems(client_id) or []) if s.get("id") == siem_id), None)
    if not siem:
        return 404, "SIEM not linked to this client.", rule.name
    turn_on = action == "enable"
    fn = elastic_helper.enable_detection_rule if turn_on else elastic_helper.disable_detection_rule
    # Kibana knows the rule by the id in its own payload, which is not always the id TIDE keys it by
    # (a moved or linked rule). The edit form resolves it the same way.
    payload = rule.raw_data if isinstance(rule.raw_data, dict) else {}
    kibana_rule_id = str(payload.get("rule_id") or payload.get("id") or rule.rule_id)
    ok, message = fn(kibana_rule_id, space=space, kibana_url=siem.get("kibana_url"), api_key=siem.get("api_token_enc"),
                     on_recreated=db.kibana_recreate_hook(client_id, rule_id, siem_id, space, username, user_id))
    if not ok:
        return 400, str(message), rule.name
    _set_enabled_locally(db, rule_id, siem_id, space, turn_on, rule.name)
    db.record_rule_history(
        rule_id=rule_id, siem_id=siem_id, space=space, client_id=client_id,
        action="enabled" if turn_on else "disabled",
        actor_user_id=user_id, actor_name=username, detail={"message": message},
    )
    # _set_enabled_locally only flips the enabled column; refresh this one row so its cached
    # score and raw_data agree with the state Elastic now reports.
    sync_single_rule(db, client_id, rule_id, siem_id, space, user_id, username)
    return 200, message, rule.name


def _raise_issue(db, client_id: str, username: str, item: Dict[str, str], opts: Dict[str, Any]):
    """Raise one rule's GitLab issue (#106), as its window's Raise issue does: titled with the rule's
    name, what was written above the rule and its Rule Monitoring problems, recorded as the rule's."""
    from datetime import datetime
    from types import SimpleNamespace
    from app.api.rule_monitoring import _footer, _selection
    from app.services import gitlab, gitlab_issues
    sel = _selection(db, client_id, item, None)
    if not sel["rule"]:
        return 404, "Rule not found.", None
    name = sel["rule"].name
    link = next((p for p in gitlab_issues.usable_projects(db, client_id) if p["id"] == opts["link_id"]), None)
    if not link:
        return 400, "Its GitLab issues project can no longer be used: Test it on the client's page.", name
    note = opts.get("note") or ""
    body = (f"{note}\n\n" if note else "") + sel["text"] + _footer(SimpleNamespace(label=username), datetime.now(), sel)
    try:
        issue = gitlab.create_issue(link, name, body, opts.get("labels") or [], opts.get("assignee_id"))
    except gitlab.GitLabError as exc:
        return 502, f"Not raised. {exc}", name
    with db.get_connection() as conn:
        gitlab_issues.record(conn, link, issue, name, [], username, rules=[sel["rule_key"]])
    return 200, f"Raised {link['project']}#{issue['iid']}.", name


def _tune(db, client_id: str, user_id: str, item: Dict[str, str], opts: Dict[str, Any]):
    """Record outcome or Mark as tuned on one rule, as its window does (rule_tuning), with its History.
    Rule Monitoring finds the marks once the run ends (``_run_job``)."""
    from app.services import rule_tuning
    key = (item["rule_id"], item["siem_id"], item["space"])
    if not item["siem_id"] or (key[1], key[2]) not in set(db.get_client_siem_scopes(client_id) or []):
        return 404, "Its destination isn't linked to this client.", None
    rule = db.get_rule_by_id(key[0], key[2], siem_id=key[1], client_id=client_id)
    if not rule:
        return 404, "Rule not found.", None
    by = opts["by"]
    with db.get_connection() as conn:
        if opts.get("outcome"):
            done = rule_tuning.record(conn, key, opts["outcome"], opts["alerts"], opts["note"], opts["needs_tuning"], by)
            action = "marked_for_tuning" if done == "marked" else "outcome_recorded"
            message = rule_tuning.record_text(opts["outcome"], opts["alerts"], opts["note"], opts["needs_tuning"])
        else:
            kept = rule_tuning.tuned(conn, key, by, opts["note"], limits=opts.get("limits"))
            if not kept:
                return 409, "It isn't marked for tuning any more.", rule.name
            changes = "; ".join(c["text"] for c in kept["changes"])
            action = "tuned"
            message = ("Marked as tuned (bulk edit)." + (f" Changes since it was marked: {changes}." if changes else "")
                       + (f" {opts['note']}" if opts["note"] else ""))
    db.record_rule_history(rule_id=key[0], siem_id=key[1], space=key[2], client_id=client_id, action=action,
                           actor_user_id=user_id, actor_name=by, detail={"message": message})
    return 200, "Recorded." if opts.get("outcome") else "Marked as tuned.", rule.name


async def _run_in_context(fn, *args):
    from app.api.promotion import _run_in_context as run
    return await run(fn, *args)


def _names_for(db, client_id: str, items: List[Dict[str, str]]) -> Dict[tuple, str]:
    """``(rule_id, siem_id, space lower)`` -> rule name for the whole selection in one query, plus
    ``rule_id`` -> name as a fallback when the exact destination no longer matches.

    The progress panel and the per-rule errors are read by a person, so they name the rule.
    Resolving up front means "Working on: …" shows a name while the rule is being processed, not
    only afterwards, and a rule that fails before its name is known still reports as itself.
    """
    from app.services.tenant_manager import tenant_context_for

    if not items:
        return {}
    rule_ids = sorted({i["rule_id"] for i in items})
    placeholders = ",".join("?" for _ in rule_ids)
    try:
        with tenant_context_for(client_id), db.get_connection() as conn:
            rows = conn.execute(
                f"SELECT rule_id, siem_id, space, name FROM detection_rules WHERE rule_id IN ({placeholders})",
                rule_ids,
            ).fetchall()
    except Exception:
        logger.exception("bulk edit: could not resolve rule names for the progress panel")
        return {}
    names: Dict[Any, str] = {}
    for rid, sid, sp, name in rows:
        if name:
            names[(rid, sid or "", str(sp or "default").lower())] = name
            names.setdefault(rid, name)
    return names


def _readable(message: str, item: Dict[str, str], name: str) -> str:
    """Kibana's own error text quotes rule ids; the panel is read by a person, so name the rule."""
    return str(message or "").replace(item["rule_id"], f'"{name}"') if name else str(message or "")


async def _run_job(job: Dict[str, Any], db, user_id: str, username: str, client_id: str,
                   action: str, items: List[Dict[str, str]], opts: Dict[str, Any]) -> None:
    try:
        names = await _run_in_context(_names_for, db, client_id, items)

        def label(item: Dict[str, str]) -> str:
            return (names.get((item["rule_id"], item["siem_id"], item["space"].lower()))
                    or names.get(item["rule_id"]) or "Unnamed rule")

        for item in items:
            if job["cancel"]:
                break
            job["current"] = label(item)
            status, message, name = await _run_in_context(_apply_one, db, action, user_id, username, client_id, item, opts)
            job["current"] = name or label(item)
            job["done"] += 1
            if status == 200:
                job["ok"] += 1
                if message == NOT_IN_ELASTIC:
                    job["deprecated"].append(name or label(item))
            elif status == 409 and action == "move":
                # The target already holds this rule id: nothing was written. Asked about at the end,
                # one rule at a time (link, or a new rule id), once the others have moved.
                from app.api.promotion import move_conflict
                clash = await _run_in_context(move_conflict, db, client_id, item["rule_id"], item["siem_id"],
                                              item["space"], opts["target_siem_id"], opts["target_space"])
                job["conflicts"].append({**item, "name": name or label(item),
                                         "identical": bool(clash and clash["identical"]),
                                         "differences": len(clash["diffs"]) if clash else 0})
            else:
                job["failed"] += 1
                if len(job["errors"]) < 10:
                    shown = name or label(item)
                    job["errors"].append(f"{shown}: {_readable(message, item, shown)}")
        if action in TUNING_ACTIONS and job["ok"]:
            # Rule Monitoring lists the marks now, not at the next sync: once, for the rules changed.
            from app.services import rule_issues
            job["current"] = "Updating Rule Monitoring…"
            await _run_in_context(rule_issues.refresh_tenant, db, client_id, None,
                                  [(i["rule_id"], i["siem_id"], i["space"]) for i in items if i["siem_id"]])
        job["state"] = "cancelled" if job["cancel"] else "done"
    except Exception as exc:  # pragma: no cover - defensive
        from app.services import errors
        job["state"] = "error"
        job["errors"].append(errors.could_not("finish the bulk edit", exc))
    finally:
        job["current"] = ""
        # No client-wide sync here: move/enable/disable/sync each refresh exactly the
        # row(s) they touched inside _apply_one (validate never touches Elastic at all).


@router.post("/start", response_class=HTMLResponse)
async def bulk_edit_start(
    request: Request,
    db: DbDep,
    user: RequireUser,
    client_id: ActiveClient,
    action: str = Form(...),
    items: str = Form("[]"),
    validation: str = Form("keep"),
    delete_source: str = Form(""),
    target_scope: str = Form(""),
    remove_links: str = Form(""),  # an unchecked checkbox sends nothing at all, not "false"
    from_elastic: str = Form(""),
    link_id: str = Form(""),       # raise_issue: the GitLab issues project, assignee, labels and what to write
    assignee_id: str = Form(""),
    labels: str = Form(""),
    note: str = Form(""),
    outcome: str = Form(""),       # record_outcome: as the rule window's Record outcome…
    alerts: str = Form("1"),
    needs_tuning: str = Form(""),
):
    """Re-check the selection, then run ``action`` on it in the background."""
    job = _EDIT_JOBS.get(client_id)
    if job and job["state"] == "running":
        return _render(request, "components/bulk_edit_status.html", {"job": job})
    if action not in ACTIONS:
        return HTMLResponse('<div class="toast toast-danger">Unknown bulk action.</div>', status_code=400)
    parsed = _parse_items(items)
    if not parsed or len(parsed) > MAX_ITEMS:
        return HTMLResponse('<div class="toast toast-danger">Nothing valid to run.</div>', status_code=400)
    why = refusal(user, action) or _eligibility(action, len(parsed))
    parsed = _without_wazuh(db, action, parsed)
    if not why and not parsed:
        why = ALL_WAZUH
    if not why and action in TUNING_ACTIONS and len(parsed) > MAX_TUNING:
        why = f"{ACTIONS[action]} handles up to {MAX_TUNING} rules at a time."
    if why:
        return HTMLResponse(f'<div class="toast toast-danger">{escape(why)}</div>', status_code=400)

    username = user.name or user.username if user else "Unknown"
    opts: Dict[str, Any] = {
        "delete_source": action == "move" and delete_source.lower() in {"1", "true", "on", "yes"},
        "validation_mode": validation if validation in ("stamp", "keep", "new_only") else "keep",
        "remove_links": remove_links.lower() in {"1", "true", "on", "yes"},
        "from_elastic": action == "delete" and from_elastic.lower() in {"1", "true", "on", "yes"},
    }
    if action == "move":
        target_siem_id, _, target_space = target_scope.partition("|")
        if not target_siem_id or not target_space:
            return HTMLResponse('<div class="toast toast-danger">Choose a target destination.</div>', status_code=400)
        opts["target_siem_id"], opts["target_space"] = target_siem_id, target_space
        opts["target_name"] = next(
            (s.get("name") or target_space for s in (db.get_client_siems(client_id) or [])
             if s.get("id") == target_siem_id and str(s.get("space") or "default") == target_space), target_space)
    if action == "raise_issue":
        from app.services import gitlab_issues
        if len(parsed) > MAX_ISSUES:
            return HTMLResponse(f'<div class="toast toast-danger">Raise issue raises up to {MAX_ISSUES} issues at a '
                                f'time.</div>', status_code=400)
        if not any(p["id"] == link_id for p in gitlab_issues.usable_projects(db, client_id)):
            return HTMLResponse('<div class="toast toast-danger">Choose one of the client\'s GitLab issues '
                                'projects.</div>', status_code=400)
        # The project's id only: its token is looked up for each rule, and never logged with the options.
        opts.update(link_id=link_id, assignee_id=int(assignee_id) if assignee_id.strip().isdigit() else None,
                    labels=[s.strip() for s in labels.split(",") if s.strip()], note=note.strip()[:5000])
    if action in TUNING_ACTIONS:
        from app.services import rule_alerts, rule_tuning
        opts.update(by=user.label if user else "Unknown", note=note.strip()[:rule_tuning.MAX_NOTE],
                    limits=rule_alerts.thresholds(db, client_id))
        if action == "record_outcome":
            fields, problem = rule_tuning.check(outcome, alerts, note)
            if not fields:
                return HTMLResponse(f'<div class="toast toast-danger">{escape(problem)}</div>', status_code=400)
            opts.update(outcome=fields[0], alerts=fields[1], note=fields[2],
                        needs_tuning=needs_tuning.lower() in {"1", "true", "on", "yes"})

    job = {
        "state": "running", "action": action, "label": ACTIONS[action], "total": len(parsed),
        "done": 0, "ok": 0, "failed": 0, "errors": [], "current": "", "cancel": False,
        "started": time.time(), "conflicts": [], "deprecated": [], "opts": opts,
    }
    _EDIT_JOBS[client_id] = job
    asyncio.get_running_loop().create_task(
        _run_job(job, db, user.id, username, client_id, action, parsed, opts),
        context=contextvars.copy_context(),
    )
    logger.info("Bulk %s started for client %s rules=%d opts=%s by %s", action, client_label(client_id), len(parsed), opts, username)
    return _render(request, "components/bulk_edit_status.html", {"job": job})


@router.get("/status", response_class=HTMLResponse)
def bulk_edit_status(request: Request, user: RequireUser, client_id: ActiveClient):
    job = _EDIT_JOBS.get(client_id)
    if not job:
        return HTMLResponse("")
    return _render(request, "components/bulk_edit_status.html", {"job": job})


@router.post("/cancel", response_class=HTMLResponse)
def bulk_edit_cancel(request: Request, user: RequireUser, client_id: ActiveClient):
    """Stop after the rule currently being processed: for who may run its action."""
    job = _EDIT_JOBS.get(client_id)
    if job and job["state"] == "running" and not refusal(user, job.get("action") or ""):
        job["cancel"] = True
    return _render(request, "components/bulk_edit_status.html", {"job": job or {
        "state": "done", "label": "Bulk edit", "action": "", "total": 0, "done": 0, "ok": 0, "failed": 0,
        "errors": [], "current": "",
    }})
