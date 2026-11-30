"""
Dashboards: the page's context, each section's figures, and the editor's actions (new, save,
duplicate, set as default, delete, and the preview a section shows while it is edited).

The actions need write access to Overview (the dashboards' permission group). The page itself is /dashboard
and /dashboard/<id> in app/main.py, built by ``page_context``; app/services/dashboards.py holds
the dashboards and what a section may show. A card can also be one of Home's lists (``list_view``,
from app/services/home.py). Making a dashboard one's own Home (``home_router``, /api/home/dashboard)
is not an editor's action: it needs only read access, and / then shows the dashboard to that person.
"""
import json
import logging
from typing import Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response

from app.api.deps import ActiveClient, DbDep, RequireUser, require_read, require_write
from app.services import dashboards, past_figures

from app.log import client_label, dashboard_label

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"],
                   dependencies=[Depends(require_write("overview"))])


# ── what a section shows ─────────────────────────────────────────────────────────────────────

def _changes(source: str, days: int, now: dict, then_at) -> dict:
    """``now``'s changes since the end of the day ``days`` ago, from ``then_at(that moment)``. A
    failure leaves the section without them, never without its figures."""
    try:
        return past_figures.changes(source, now, then_at(past_figures.day_end(days)), days)
    except Exception:
        logger.exception("Dashboard section %s: could not work out its figures %d day(s) ago", source, days)
        return {}


def _compute(db, client_id: str, card: dict) -> dict:
    """A section's figures from the database, the same way its page works them out, and, when it
    compares with an earlier day, how much each has changed since (``changes``)."""
    from app import inventory_engine as eng
    source, f = card["source"], card.get("filters") or {}
    days = past_figures.compare_days(card)
    if source == "rule_health":
        from app.api.rules import filtered_rule_metrics
        view = filtered_rule_metrics(db, client_id, f, keep_rules=bool(days))
        if days:
            rules, m = view.pop("rules"), view["metrics"]
            view["changes"] = _changes(source, days, {"total": m.total_rules, "enabled": m.enabled_rules,
                                                      "validated": m.validated_count, "quality": m.avg_score},
                                       lambda at: past_figures.rule_health_then(db, client_id, rules, f.get("space"), at))
            # Validated says how many were validated and how many lapsed: kept up, its change is none.
            try:
                view["flows"] = {"validated": past_figures.validation_flow(db, client_id, rules, days)}
            except Exception:
                logger.exception("Dashboard section rule_health: could not work out validations in %d day(s)", days)
        return view
    if source == "rule_monitoring":
        from app.services import rule_issues
        # Whether rules work: the tuning findings are Rule Tuning's (#122), whatever a section saved.
        filters = {"show": "open", "group": "issue", **f, "kind": ["health"]}
        destinations = db.get_client_siems(client_id) or []
        with db.get_connection() as conn:
            data = rule_issues.view(conn, destinations, filters, client_id=client_id)
            moved = rule_issues.flows(conn, destinations, filters, past_figures.day_end(days)) if days else None
        view = {"metrics": data["metrics"], "filters": filters, "stale_days": rule_issues.STALE_DAYS}
        if moved:
            view["flows"] = past_figures.flow_lines(moved, days)
        return view
    if source == "system":
        system = eng.get_system(f["system_id"], client_id=client_id) if f.get("system_id") else None
        if not system:
            return {"empty": "This system no longer exists." if f.get("system_id") else "No system chosen yet.",
                    "no_link": True}
        data = eng.get_system_steps(system.id, client_id=client_id)
        wazuh = eng.system_wazuh_figures(system.id, client_id=client_id)     # its Wazuh devices' cards, or None
        view = {"default_name": system.name, "totals": data["totals"], "coverage_undefined": data.get("coverage_undefined"),
                "wazuh": wazuh}
        if days:
            t, scored = data["totals"], data["totals"]["total"] - data["totals"]["na"]
            now = {"covered": None if view["coverage_undefined"] or not scored else int(round(t["covered"] / scored * 100)),
                   "techniques": t["total"], "no_coverage": t["none"], "known_gaps": t["gap"],
                   "unmapped": t["unmapped"], "not_counted": t["uncounted"],
                   "vulnerabilities": wazuh["vulnerabilities"] if wazuh else None,
                   "hardening": wazuh["hardening"] if wazuh else None}
            view["changes"] = _changes(source, days, now,
                                       lambda at: {**past_figures.system_then(db, client_id, system.id, at, now),
                                                   **eng.system_wazuh_figures_at(system.id, at, client_id=client_id)})
        return view
    if source == "threat_landscape":
        from app.services import rule_issues
        return {"metrics": db.get_threat_landscape_metrics(client_id=client_id), "last_sync": rule_issues.freshness(db, client_id)}
    if source == "baselines":
        view = {"overview": eng.get_baselines_overview(client_id=client_id),
                "rollup": eng.get_system_baselines_rollup(client_id=client_id)}
        if days:
            ru = view["rollup"]
            now = {"rules_mapped": ru["rules_mapped"], "uncovered": ru["red"], "fully_covered": ru["green"]}
            systems = [s.id for s in eng.list_systems(client_id=client_id)]
            view["changes"] = _changes(source, days, now,
                                       lambda at: past_figures.baselines_then(db, client_id, systems, at, now))
        return view
    if source == "asset_inventory":
        return {"stats": eng.get_inventory_stats(client_id=client_id)}
    if source == "cve_overview":
        return {"stats": eng.get_cve_overview_stats(client_id=client_id)}
    if source == "connected_services":
        if not client_id:
            return {"client_siems": [], "client_opencti": [], "client_gitlab": []}
        from app.services.cti_connectors.opencti_taxii import graphql_base
        opencti = [{"label": c.get("label") or "OpenCTI", "url": graphql_base((c.get("config") or {}).get("taxii_root") or ""),
                    "active": bool(c.get("is_active")), "status": c.get("last_status")}
                   for c in db.list_cti_connectors() or []
                   if str(c.get("vendor") or "").lower() == "opencti_taxii"
                   and any(x.get("id") == client_id for x in db.get_cti_connector_clients(c.get("id")) or [])]
        return {"client_siems": db.get_client_siems(client_id),
                "client_opencti": opencti, "client_gitlab": db.list_client_gitlab_projects(client_id)}
    if source == "repositories":
        from app.services import builtin_data
        return {"items": builtin_data.status()}
    return {}


def section_view(db, client_id: str, card: dict, done: Optional[dict] = None) -> dict:
    """What a section shows: its source's figures for its filters, worked out afresh each time so
    a change shows as soon as the page is reloaded, and where its cards go. ``done`` shares the
    figures between sections of one page with the same source, filters and comparison."""
    key = (card["source"], json.dumps(card.get("filters") or {}, sort_keys=True), past_figures.compare_days(card))
    if done is not None and key in done:
        view = dict(done[key])
    else:
        try:
            view = _compute(db, client_id, card)
        except Exception:
            logger.exception("Dashboard section %s for client %s failed", card["source"], client_label(client_id))
            view = {"empty": "These figures can't be worked out just now. Reload in a moment.", "no_link": True}
        if done is not None:
            done[key] = dict(view)
    view["link"] = "" if view.get("no_link") else dashboards.link_for(card)
    return view


def _filter_options(db, client_id: str) -> dict:
    """The choices a section's filters offer, as their pages offer them."""
    from app.api.rules import _build_scope_labels, _filter_scope_options
    from app.inventory_engine import list_systems
    scopes, _ = _filter_scope_options(db, client_id)
    labels = _build_scope_labels(db, client_id)
    from app.services import rule_issues
    return {
        "scopes": [(s, labels.get(s, s.split("|")[-1].capitalize())) for s in scopes],
        "systems": [(s.id, s.name) for s in list_systems(client_id=client_id)],
        # Rule Monitoring's choices, as its filter bar offers them.
        "severities": list(rule_issues.SEVERITIES),
        "kinds": list(rule_issues.KINDS),
        "fixers": list(rule_issues.FIXERS.items()),
        "issues": sorted(((i.id, i.title) for i in rule_issues.KNOWN.values()), key=lambda i: i[1]),
    }


def list_view(db, client_id: str, user, key: str, done: Optional[dict] = None) -> dict:
    """What one of Home's lists shows on a dashboard: the list as Home works it out for this person
    (``home.one``), or ``home.DENIED`` when their role can't open its page. ``done`` shares a list put
    on one page twice."""
    from app.services import home
    if done is not None and ("list", key) in done:
        return done[("list", key)]
    found = home.one(db, client_id, user, key)
    view = home.DENIED if found is None else found
    if done is not None:
        done[("list", key)] = view
    return view


def _view(db, client_id: str, user, card: dict, done: dict) -> dict:
    if card["type"] == "section":
        return section_view(db, client_id, card, done)
    if card["type"] == "list":
        return list_view(db, client_id, user, card["list"], done)
    return {}


def _shown(card: dict, view: dict, editing: bool) -> bool:
    """Whether a card is on the page. One of Home's lists is left out, as Home always left it out, for
    someone whose role can't open its page, and GitLab issues until the client has a project linked or
    an issue open. The editor shows every card."""
    if editing or card["type"] != "list":
        return True
    if view.get("denied"):
        return False
    return card["list"] != "issues" or bool(view.get("failed") or view.get("linked") or view.get("count"))


def page_context(db, client_id: str, user, dashboard: dict, editing: bool, as_home: str = "") -> dict:
    """The dashboard page's context. ``as_home``: it is shown at / as this person's Home, so the page is
    headed Home and offers no picker: "own" when they chose it, "client" when it is the client's Home
    dashboard, which everyone has who chose none."""
    from app.config import get_settings
    from app.services import home
    cards, done = dashboard["cards"], {}
    items = [(c, _view(db, client_id, user, c, done)) for c in cards]
    home_id, home_is_own = dashboards.home_id(db, client_id, user.id if user else None)
    ctx = {
        "dashboard": dashboard,
        "dashboards": dashboards.list_dashboards(db, client_id),
        "items": [(c, v) for c, v in items if _shown(c, v, editing)],
        "home_lists": home.TITLES, "days": home.DAYS, "review_ahead": home.REVIEW_AHEAD,
        "home_shown": home.SHOWN, "home_most": home.MOST,
        "home_id": home_id, "home_is_own": home_is_own, "client_home_id": dashboards.HOME_ID,
        "as_home": as_home,
        "row_rem": dashboards.ROW_REM,
        "size_limits": {"w": (dashboards.WIDTH_MIN, dashboards.WIDTH_MAX), "h": (dashboards.HEIGHT_MIN, dashboards.HEIGHT_MAX)},
        "sources": dashboards.SOURCES, "fit_sources": dashboards.FIT_SOURCES,
        "text_limits": dashboards.TEXT_CARDS,
        "name_limit": dashboards.NAME_LIMIT,
        "search_limit": dashboards.SEARCH_LIMIT,
        "rule_states": dashboards.RULE_STATES,
        "icon_names": dashboards.available_icons(),
        "can_edit": bool(user and user.can_write("overview")),
        "editing": editing,
        "env": get_settings(),
        "app_settings": db.get_all_settings(),
    }
    if editing:
        ctx["filter_options"] = _filter_options(db, client_id)
        ctx["compare_options"], ctx["compare_notes"] = past_figures.COMPARE, past_figures.NOTES
        ctx["new_cards"] = [("title", {"type": "title", "w": 12, "text": ""}),
                            ("text", {"type": "text", "w": 6, "text": ""})] + \
                           [(f"section:{k}", dashboards.new_section(k)) for k in dashboards.SOURCES] + \
                           [(f"list:{k}", dashboards.new_list(k)) for k in home.TITLES]
    return ctx


# ── the editor's actions ─────────────────────────────────────────────────────────────────────

def _go(url: str) -> Response:
    return Response(status_code=204, headers={"HX-Redirect": url})


def _bad(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


@router.post("/new")
def new_dashboard(db: DbDep, user: RequireUser, client_id: ActiveClient):
    did = dashboards.create(db, client_id, "New dashboard", [], user.username)
    logger.info("Dashboard created: client=%s dashboard=%s by=%s", client_label(client_id),
                dashboard_label({"id": did, "name": "New dashboard"}), user.username)
    return _go(f"/dashboard/{did}?edit=1")


@router.post("/{dashboard_id}/save")
def save_dashboard(dashboard_id: str, db: DbDep, user: RequireUser, client_id: ActiveClient,
                   name: str = Form(...), layout: str = Form(...)):
    try:
        found = dashboards.save(db, client_id, dashboard_id, name, json.loads(layout), user.username)
    except (ValueError, TypeError) as exc:
        raise _bad(exc)
    if not found:
        raise HTTPException(status_code=404, detail="That dashboard no longer exists.")
    logger.info("Dashboard saved: client=%s dashboard=%s by=%s", client_label(client_id),
                dashboard_label({"id": dashboard_id, "name": name}), user.username)
    return _go(f"/dashboard/{dashboard_id}")


@router.post("/{dashboard_id}/duplicate")
def duplicate_dashboard(dashboard_id: str, db: DbDep, user: RequireUser, client_id: ActiveClient):
    source = dashboards.get(db, client_id, dashboard_id)
    if not source:
        raise HTTPException(status_code=404, detail="That dashboard no longer exists.")
    name = f"Copy of {source['name']}"[:dashboards.NAME_LIMIT]
    did = dashboards.create(db, client_id, name, source["cards"], user.username)
    logger.info("Dashboard duplicated: client=%s from=%s dashboard=%s by=%s", client_label(client_id),
                dashboard_label(source), dashboard_label({"id": did, "name": name}), user.username)
    return _go(f"/dashboard/{did}?edit=1")


@router.post("/{dashboard_id}/default")
def default_dashboard(dashboard_id: str, db: DbDep, user: RequireUser, client_id: ActiveClient):
    if not dashboards.set_default(db, client_id, dashboard_id):
        raise HTTPException(status_code=404, detail="That dashboard no longer exists.")
    logger.info("Dashboard made default: client=%s dashboard=%s by=%s", client_label(client_id),
                dashboard_label(dashboard_id, client_id), user.username)
    return _go(f"/dashboard/{dashboard_id}")


@router.post("/{dashboard_id}/delete")
def delete_dashboard(dashboard_id: str, db: DbDep, user: RequireUser, client_id: ActiveClient):
    named = dashboard_label(dashboard_id, client_id)
    result = dashboards.delete(db, client_id, dashboard_id)
    if result == "default":
        raise HTTPException(status_code=400, detail="The default dashboard can't be deleted. Make another the default first.")
    if result == "home":
        raise HTTPException(status_code=400, detail="The Home dashboard can't be deleted: it is what Home shows. "
                                                    "Edit it to change what Home shows.")
    logger.info("Dashboard deleted: client=%s dashboard=%s result=%s by=%s", client_label(client_id), named, result,
                user.username)
    return _go("/dashboard")


@router.post("/preview")
def preview_section(request: Request, db: DbDep, user: RequireUser, client_id: ActiveClient,
                    card: str = Form(...)):
    """A section's cards as its settings stand in the editor, before it is saved; or one of Home's
    lists, as it will show, when it has just been added."""
    try:
        cleaned = dashboards.clean([json.loads(card)])
    except (ValueError, TypeError) as exc:
        raise _bad(exc)
    if not cleaned or cleaned[0]["type"] not in ("section", "list"):
        raise HTTPException(status_code=400, detail="Only a section or a list has a preview.")
    from app.config import get_settings
    if cleaned[0]["type"] == "list":
        from app.services import home
        key, fit, shown = cleaned[0]["list"], cleaned[0].get("fit"), cleaned[0].get("shown", home.SHOWN)
        return request.app.state.templates.TemplateResponse(request, "partials/home_list.html", {
            "home_key": key, "home_list": list_view(db, client_id, user, key),
            "days": home.DAYS, "review_ahead": home.REVIEW_AHEAD,
            "list_shown": home.MOST if fit else shown, "list_keep": True,   # in the editor, as the card's template draws it
        })
    return request.app.state.templates.TemplateResponse(request, "partials/dashboard_section.html", {
        "card": cleaned[0], "view": section_view(db, client_id, cleaned[0]),
        "env": get_settings(), "app_settings": db.get_all_settings(),
    })


# ── a dashboard as someone's Home ────────────────────────────────────────────────────────────
# Not one of the editor's actions: it changes nothing about the dashboard, only what this person sees
# at /. So it asks for Read on Overview, as opening a dashboard does, where the editor asks for Write.
home_router = APIRouter(prefix="/api/home", tags=["home"], dependencies=[Depends(require_read("overview"))])


@home_router.post("/dashboard")
def set_home_dashboard(db: DbDep, user: RequireUser, client_id: ActiveClient, dashboard_id: str = Form("")):
    """Make a dashboard this person's own Home on the active client, or with no dashboard give them the
    client's Home dashboard back. Then show them Home."""
    if not dashboards.set_home(db, client_id, user.id, dashboard_id.strip()):
        raise HTTPException(status_code=404, detail="That dashboard no longer exists.")
    logger.info("Home %s: client=%s dashboard=%s by=%s", "set to a dashboard" if dashboard_id.strip() else "set back to the client's",
                client_label(client_id), dashboard_label(dashboard_id.strip(), client_id) if dashboard_id.strip() else "-",
                user.username)
    return _go("/")
