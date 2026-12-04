"""The record of every sync: when it ran, for which client, what it covered, and how it ended.

Rule syncs (main._start_sync_job / scheduled_sync) and CTI syncs (cti_jobs) both write here, to
``sync_history`` in the shared database (migrations 42 and 83), once when a run starts and once when
it ends. Live progress messages stay in memory with each tracker, so polling writes nothing.

States: running, success, partial (some destinations didn't answer), failed, and interrupted (still
running when TIDE stopped; marked once at startup by :func:`mark_interrupted`). Finished runs older
than :data:`RETENTION_DAYS` are removed whenever a run finishes; there is no timer.

Writes are best-effort: a sync never fails because its record couldn't be written.

Every start and end is also one structured log line (``event`` sync_run_start / sync_run_end) with
the run's id, client, kind, trigger, retry_of, status, count and error, the same error text the UI
shows, so a run on screen can be found in the log and the other way round.

A rule sync's steps after the rules are saved (history, clean-ups, rule origins, Rule Monitoring)
don't fail the sync, but each failure is noted (:func:`step_failed`) and kept on the run as
``detail.steps_failed``: Diagnostics → Sync activity shows it, and Rule Monitoring raises it (#85).

Each step of a rule sync is also timed (:func:`step`, :func:`timed`): every call to Kibana or
Elasticsearch and each of TIDE's own steps, with what it covered. They are kept on the run as
``detail.steps`` (in the order they ended) and shown from its time in Diagnostics → Sync activity, so
where a sync spends its time can be read without the log. Each is also one ``[perf] Step`` log line.

A rule sync runs its checks (Rule Monitoring's and Rule Tuning's: Elasticsearch's data, the alerts, the
exception lists, GitLab's issues, Elastic's validator) unless its scope says ``"checks": false``: Rule Health's
Sync reads the rules only, Run checks, the maintenance window and a simulation do both (decided 2026-12-04,
7.2.0). A run from before then has no such key and ran both. A step that fails inside :func:`checking` is
marked as a check's, so Rule Monitoring keeps it until the checks run again.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Dict, Iterator, List, Optional

logger = logging.getLogger(__name__)

RETENTION_DAYS = 90
INTERRUPTED = "TIDE restarted while this sync was running. Nothing after the restart was synced."
FINISHED = ("success", "partial", "failed", "interrupted")

KIND_LABELS = {
    "rules": "Rule sync",
    "indicators": "CTI indicators",
    "actors": "CTI threat actors",
    "reports": "CTI reports",
    "connector": "CTI connector",
    "connector-auto": "CTI connector (scheduled)",
    "threat-sync": "Threat Landscape",
    "mitre": "Threat Landscape",
}

_COLUMNS = ("id", "sync_kind", "status", "started_at", "finished_at", "duration_ms", "total_count", "error",
            "client_id", "trigger", "actor", "label", "scope_json", "retry_of", "detail_json", "error_code")

_steps_failed: Dict[str, List[Dict[str, str]]] = {}     # run id -> its failed steps, until it finishes
_steps: Dict[str, List[Dict[str, Any]]] = {}            # run id -> its timed steps, until it finishes
_steps_lock = threading.Lock()
_checking: ContextVar[bool] = ContextVar("sync_checking", default=False)
MAX_STEPS = 200          # steps kept on one run; a sync of many destinations stays well under it


def _current_run() -> Optional[str]:
    from app.services.log_context import get_context
    run_id = (get_context() or {}).get("run_id")
    return None if not run_id or run_id == "-" else run_id


def step_failed(step: str, error: Any) -> None:
    """Note that ``step`` (named as the user reads it) failed during the sync running in this
    context. The sync carries on; :func:`finish` keeps the note on the run. Outside a run, nothing
    is kept (the caller has logged it)."""
    run_id = _current_run()
    if not run_id:
        return
    text = str(error).strip().splitlines()[0][:300] if str(error).strip() else type(error).__name__
    with _steps_lock:
        _steps_failed.setdefault(run_id, []).append({"step": step, "error": text, **({"checks": True} if _checking.get() else {})})


@contextmanager
def checking() -> Iterator[None]:
    """The steps inside are the sync's checks (its second stage): a step that fails there is marked as a
    check's (``"checks": true``), kept on Rule Monitoring until the checks run again."""
    token = _checking.set(True)
    try:
        yield
    finally:
        _checking.reset(token)


def ran_checks(run: Optional[Dict[str, Any]]) -> bool:
    """Did this rule sync run the checks too: all but Rule Health's Sync since 7.2.0, every one before."""
    return bool(run) and (run.get("scope") or {}).get("checks", True) is not False


def timed(step: str, ms: float, note: str = "") -> None:
    """Note that ``step`` (named as the user reads it, such as "Field catalogue") of the sync running in
    this context took ``ms``, and what it covered (``note``: "40 fetched, 3 cached of 43 index patterns").
    :func:`finish` keeps it on the run. Always logged; outside a run, only logged."""
    ms = int(round(ms))
    logger.info("[perf] Step %s: %d ms%s", step, ms, f" ({note})" if note else "")
    run_id = _current_run()
    if not run_id:
        return
    with _steps_lock:
        kept = _steps.setdefault(run_id, [])
        if len(kept) < MAX_STEPS:
            kept.append({"step": step, "ms": ms, "note": str(note or "")[:200]})


@contextmanager
def step(name: str, note: str = "") -> Iterator[Dict[str, str]]:
    """Time the block as one step of the sync running in this context (:func:`timed`), even when it
    raises. What it covered can be set inside it: ``with step("Reading rules") as s: ...; s["note"] = "456 rules"``."""
    about = {"note": note}
    started = time.perf_counter()
    try:
        yield about
    finally:
        timed(name, (time.perf_counter() - started) * 1000, about.get("note") or "")


def _pop_steps_failed(run_id: str) -> List[Dict[str, str]]:
    with _steps_lock:
        return _steps_failed.pop(run_id, [])


def _pop_steps(run_id: str) -> List[Dict[str, Any]]:
    with _steps_lock:
        return _steps.pop(run_id, [])


def steps_of(run: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """A run's timed steps, each with its ``share`` of the run's time (a whole percentage); [] when it
    has none (a run of a TIDE before they were kept, a CTI sync)."""
    if not run:
        return []
    kept = [s for s in (run.get("detail") or {}).get("steps") or [] if isinstance(s, dict)]
    total = run.get("duration_ms") or sum(int(s.get("ms") or 0) for s in kept) or 1
    return [{**s, "share": round(100 * int(s.get("ms") or 0) / total)} for s in kept]


def _db():
    from app.services.database import get_database_service
    return get_database_service()


def start(kind: str, *, run_id: Optional[str] = None, client_id: Optional[str] = None, trigger: str = "manual",
          actor: Optional[str] = None, label: str = "", scope: Optional[Dict[str, Any]] = None,
          retry_of: Optional[str] = None) -> str:
    """Record a run that has just started. Returns its id (``run_id`` when given, so a tracker's job
    id and its record are the same id)."""
    run_id = run_id or uuid.uuid4().hex
    try:
        with _db().get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO sync_history (id, sync_kind, status, started_at, client_id, trigger, actor, label, "
                "scope_json, retry_of) VALUES (?, ?, 'running', now(), ?, ?, ?, ?, ?, ?)",
                [run_id, kind, client_id, trigger, actor, label or KIND_LABELS.get(kind, kind),
                 json.dumps(scope or {}, default=str), retry_of],
            )
    except Exception as exc:  # noqa: BLE001 - the record must never stop the sync
        logger.warning("Could not record the start of %s sync %s: %s", kind, run_id, exc)
    logger.info("Sync run %s started: %s", run_id, label or KIND_LABELS.get(kind, kind), extra={
        "event": "sync_run_start", "run_id": run_id, "client_id": client_id or "-", "sync_kind": kind,
        "trigger": trigger, "actor": actor, "retry_of": retry_of, "scope": scope or {}})
    return run_id


DETAIL_MAX = 32000       # characters of a run's detail kept


def _detail_json(detail: Optional[Dict[str, Any]]) -> str:
    """A run's detail as JSON, within DETAIL_MAX and always whole: the steps' notes go first, then the
    shortest steps, then any other list's tail, rather than cutting the text and losing all of it."""
    detail = dict(detail or {})
    text = json.dumps(detail, default=str)
    if len(text) > DETAIL_MAX and detail.get("steps"):
        detail["steps"] = [{**s, "note": ""} for s in detail["steps"]]
        text = json.dumps(detail, default=str)
    while len(text) > DETAIL_MAX and detail.get("steps"):
        shortest = min(range(len(detail["steps"])), key=lambda i: detail["steps"][i].get("ms") or 0)
        detail["steps"] = detail["steps"][:shortest] + detail["steps"][shortest + 1:]
        text = json.dumps(detail, default=str)
    for key in [k for k, v in detail.items() if isinstance(v, list)]:
        while len(text) > DETAIL_MAX and detail[key]:
            detail[key] = detail[key][:-1]
            text = json.dumps(detail, default=str)
    return text if len(text) <= DETAIL_MAX else json.dumps({"truncated": True})


def _log_end(run_id: str, status: str, total: int = 0, error: Optional[str] = None, code: Any = None) -> None:
    logger.log(logging.INFO if status == "success" else logging.WARNING,
               "Sync run %s ended: %s%s", run_id, status, f" ({error})" if error else "",
               extra={"event": "sync_run_end", "run_id": run_id, "sync_status": status, "total": int(total or 0),
                      "error": error, **({"code": str(code)} if code else {})})


def finish(run_id: str, status: str, *, total: int = 0, error: Optional[str] = None,
           detail: Optional[Dict[str, Any]] = None, error_code: Any = None) -> None:
    """Record how a run ended, with any steps that failed during it, then drop finished runs older
    than the retention period. ``error_code`` (#117) is why it failed or missed a destination; without
    it, the error's own (an errors.Failure), else the first code its text names."""
    from app.services import errors
    if status not in FINISHED:
        status = "failed"
    if error and not error_code:
        error_code = getattr(error, "code", None) or errors.first_code(str(error))
    failed = _pop_steps_failed(run_id)
    if failed:
        detail = {**(detail or {}), "steps_failed": failed}
    steps = _pop_steps(run_id)
    if steps:
        detail = {**(detail or {}), "steps": steps}
    try:
        with _db().get_shared_connection() as conn:
            conn.execute(
                "UPDATE sync_history SET status = ?, finished_at = now(), "
                "duration_ms = CAST(date_diff('millisecond', started_at, now()) AS INTEGER), total_count = ?, "
                "error = ?, detail_json = ?, error_code = ? WHERE id = ?",
                [status, int(total or 0), (str(error)[:2000] if error else None),
                 _detail_json(detail), str(error_code) if error_code else None, run_id],
            )
            conn.execute(
                f"DELETE FROM sync_history WHERE status <> 'running' "
                f"AND started_at < now() - INTERVAL {int(RETENTION_DAYS)} DAY"
            )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not record the end of sync %s: %s", run_id, exc)
    _log_end(run_id, status, total, error, error_code)


def mark_interrupted() -> int:
    """At startup: a run still 'running' was cut off when TIDE stopped. Returns how many."""
    try:
        with _db().get_shared_connection() as conn:
            ids = [r[0] for r in conn.execute("SELECT id FROM sync_history WHERE status = 'running'").fetchall()]
            if ids:
                conn.execute(
                    "UPDATE sync_history SET status = 'interrupted', finished_at = now(), "
                    f"error = '{INTERRUPTED}' WHERE status = 'running'"
                )
                logger.warning("Marked %d sync run(s) interrupted: TIDE restarted while they ran", len(ids))
        for run_id in ids:
            _log_end(run_id, "interrupted", 0, INTERRUPTED)
        return len(ids)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not check for interrupted sync runs: %s", exc)
        return 0


def _row(r) -> Dict[str, Any]:
    d = dict(zip(_COLUMNS, r))
    for key in ("scope_json", "detail_json"):
        try:
            d[key[:-5]] = json.loads(d.pop(key) or "{}")
        except ValueError:
            d[key[:-5]] = {}
    d["kind_label"] = KIND_LABELS.get(d["sync_kind"], d["sync_kind"])
    if d["sync_kind"] == "rules" and ran_checks(d):
        d["kind_label"] = "Rule sync and checks"
    d["retryable"] = d["sync_kind"] == "rules" and (d["status"] in ("failed", "partial", "interrupted")
                                                    or (d["status"] == "success" and bool(d["detail"].get("steps_failed"))))
    return d


def get(run_id: str) -> Optional[Dict[str, Any]]:
    with _db().get_shared_connection() as conn:
        r = conn.execute(f"SELECT {', '.join(_COLUMNS)} FROM sync_history WHERE id = ?", [run_id]).fetchone()
    return _row(r) if r else None


def recent(client_ids: Optional[List[str]] = None, *, kind: Optional[str] = None, limit: int = 50,
           include_unscoped: bool = False, checks: Optional[bool] = None) -> List[Dict[str, Any]]:
    """Newest first. ``client_ids`` limits to those clients' runs (None: every run);
    ``include_unscoped`` adds runs with no client (a scheduled connector sync spans clients);
    ``checks=True`` only the rule syncs that ran the checks (:func:`ran_checks`)."""
    where, params = [], []
    if client_ids is not None:
        if not client_ids and not include_unscoped:
            return []
        part = f"client_id IN ({', '.join('?' for _ in client_ids)})" if client_ids else "FALSE"
        where.append(f"({part}{' OR client_id IS NULL' if include_unscoped else ''})")
        params += list(client_ids)
    if kind:
        where.append("sync_kind = ?")
        params.append(kind)
    if checks:
        where.append("coalesce(json_extract_string(scope_json, '$.checks'), 'true') <> 'false'")
    sql = (f"SELECT {', '.join(_COLUMNS)} FROM sync_history"
           f"{' WHERE ' + ' AND '.join(where) if where else ''} ORDER BY started_at DESC LIMIT ?")
    with _db().get_shared_connection() as conn:
        return [_row(r) for r in conn.execute(sql, params + [int(limit)]).fetchall()]


def last_rule_sync(client_id: str, checks: bool = False) -> Optional[Dict[str, Any]]:
    """The client's most recent rule sync, running or finished; ``checks``, the most recent that ran the checks."""
    rows = recent([client_id], kind="rules", limit=1, checks=checks)
    return rows[0] if rows else None


def last_finished_rule_sync(client_id: str, checks: bool = False) -> Optional[Dict[str, Any]]:
    """The client's most recent rule sync that has finished, however it ended; ``checks``, the most recent
    that ran the checks."""
    return next((r for r in recent([client_id], kind="rules", limit=10, checks=checks) if r["status"] != "running"), None)


def last_checked(client_id: str, destinations=None) -> Optional[Any]:
    """When the checks of the client's rules last ran to the end (Run checks, the maintenance window): the
    newest rule sync with checks that finished done or partly done, over every destination or one of
    ``destinations`` (``(siem_id, space)``). None when they never have. Never raises."""
    wanted = None if destinations is None else {(s, str(sp or "default")) for s, sp in destinations}
    try:
        for run in recent([client_id], kind="rules", limit=20, checks=True):
            if run["status"] not in ("success", "partial"):
                continue
            scope = run.get("scope") or {}
            if wanted is None or not scope.get("siem_id") or (scope["siem_id"], str(scope.get("space") or "default")) in wanted:
                return run.get("finished_at") or run.get("started_at")
    except Exception:  # noqa: BLE001 - a card mustn't break its page
        logger.warning("Could not read when the checks last ran", exc_info=True)
    return None
