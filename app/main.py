"""
TIDE - Threat Informed Detection Engine

FastAPI Application Entry Point.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Dict, Optional
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from apscheduler.schedulers.asyncio import AsyncIOScheduler
import logging
import os
import re
import time
import uuid
from collections import OrderedDict
from urllib.parse import urlencode

try:
    import elasticapm
    from elasticapm.contrib.starlette import ElasticAPM
except Exception:  # pragma: no cover
    elasticapm = None
    ElasticAPM = None

from app.config import get_settings
from app.api.deps import CurrentUser, DbDep, ActiveClient, OptionalClient
from app.models.auth import PASSWORD_CHANGE_PAGE as _PASSWORD_CHANGE_PAGE
from app.services import errors, keycloak_config
from app.api import auth, rules, heatmap, threats, promotion, sigma, elastic as elastic_api, rule_upstream as rule_upstream_api, hunting as hunting_api, settings as settings_api, inventory, external_sharing, clients as clients_api, management as management_api, mitre as mitre_api, bulk_edit as bulk_edit_api, diagnostics as diagnostics_api, dashboard as dashboard_api, rule_monitoring as rule_monitoring_api, rule_tuning as rule_tuning_api, maintenance as maintenance_api, backlog as backlog_api, simulations as simulations_api

# 4.1.0 P1: structured JSON logging with per-request context. Replaces the
# old basicConfig() call. Format selected by TIDE_LOG_FORMAT env (default
# "json" — set to anything else for human-readable lines in dev).
from app.services.log_context import (
    configure_logging,
    RequestContextMiddleware,
    audit_log,
    error_log,
)
configure_logging(level=logging.INFO)
from app.log import client_label

logger = logging.getLogger(__name__)


# Background task scheduler
scheduler = AsyncIOScheduler()

# ── Migration 37 (4.0.13) re-sync advisory ──
# Surfaced both as a Jinja global (for the in-app banner) and as a response
# header (X-TIDE-Resync-Required) so JSON / external API consumers see the
# same notice. The check is one COUNT query, cached for one minute to avoid
# hammering DuckDB on every htmx fragment render.
#
# Cache is keyed by the active tenant DB path (or ``__shared__``) so each
# tenant gets an independent verdict \u2014 since 4.1.2 every tenant has its
# own ``detection_rules`` table and the answer differs per-tenant.
_migration37_cache: dict = {}


def migration37_resync_required() -> bool:
    """Return True if Migration 37 left the rule cache empty and a sync hasn't
    repopulated it yet. False on any error (fail-closed for the banner so a
    transient DB hiccup doesn't spam every page with a warning)."""
    from app.services.tenant_manager import get_tenant_db_path
    cache_key = get_tenant_db_path() or "__shared__"
    now = time.time()
    cached = _migration37_cache.get(cache_key)
    if cached and now - cached["ts"] < 60:
        return cached["needed"]
    needed = False
    try:
        from app.services.database import get_database_service
        _db = get_database_service()
        # The advisory must reflect the user's *active* DB. Per-tenant
        # routing means an authenticated request reads from the tenant
        # DB; ``siem_inventory`` is replicated into every tenant via the
        # reference-data sync, so the legacy "rules == 0 AND active SIEMs
        # exist" heuristic raises a false positive for any tenant that
        # has no ``client_siem_map`` rows yet (the distributor skips
        # them, leaving ``detection_rules`` empty even after a global
        # sync). Scope the SIEM count to the active tenant via
        # ``client_siem_map`` so the banner only fires when the tenant
        # has at least one SIEM mapped AND its rule cache is empty.
        with _db.get_connection() as _conn:
            ver_row = _conn.execute(
                "SELECT MAX(version) FROM schema_version"
            ).fetchone()
            ver = int(ver_row[0]) if ver_row and ver_row[0] is not None else 0
            if ver >= 37:
                if cache_key == "__shared__":
                    # 4.1.13: shared detection_rules dropped (Migration 45).
                    # The "resync required" banner is per-tenant only —
                    # there's no global rule cache to be empty anymore.
                    needed = False
                else:
                    # Tenant DB context: count rows directly. The tenant DB
                    # still owns its own detection_rules table.
                    rules = int(_conn.execute(
                        "SELECT COUNT(*) FROM detection_rules"
                    ).fetchone()[0])
                    siems = int(_conn.execute(
                        "SELECT COUNT(DISTINCT siem_id) FROM client_siem_map"
                    ).fetchone()[0])
                    # Banner only fires when the table is empty AND at least one
                    # mapped SIEM exists — the wipe only matters if there were
                    # rules to repopulate. Fresh installs / unmapped tenants
                    # would otherwise see a misleading "resync required"
                    # warning when the real action is "map a SIEM first".
                    needed = rules == 0 and siems > 0
    except Exception:
        needed = False
    _migration37_cache[cache_key] = {"ts": now, "needed": needed}
    return needed


# ── Sync status tracking (per-job, since 6.0.2) ──
# Used to be one process-wide dict shared by every tenant's sync: two
# tenants syncing close together could show each other's message, or an
# earlier sync's completion could be overwritten by a later one that
# started after it (#19). Each sync now gets its own job id — mirrors the
# pattern app/services/cti_jobs.py already uses for CTI syncs — and the
# HTMX poller is handed that id so it always watches its own job.
_MAX_SYNC_JOBS = 50
_sync_jobs: "OrderedDict[str, dict]" = OrderedDict()


def _start_sync_job(client_id: str, message: str = "Initialising sync…", *, actor: Optional[str] = None,
                    scope: Optional[dict] = None, retry_of: Optional[str] = None, trigger: str = "manual") -> str:
    """Create a new sync job record and return its id. The run is also recorded in sync_history
    under the same id (app.services.sync_runs), which outlives a restart; this in-memory record
    only carries the live progress message. ``trigger``: "manual", or "maintenance" (#82)."""
    from app.services import sync_runs
    job_id = uuid.uuid4().hex
    sync_runs.start("rules", run_id=job_id, client_id=client_id, trigger=trigger, actor=actor, scope=scope,
                    retry_of=retry_of)
    _sync_jobs[job_id] = {
        "state": "running",
        "message": message,
        "started_at": time.time(),
        "finished_at": None,
        "rule_count": 0,
        "client_id": client_id,
        "checks": (scope or {}).get("checks", True) is not False,
    }
    # Evict oldest finished jobs once past the cap; running jobs are kept.
    if len(_sync_jobs) > _MAX_SYNC_JOBS:
        for jid in list(_sync_jobs.keys()):
            if len(_sync_jobs) <= _MAX_SYNC_JOBS:
                break
            if _sync_jobs[jid]["state"] in ("complete", "error"):
                _sync_jobs.pop(jid, None)
    return job_id


def sync_running(client_id: str) -> bool:
    """Is a rule sync running for this client now (Diagnostics fixes wait for it): one started here as a
    job, or one started anywhere else (a simulation, a rule's own refresh; ``sync_gate``)."""
    from app.services import sync_gate
    return (any(j["state"] == "running" and j.get("client_id") == client_id for j in list(_sync_jobs.values()))
            or sync_gate.syncing(client_id))


def _update_sync_job(job_id: str, state: str, message: str = "", rule_count: int = 0):
    """Update one sync job's status in place. No-ops if the job is unknown
    (e.g. evicted, or the server restarted since the job was created)."""
    job = _sync_jobs.get(job_id)
    if job is None:
        return
    job["state"] = state
    job["message"] = message
    if state in ("complete", "error"):
        job["finished_at"] = time.time()
        job["rule_count"] = rule_count


def _rules_ready(job_id: str, count: int, checks: bool = True) -> None:
    """A sync's rules are up to date and its checks have begun (its first stage ended), or, a sync of the
    rules only, it is finishing: the tracker says so, and refreshes the rules once (/api/sync/status)."""
    job = _sync_jobs.get(job_id)
    if job is None:
        return
    job["rules_ready"] = count
    job["message"] = (f"Rules up to date ({count}). Checking them: data, alerts and Rule Monitoring…" if checks
                      else f"Rules up to date ({count}). Finishing…")


def get_last_sync_time(rules=None) -> str:
    """Return human-readable last sync time, or 'Never' if no sync completed.

    Sync jobs live in process memory, so this is empty after every
    restart/reload (and per worker). Fall back to the newest ``last_updated``
    on the given rules, which the sync writes to the database.
    """
    from datetime import datetime
    ts = max(
        (j["finished_at"] for j in _sync_jobs.values() if j["state"] == "complete" and j["finished_at"]),
        default=None,
    )
    if ts is not None:
        return datetime.fromtimestamp(ts).strftime("%d %b %H:%M")
    stamps = [r.last_updated for r in (rules or []) if getattr(r, "last_updated", None)]
    if stamps:
        try:
            return max(stamps).strftime("%d %b %H:%M")
        except Exception:
            pass
    return "Never"


async def scheduled_sync(force_mapping=False, client_id: str | None = None, job_id: str | None = None,
                         only_siem_id: str | None = None, only_space: str | None = None, checks: bool = True):
    """Per-tenant Elastic sync, triggered by user actions, or the opt-in maintenance window (#82).

    Detection rules are per-tenant since 4.1.13 — there is no scheduled
    background sync any more. ``client_id`` is **required**; passing
    ``None`` (the legacy "global sync" call shape) logs a warning and
    no-ops so any leftover startup/timer hook fails loud-but-safe rather
    than silently iterating every SIEM × every space.

    ``job_id`` is the id returned by :func:`_start_sync_job` — this sync's
    own status record, updated as it progresses. Omit it for a fire-and-forget
    call with no UI tracker watching (status simply isn't published anywhere).

    ``only_siem_id``/``only_space``: narrow the sync to one linked
    destination instead of every (siem, space) pair — see
    ``app.services.sync.run_elastic_sync``. ``checks=False``: the rules only (Rule Health's Sync), see there.

    Triggers: manual ``Sync`` button on /rules, the
    post-promote refresh in ``api/promotion.py:promote_rule``, and the
    post-deploy refresh in ``api/sigma.py:deploy_to_siem``.
    """
    settings = get_settings()
    if not client_id:
        logger.warning(
            "scheduled_sync called without client_id — no-op since 4.1.13. "
            "Detection rules are per-tenant; pass the active client_id."
        )
        return
    logger.info(
        f"Per-tenant sync triggered (client {client_label(client_id)})"
    )

    from app.services import sync_runs
    started = datetime.now() - timedelta(seconds=2)   # server time, as DuckDB now() stores it
    if job_id:
        _update_sync_job(job_id, "running", "Connecting to the SIEMs…")

    try:
        # Import here to avoid circular imports
        from app.services.sync import trigger_sync

        if job_id:
            # One sync of a client at a time (sync_gate): this one takes its turn after one already running.
            from app.services import sync_gate
            _update_sync_job(job_id, "running", "Waiting for a sync of this client that is already running…"
                             if sync_gate.syncing(client_id) else "Fetching detection rules…")

        # Run the actual sync
        result = await trigger_sync(
            client_id=client_id, force_mapping=force_mapping, only_siem_id=only_siem_id, only_space=only_space,
            run_id=job_id, checks=checks,
            on_turn=(lambda: _update_sync_job(job_id, "running", "Fetching detection rules…")) if job_id else None,
            on_rules=(lambda count: _rules_ready(job_id, count, checks)) if job_id else None)

        count = result if isinstance(result, int) else 0
        missed = _destinations_missed(client_id, started, only_siem_id, only_space)
        if missed:
            # "Not reached: Prod (Connection refused, S503); Lab (Authentication failed, S401)"
            reason = "Not reached: " + "; ".join(
                f"{name} ({errors.without_code(why, code)}{', ' + str(code) if code else ''})" for name, why, code in missed)
            if job_id:
                _update_sync_job(job_id, "complete", f"Synced {count} rules. {reason}", rule_count=count)
                sync_runs.finish(job_id, "partial", total=count, error=reason,
                                 detail={"missed": [name for name, _, _ in missed]},
                                 error_code=next((code for _, _, code in missed if code), None))
        elif job_id:
            _update_sync_job(job_id, "complete", f"Synced {count} rules", rule_count=count)
            sync_runs.finish(job_id, "success", total=count)
    except Exception as e:
        logger.warning(f"Per-tenant sync failed (a SIEM may be unreachable): {e}")
        logger.info("TIDE will continue running — sync will retry on next user action")
        if job_id:
            _update_sync_job(job_id, "error", str(e))
            sync_runs.finish(job_id, "failed", error=str(e), error_code=errors.classify(e))


def _destinations_missed(client_id: str, since: datetime, only_siem_id: Optional[str] = None,
                         only_space: Optional[str] = None) -> list:
    """(destination name, reason, its error code or None) for each of the client's destinations this sync
    couldn't reach: its reachability check failed during the run (``siem_space_status``)."""
    from app.services.database import get_database_service
    from app.services.tenant_manager import tenant_context_for
    db = get_database_service()
    try:
        names = {(d.get("id"), d.get("space") or "default"): d.get("name") or d.get("label") or d.get("space")
                 for d in db.get_client_siems(client_id) or []}
        with tenant_context_for(client_id):
            offline = db.get_offline_scopes()
    except Exception as exc:  # noqa: BLE001 - the verdict is a nicety, never a reason to fail the sync
        logger.debug("Could not read reachability for client %s: %s", client_label(client_id), exc)
        return []
    out = []
    for (siem_id, space), info in offline.items():
        if (siem_id, space) not in names or (only_siem_id and (siem_id, space) != (only_siem_id, only_space)):
            continue
        checked = info.get("checked_at")
        if checked is not None and getattr(checked, "tzinfo", None) is not None:
            checked = checked.replace(tzinfo=None)
        if checked is None or checked >= since:
            out.append((names[(siem_id, space)], info.get("reason") or "no answer", info.get("code")))
    return sorted(out, key=lambda m: m[:2])


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: startup and shutdown events."""
    import asyncio
    settings = get_settings()
    
    # Startup
    logger.info(f"Starting TIDE v{settings.tide_version}")

    # A forged or replayed session cookie is possible if SESSION_SECRET is
    # unset or still the shipped placeholder, so fail fast rather than boot
    # into a weak signing state. AUTH_DISABLED is the documented dev/E2E
    # bypass (CLAUDE.md) and doesn't rely on session-cookie integrity.
    if not settings.auth_disabled:
        _secret = settings.session_secret or ""
        if not _secret or _secret.startswith("change-me"):
            # Said in TIDE's log as well: uvicorn's own report of the failed start doesn't reach it.
            error_log(errors.T460.title, code=errors.T460, event="startup")
            raise errors.TideError(errors.T460)

    # The maintenance window's restart (#82): compact the files it chose before any is opened. Then any
    # database file compacting would halve, window or not (#116): it slows every sync's checkpoint.
    try:
        from app.services import maintenance
        maintenance.reclaim_at_startup()
    except Exception as exc:
        logger.error(f"Maintenance window: compacting at startup failed: {exc}", exc_info=True)
    try:
        maintenance.compact_grown_at_startup()
    except Exception as exc:
        logger.error(f"Compacting grown database files at startup failed: {exc}", exc_info=True)

    # Initialize database
    from app.services.database import get_database_service
    db = get_database_service()
    logger.info("Database initialized")
    # Runs still marked running were cut off when TIDE last stopped (one pass at startup, no timer).
    from app.services import sync_runs
    sync_runs.mark_interrupted()
    from app.services import db_fatal
    db_fatal.note_startup()

    # 5.0.0 — the boot-time backfill from ``opencti_inventory`` to
    # ``cti_connectors`` has been retired. It was useful for the 4.1.20
    # upgrade path but is now actively harmful: deleting the legacy
    # GraphQL "opencti" connector via the Management UI persists the
    # delete, then this code path silently recreates the row on the
    # next restart. The one-shot migration 47 already covered every
    # historical row; operators on a brand-new install have nothing
    # to migrate. If you need the migration to run again, call
    # ``DatabaseService._backfill_legacy_opencti_to_connectors``
    # explicitly from a maintenance script.

    # Initialize multi-tenant DB routing.
    # Per design (Migration 29), every client owns a physical DB file so that
    # tenant data (rules, baselines, systems, ...) is physically isolated
    # from every other tenant. ``clients.db_filename`` records the file name.
    # Backfill any client with NULL ``db_filename`` so existing installs that
    # predate auto-provisioning catch up on startup, then distribute rules
    # from the shared DB into each tenant DB so the views are populated.
    try:
        from app.services.tenant_manager import (
            refresh_tenant_cache, sync_shared_data, create_tenant_db,
        )
        # Backfill missing tenant DBs (run BEFORE refresh_tenant_cache so the
        # cache picks up the freshly-registered db_filename rows).
        try:
            with db.get_shared_connection() as _conn:
                _missing = _conn.execute(
                    "SELECT id, slug FROM clients WHERE db_filename IS NULL"
                ).fetchall()
            for _cid, _slug in _missing:
                try:
                    create_tenant_db(_cid, _slug, settings.data_dir, settings.db_path)
                except Exception as _e:
                    logger.error(f"Failed to provision tenant DB for {_slug} ({_cid}): {_e}")
            if _missing:
                logger.info(f"Provisioned {len(_missing)} missing tenant DB(s) on startup")
        except Exception as _e:
            logger.warning(f"Tenant DB backfill skipped: {_e}")

        refresh_tenant_cache(settings.data_dir, settings.db_path)
        sync_shared_data(settings.data_dir, settings.db_path)

        # Encrypt credentials stored before encryption (#59).
        try:
            _sealed = db.seal_stored_credentials()
            if _sealed:
                logger.info(f"Encrypted {_sealed} stored credential(s) (data/credentials.key)")
        except Exception as _e:
            logger.error(f"Could not encrypt stored credentials: {_e}")
        try:
            _unreadable = db.unreadable_credentials()
            if _unreadable:
                logger.error(f"{_unreadable} stored credential(s) can't be decrypted with data/credentials.key",
                             extra={"code": errors.T461})
        except Exception as _e:
            logger.warning(f"Could not check the stored credentials can be read: {_e}")

        # The first start with Keycloak in .env makes it the Keycloak integration TIDE signs in with.
        try:
            keycloak_config.import_from_env(db)
        except Exception as _e:
            logger.error(f"Could not take the Keycloak settings from .env (sign-in uses .env's): {_e}")

        # Open every tenant DB once so legacy reference-table copies are dropped.
        try:
            from app.services.tenant_manager import _tenant_db_cache, tenant_context_for
            for _cid in list(_tenant_db_cache):
                with tenant_context_for(_cid), db.get_connection():
                    pass
        except Exception as _e:
            logger.warning(f"Tenant DB warm-up skipped: {_e}")

        # Rule history indexes are rebuilt from their rows at each start (well under a second for
        # most tenants). One missing rows stops DuckDB at the next delete of them and shuts the
        # tenant's database until a restart, so the restart repairs it.
        try:
            from app.services.tenant_manager import _tenant_db_cache, tenant_context_for
            for _cid in list(_tenant_db_cache):
                try:
                    with tenant_context_for(_cid), db.get_connection() as _hc:
                        db.rebuild_history_indexes(_hc)
                except Exception as _e:
                    logger.warning(f"Rule history index rebuild skipped for client {_cid}: {_e}")
        except Exception as _e:
            logger.warning(f"Rule history index rebuild skipped: {_e}")

        # Rule validations moved from a shared JSON file into each tenant DB.
        try:
            from app.services.tenant_manager import import_legacy_validation_file
            import_legacy_validation_file(settings.data_dir)
        except Exception as _e:
            logger.warning(f"Legacy validation import skipped: {_e}")

        # Detection rules are per-tenant since 4.1.13 — there is no shared
        # → tenant copy step on startup. Each tenant repopulates its own
        # rules on its first user-triggered sync. The tenant-side
        # detection_rules schema repair is still useful (handles legacy
        # 23-column tenant DBs from earlier 4.1.x).
        try:
            from app.services.sync import ensure_all_tenant_detection_rules_schemas
            try:
                ensure_all_tenant_detection_rules_schemas()
            except Exception as _e:
                logger.warning(
                    f"Tenant detection_rules schema sweep skipped: {_e}"
                )
        except Exception as _e:
            logger.warning(f"Tenant schema sweep import failed: {_e}")

        # 5.1.2 \u2014 one-time, idempotent re-key of every tenant's rule identities onto Elastic's
        # own portable rule id (see CHANGELOG and DatabaseService.rekey_rule_identities). Must run
        # after the schema sweep above (needs the current detection_rules columns) and before any
        # sync, promotion or validation touches rule identity.
        try:
            from app.services.tenant_manager import rekey_all_tenant_rule_identities
            rekey_all_tenant_rule_identities()
        except Exception as _e:
            logger.warning(f"Tenant rule identity re-key skipped: {_e}")

        # 6.3.1 — the shared threat actors are MITRE's alone; an earlier threat sync merged a
        # client's OpenCTI actors into them, where every client saw them. Rebuilt from MITRE's
        # files when so (nothing to do otherwise).
        try:
            from app.services.sync import rebuild_shared_actors_if_mixed
            rebuild_shared_actors_if_mixed()
        except Exception as _e:
            logger.warning(f"Shared threat actor check skipped: {_e}")

        # 4.1.3 \u2014 startup auth-source banner. Logs (in plain English) what
        # TIDE will use to talk to Kibana on the next sync. Saves operators
        # hours of "is it the env var, the DB record, or the per-tenant
        # mapping?" debugging when a sync 401s in production.
        try:
            from app.services.database import get_database_service as _gdb
            _db_b = _gdb()
            with _db_b.get_shared_connection() as _cb:
                try:
                    _siems = _cb.execute(
                        "SELECT label, kibana_url, "
                        "CASE WHEN api_token_enc IS NULL OR api_token_enc='' "
                        "THEN 0 ELSE 1 END, is_active "
                        "FROM siem_inventory"
                    ).fetchall()
                except Exception:
                    _siems = []
                try:
                    _maps = _cb.execute(
                        "SELECT siem_id, COUNT(DISTINCT client_id) "
                        "FROM client_siem_map GROUP BY siem_id"
                    ).fetchall()
                except Exception:
                    _maps = []
                # Detection rules are per-tenant since 4.1.13 — counting
                # them here at the shared scope no longer makes sense.
                # Per-tenant counts surface in Rule Health when the tenant
                # is active.
                _rules = -1
            _env_url = bool(os.environ.get("ELASTIC_URL"))
            _env_key = bool(os.environ.get("ELASTIC_API_KEY"))
            logger.info(
                "[auth-banner] sync auth source: siem_inventory rows=%d "
                "(active+token+url=%d), env ELASTIC_URL=%s ELASTIC_API_KEY=%s, "
                "shared detection_rules=N/A (per-tenant since 4.1.13), "
                "client_siem_map siems=%d",
                len(_siems),
                sum(1 for _l, _u, _t, _a in _siems if _u and _t and _a),
                _env_url, _env_key, len(_maps),
            )
            for _l, _u, _t, _a in _siems:
                logger.info(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure # whether a token is set, never the token
                    "[auth-banner]   SIEM '%s' active=%s url=%s token_present=%s",
                    _l, bool(_a), _u, bool(_t),
                )
            if not _siems and not (_env_url and _env_key):
                logger.warning(
                    "[auth-banner] NO sync credentials configured. Add a SIEM "
                    "via Management UI, or set ELASTIC_URL+ELASTIC_API_KEY env "
                    "vars (legacy <=4.0.9 only). Run "
                    "`docker exec tide-app python -m app.scripts.diag_sync` "
                    "for a full diagnostic."
                )

            # 4.1.4 \u2014 walk every client_siem_map row and verify the configured
            # ``space`` actually exists on the SIEM's Kibana. The single most
            # common 4.1.x outage cause was an operator typing the role
            # ('production'/'staging') into the space field, producing
            # ``/s/production/api/...`` URLs that 404'd silently. Caught here
            # at startup the operator sees the bad row before they ever click
            # Sync. Cached per-SIEM so a 50-mapping deployment makes one HTTP
            # call per unique Kibana, not one per mapping.
            try:
                from app.api.management import _list_kibana_spaces as _lks
                with _db_b.get_shared_connection() as _cb2:
                    _all_maps = _cb2.execute(
                        "SELECT m.client_id, m.siem_id, m.name, "
                        "m.space, c.name "
                        "FROM client_siem_map m "
                        "LEFT JOIN clients c ON c.id = m.client_id"
                    ).fetchall()
                _bad = 0
                for _cid, _sid, _dest_name, _sp, _cname in _all_maps:
                    _real = _lks(_db_b, _sid)
                    if _real is None:
                        continue  # unreachable Kibana \u2014 don't double-warn
                    if (_sp or "default") not in _real:
                        _bad += 1
                        logger.warning(
                            "[auth-banner] BAD MAPPING client='%s' (%s) "
                            "siem=%s destination=%r space=%r is NOT a Kibana space "
                            "on this instance. Real spaces: %s. Sync will "
                            "404 against /s/%s/api/...",
                            _cname or "?", str(_cid)[:8], str(_sid)[:8],
                            _dest_name, _sp, sorted(_real), _sp,
                        )
                if _all_maps and _bad == 0:
                    logger.info(
                        "[auth-banner] all %d client_siem_map rows reference "
                        "real Kibana spaces.", len(_all_maps),
                    )
            except Exception as _e:
                logger.warning(f"[auth-banner] space-validity check skipped: {_e}")
        except Exception as _e:
            logger.warning(f"Auth-source banner skipped: {_e}")
    except Exception as e:
        logger.warning(f"Tenant cache init failed (legacy single-DB mode): {e}")

    
    # Pre-load Sigma rules cache to avoid slow first page load
    # This takes ~6 seconds but happens during startup, not during user request
    try:
        from app import sigma_helper
        rules_count = len(sigma_helper.load_all_rules())
        logger.info(f"Sigma rules pre-loaded: {rules_count} rules cached")
    except Exception as e:
        logger.warning(f"Failed to pre-load Sigma rules: {e}")

    # Warm up Sigma backends / pipelines so first conversion is instant
    try:
        sigma_helper.warm_up_backends()
    except Exception as e:
        logger.warning(f"Sigma backend warm-up failed (non-fatal): {e}")
    
    # Detection-rule sync is per-tenant since 4.1.13 — triggered ONLY by
    # user actions (manual Sync button, post-promote refresh, post-deploy
    # refresh). The previous global startup task and APScheduler interval
    # job were removed because they iterated every SIEM × every space and
    # had no tenant context, which broke the new "rules live in the
    # tenant DB" model. Other scheduled jobs (rule-log export below) are
    # unchanged.
    
    # Schedule rule log export and backup jobs
    try:
        _schedule_rule_log_job(db)
        _schedule_backup_job()
        _schedule_maintenance_job()
        scheduler.start()
        logger.info("Scheduler started (rule-log export, backups and the maintenance window; sync is otherwise on demand)")
    except Exception as exc:
        logger.error(f"Rule-log export scheduler failed to start: {exc}", exc_info=True,
                     extra={"code": errors.T560})

    # Say plainly, once, if a background service isn't running: TIDE works without them, but
    # what they do stops happening (Diagnostics → "Background services not running" shows it too).
    for name, consequence in background_services_down():
        logger.error(f"Background service not running: {name}. {consequence}", extra={"code": errors.T560})
    from app.services import diagnostics as _diagnostics
    _diagnostics.background_status = background_services
    # From here, a DuckDB fatal error restarts TIDE rather than leaving that client failing (db_fatal);
    # not during startup, so an error there can't start a restart loop.
    db_fatal.enable_restart()

    yield

    # Shutdown
    scheduler.shutdown()
    try:
        apm_client = getattr(app.state, "apm_client", None)
        if apm_client:
            apm_client.close()
    except Exception as exc:  # pragma: no cover
        logger.warning(f"Elastic APM client close failed: {exc}")
    # 4.1.0 P3 — close all pooled DuckDB connections so the file locks
    # are released cleanly before uvicorn exits.
    try:
        from app.services.connection_pool import get_pool
        get_pool().close_all()
    except Exception as exc:  # pragma: no cover
        logger.warning(f"ConnectionPool close_all failed: {exc}")
    logger.info("TIDE shutdown complete")


def background_services() -> list:
    """TIDE's background services (CLAUDE.md Hard Stop 6), each as
    ``(name, running, detail, what stops when it isn't running)``."""
    return [
        ("Rule-log export and backup schedule", bool(scheduler.running),
         f"{len(scheduler.get_jobs())} job(s) scheduled" if scheduler.running else "not started",
         "Rule logs won't be exported and backups won't run on their schedule; Export now and Back up now still work."),
    ]


def background_services_down() -> list:
    """``(name, consequence)`` for each background service that isn't running."""
    return [(name, consequence) for name, running, _detail, consequence in background_services() if not running]


def _schedule_rule_log_job(db=None):
    """Schedule (or reschedule) the daily rule-log export jobs.

    v4.0.8+ model: configuration lives on ``siem_inventory`` rows. We register
    one cron job per logging-enabled SIEM, each firing at its own ``log_schedule``
    HH:MM with its ``id`` bound so the export only writes that SIEM's directory.
    Falls back to the legacy global (``app_settings.rule_log_enabled`` /
    ``rule_log_schedule``) only when no SIEM has logging turned on, so existing
    pre-migration deployments keep working.
    """
    try:
        if db is None:
            from app.services.database import get_database_service
            db = get_database_service()

        # Tear down every previously-registered rule-log job (per-SIEM and
        # legacy) so a stale schedule can't survive a config change.
        for job in list(scheduler.get_jobs()):
            if job.id == "rule_log_export" or job.id.startswith("rule_log_export_"):
                try:
                    scheduler.remove_job(job.id)
                except Exception:
                    pass

        # ---- Per-SIEM scheduling (preferred) ----
        per_siem = []
        try:
            per_siem = db.list_logging_enabled_siems() or []
        except Exception as exc:
            logger.warning(f"list_logging_enabled_siems failed, scheduler falling back to legacy: {exc}")

        if per_siem:
            scheduled = 0
            for siem in per_siem:
                sid = siem.get("id")
                label = siem.get("label") or sid or "siem"
                schedule_time = (siem.get("log_schedule") or "00:00").strip() or "00:00"
                parts = schedule_time.split(":")
                try:
                    hour = int(parts[0]) if len(parts) > 0 else 0
                    minute = int(parts[1]) if len(parts) > 1 else 0
                except ValueError:
                    logger.warning(
                        f"SIEM '{label}' has invalid log_schedule '{schedule_time}', defaulting to 00:00"
                    )
                    hour, minute = 0, 0

                job_id = f"rule_log_export_{sid}"
                scheduler.add_job(
                    _run_rule_log_export,
                    "cron",
                    hour=hour,
                    minute=minute,
                    id=job_id,
                    replace_existing=True,
                    kwargs={"siem_id": sid},
                )
                scheduled += 1
                logger.info(
                    f"Rule log export scheduled for SIEM '{label}' at {hour:02d}:{minute:02d}"
                )
            logger.info(f"Rule log scheduler installed {scheduled} per-SIEM job(s)")
            return

        # ---- Legacy global path (back-compat) ----
        app_settings = db.get_all_settings()
        enabled = app_settings.get("rule_log_enabled", "false").lower() == "true"
        schedule_time = app_settings.get("rule_log_schedule", "00:00")

        if enabled:
            parts = schedule_time.split(":")
            try:
                hour = int(parts[0]) if len(parts) > 0 else 0
                minute = int(parts[1]) if len(parts) > 1 else 0
            except ValueError:
                hour, minute = 0, 0

            scheduler.add_job(
                _run_rule_log_export,
                "cron",
                hour=hour,
                minute=minute,
                id="rule_log_export",
                replace_existing=True,
            )
            logger.info(f"Rule log export scheduled at {schedule_time} (legacy global mode)")
        else:
            logger.info("Rule log export disabled (no per-SIEM config and global flag is off)")
    except Exception as e:
        logger.warning(f"Could not schedule rule log job: {e}")


def _run_rule_log_export(siem_id=None):
    """Synchronous wrapper for rule log export (called by scheduler).

    ``siem_id`` is bound by ``_schedule_rule_log_job`` for per-SIEM jobs so the
    export only writes that SIEM's directory; left ``None`` for the legacy
    global job.
    """
    try:
        from app.services.database import get_database_service
        from app.services.rule_logger import run_rule_log_export
        db = get_database_service()
        run_rule_log_export(db, siem_id=siem_id)
    except Exception as e:
        logger.error(f"Rule log export failed: {e}")


def reschedule_rule_log_job():
    """Public function to reschedule rule log job (called from settings API)."""
    _schedule_rule_log_job()


def _schedule_backup_job():
    """(Re)schedule the daily backup (Management -> Backups, app.services.backups), or remove it
    when backups are off, or when the maintenance window runs the backup instead. CLAUDE.md Hard
    Stop 6 (b)."""
    from app.services import backups, maintenance
    try:
        if scheduler.get_job("tide_backup"):
            scheduler.remove_job("tide_backup")
        schedule = backups.get_schedule()
        if not schedule["enabled"]:
            logger.info("Scheduled backups are off")
            return
        if maintenance.takes_backup():
            logger.info("Backups run in the maintenance window, not on their own schedule")
            return
        hour, minute = (int(x) for x in schedule["time"].split(":"))
        scheduler.add_job(_run_scheduled_backup, "cron", hour=hour, minute=minute, id="tide_backup", replace_existing=True)
        logger.info(f"Backup scheduled daily at {hour:02d}:{minute:02d}, keeping {schedule['keep']}")
    except Exception as e:
        logger.warning(f"Could not schedule backups: {e}")


def _run_scheduled_backup():
    from app.services import backups
    from app.services.database import get_database_service
    backups.run_now(get_database_service(), trigger="scheduled", by="schedule")


def reschedule_backup_job():
    """Called when the backup settings are saved."""
    _schedule_backup_job()


# ── The maintenance window (#82, app.services.maintenance; CLAUDE.md Hard Stop 6 (c)) ──

def _schedule_maintenance_job():
    """(Re)schedule the out-of-hours maintenance window on its days and time, or remove it when it
    is off; and the restart it announced, if TIDE restarted before it was due."""
    from app.services import maintenance
    try:
        if scheduler.get_job("tide_maintenance"):
            scheduler.remove_job("tide_maintenance")
        schedule = maintenance.get_schedule()
        if schedule["enabled"] and schedule["days"]:
            hour, minute = (int(x) for x in schedule["time"].split(":"))
            scheduler.add_job(_run_maintenance_window, "cron", day_of_week=",".join(schedule["days"]), hour=hour,
                              minute=minute, id="tide_maintenance", replace_existing=True,
                              kwargs={"trigger": "scheduled", "by": "maintenance window"})
            logger.info(f"Maintenance window scheduled: {maintenance.summary(schedule)}")
        else:
            logger.info("The maintenance window is off")
        due = maintenance.stale_restart()
        if due:
            schedule_maintenance_restart(due)
    except Exception as e:
        logger.warning(f"Could not schedule the maintenance window: {e}")


def reschedule_maintenance_job():
    """Called when the maintenance window is saved: its own job, and the backup it may take over."""
    _schedule_maintenance_job()
    _schedule_backup_job()


def schedule_maintenance_restart(when) -> None:
    """The restart the window announced (or a delay moved), at ``when``; None cancels it."""
    if scheduler.get_job("tide_maintenance_restart"):
        scheduler.remove_job("tide_maintenance_restart")
    if when is not None:
        scheduler.add_job(_maintenance_restart, "date", run_date=when, id="tide_maintenance_restart",
                          replace_existing=True)
        logger.info(f"Maintenance restart at {when:%Y-%m-%d %H:%M}")


def _maintenance_restart():
    from app.services import db_fatal, maintenance
    maintenance.request_restart(db_fatal.restart)


async def _run_maintenance_window(trigger: str = "scheduled", by: str = "maintenance window"):
    """The window's steps (maintenance.run): each client synced as the Sync button does, one after
    another, then the backup, then the files to compact and the restart it announces."""
    import asyncio
    from app.services import backups, maintenance, sync_runs
    from app.services.connection_pool import get_pool
    from app.services.database import get_database_service
    db = get_database_service()
    loop = asyncio.get_running_loop()

    def clients():
        return [c for c in sorted(db.list_clients(), key=lambda c: (c.get("name") or "").lower())
                if db.get_client_siems(c["id"])]

    async def sync_client(client_id: str) -> dict:
        job_id = _start_sync_job(client_id, actor=by, trigger="maintenance", scope={"checks": True})
        await scheduled_sync(client_id=client_id, job_id=job_id)
        run = next((r for r in sync_runs.recent([client_id], kind="rules", limit=5) if r["id"] == job_id), None) or {}
        return {"status": run.get("status") or "success", "detail": run.get("error") or ""}

    async def backup() -> dict:
        return await loop.run_in_executor(None, lambda: backups.run_now(db, trigger="maintenance", by=by))

    def measure_all() -> list:
        out = []
        for d in backups._databases(db):
            with get_pool().acquire(str(d["path"])) as conn:
                out.append(maintenance.reclaimable(str(d["path"]), conn, maintenance.RECLAIM_PCT))
        return out

    async def measure_files() -> list:
        return await loop.run_in_executor(None, measure_all)

    return await maintenance.run(db, trigger=trigger, by=by, clients=clients, sync_running=sync_running,
                                 sync_client=sync_client, backup=backup, measure_files=measure_files,
                                 schedule_restart=schedule_maintenance_restart)


class AuthMiddleware(BaseHTTPMiddleware):
    """
    Middleware to enforce authentication on protected routes.
    Redirects to /login if not authenticated.
    Also adds cache-control headers for HTML pages.
    Enforces page-level RBAC permissions.
    
    For HTMX requests:
    - Uses HX-Trigger to signal auth state changes
    - Avoids full page redirects that break partial swaps
    """
    
    # Routes that don't require authentication
    PUBLIC_PATHS = {
        "/health",
        "/login",
        "/logout",
        "/auth/login",
        "/auth/callback",
        "/auth/logout",
        "/auth/refresh",
        "/auth/local-login",
        "/static",
        "/api/docs",
        "/api/redoc",
        "/openapi.json",
        "/api/external",
        "/csp-report",          # browsers report Content-Security-Policy violations, sign-in page too
    }
    
    # URL path → the permission group (app/services/permissions.py) a role needs Read on to open it;
    # the most specific entry wins, "*" matching one path segment. What a path needs Write on, for
    # POST/PUT/DELETE/PATCH, is in API_WRITE_RESOURCE_MAP. Paths in neither are open to anyone signed
    # in, and each route checks its own (Management and a client's page: ADMIN; Diagnostics: SUPPORT
    # or a super admin; a player's Simulation: its players; Profile: the user themself).
    PATH_RESOURCE_MAP = {
        "/": "overview",
        "/dashboard": "overview",
        "/api/dashboard": "overview",
        "/api/home": "overview",              # making a dashboard one's own Home: Read is enough (it is no write to the dashboard)
        "/systems": "coverage",
        "/baselines": "coverage",
        "/backlog": "coverage",
        "/cve-overview": "coverage",
        "/api/backlog": "coverage",
        "/api/inventory": "coverage",
        "/api/blind-spots": "coverage",       # known gap / N/A marks on a system's techniques
        "/api/baselines": "coverage",
        "/api/heatmap/generate-baseline": "coverage",   # Create baseline on Threat Landscape and the heatmap
        # Rule Monitoring is Rule Health's: whoever can see rules sees what needs action. Move,
        # Duplicate, Compare, Merge and Restore are the rule window's (/api/promotion).
        "/rules": "rules",
        "/rule-monitoring": "rules",
        "/api/rules": "rules",
        "/api/rule-monitoring": "rules",
        "/api/promotion": "rules",
        "/rule-tuning": "tuning",
        "/api/rule-tuning": "tuning",
        "/sigma": "libraries",
        "/elastic": "libraries",
        "/hunting": "libraries",
        "/api/sigma": "libraries",
        "/api/elastic": "libraries",
        "/api/hunting": "libraries",
        "/threats": "threats",
        "/heatmap": "threats",
        "/mitre": "threats",
        "/api/threats": "threats",
        "/api/heatmap": "threats",
        "/api/mitre/grid": "threats",
        "/api/mitre/window": "threats",
        "/simulations": "simulations",
        "/api/simulations": "simulations",
        "/settings/docs": "docs",
        "/settings/changelog": "docs",
    }

    # Each route of these checks its own group: bulk edit asks Detection rules for what changes rules
    # and Rule Tuning for what tunes them (app/api/bulk_edit.py).
    ROUTE_CHECKS = ""

    API_WRITE_RESOURCE_MAP = {
        "/api/dashboard": "overview",
        "/api/inventory": "coverage",
        "/api/blind-spots": "coverage",
        "/api/baselines": "coverage",
        "/api/heatmap/generate-baseline": "coverage",
        "/api/rules": "rules",
        "/api/rules/bulk-edit": ROUTE_CHECKS,
        "/api/rule-monitoring": "rules",
        # Raising a GitLab issue, and muting and unmuting Rule Monitoring's findings, are tuning (#133).
        "/api/rule-monitoring/gitlab-": "tuning",
        "/api/rule-monitoring/mute": "tuning",
        "/api/rule-monitoring/unmute": "tuning",
        "/api/promotion": "rules",
        "/api/rule-tuning": "tuning",
        "/api/sigma": "libraries",
        "/api/elastic": "libraries",
        "/api/threats": "threats",
        "/api/heatmap": "threats",
        "/api/simulations": "simulations",    # start, end, clean up and clear a simulation
    }

    # A user's own session and account, not the page whose API they sit under: anyone signed in
    # may use them, whatever their role on that page. Each route checks its own limits (switch
    # only to a client you belong to; change only your own email or password).
    SELF_SERVICE_PATHS = {
        "/api/clients/switch",
        "/api/settings/profile/email",
        "/api/settings/profile/password",
        "/api/settings/profile/display-name",
        "/api/settings/profile/avatar",
    }

    # While an admin's reset waits to be changed (User.must_change_password), a session reaches this
    # page and its own settings only (/api/settings/profile/...: the password, name, email, picture).
    PASSWORD_CHANGE_PAGE = _PASSWORD_CHANGE_PAGE

    @staticmethod
    def carry_token(request: Request, token: str) -> None:
        """Let the rest of this request see the access token TIDE has just renewed. The new one reaches
        the browser only with the response; the route's own user (deps.get_current_user) is read from
        this request's cookies, which still hold the old one, so without this it found no user, and a
        page treats no user as full access on the default client."""
        headers = request.scope["headers"]
        raw = next((v for k, v in headers if k == b"cookie"), b"").decode("latin-1")
        parts = [p.strip() for p in raw.split(";") if p.strip() and not p.strip().startswith("access_token=")]
        cookie = "; ".join(parts + [f"access_token={token}"]).encode("latin-1")
        request.scope["headers"] = [(k, v) for k, v in headers if k != b"cookie"] + [(b"cookie", cookie)]

    @staticmethod
    def resource_for(path: str, table: Dict[str, str]) -> Optional[str]:
        """The resource guarding ``path``: an exact entry, else the most specific entry it starts
        with ("*" matching one path segment). None if nothing guards it."""
        if path in table:
            return table[path]
        best, best_len = None, -1
        for prefix, res in table.items():
            if prefix == "/":
                continue
            pattern = "^" + "[^/]+".join(re.escape(part) for part in prefix.split("*"))
            if re.match(pattern, path) and len(prefix) > best_len:
                best, best_len = res, len(prefix)
        return best

    async def dispatch(self, request: Request, call_next):
        settings = get_settings()
        path = request.url.path
        is_htmx = request.headers.get("HX-Request") == "true"
        is_api = path.startswith("/api/")
        
        # Helper to add cache headers for HTML responses
        async def add_cache_headers(response):
            content_type = response.headers.get("content-type", "")
            if "text/html" in content_type and not path.startswith("/static"):
                response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
                response.headers["Pragma"] = "no-cache"
                response.headers["Expires"] = "0"
            return response

        def _scope_user_to_active_client(user):
            """Load roles and permissions for the tenant selected by this request."""
            if not user:
                return user
            from app.api.deps import scope_user_to_request_client
            from app.services.database import get_database_service

            db = get_database_service()
            return scope_user_to_request_client(request, user, db=db)
        
        def _check_page_permission(user):
            """Check if user has permission to access this path. Returns 403 response or None."""
            if user and user.must_change_password and path != self.PASSWORD_CHANGE_PAGE \
                    and not path.startswith("/api/settings/profile/"):
                # Anything else goes to Profile, to choose a new password; an API call is refused.
                if is_api and not is_htmx:
                    return errors.json_response(request, errors.A403, "Choose a new password first: "
                                                "an admin reset yours.", 403)
                if is_htmx:
                    from fastapi.responses import Response
                    resp = Response(content="", status_code=200)
                    resp.headers["HX-Redirect"] = self.PASSWORD_CHANGE_PAGE
                    return resp
                return RedirectResponse(url=self.PASSWORD_CHANGE_PAGE, status_code=302)
            if path in self.SELF_SERVICE_PATHS:
                return None
            user = _scope_user_to_active_client(user)
            if not user or user.is_superadmin:
                return None
            if user.active_client_id and user.is_admin(user.active_client_id):
                return None
            # Page-level read check (sub-paths too: /systems/123 → coverage)
            resource = self.resource_for(path, self.PATH_RESOURCE_MAP)
            if resource and not user.can_read(resource):
                # On no client yet (a single sign-on user no mapping, and no admin, has put on one):
                # Home says so; any other client page goes there (#133).
                from app.services.database import get_database_service
                if not get_database_service().get_user_client_ids(user.id):
                    if path == "/":
                        return None
                    if is_api and not is_htmx:
                        return errors.json_response(request, errors.A403, "You aren't a member of a client yet.", 403)
                    if is_htmx:
                        from fastapi.responses import Response
                        resp = Response(content="", status_code=200)
                        resp.headers["HX-Redirect"] = "/"
                        return resp
                    return RedirectResponse(url="/", status_code=302)
                if is_htmx:
                    from fastapi.responses import Response
                    resp = Response(content="", status_code=200)
                    resp.headers["HX-Redirect"] = "/"
                    return resp
                if is_api:
                    return errors.json_response(request, errors.A403, "Insufficient permissions", 403)
                return errors.bare_page(request, errors.A403, "You don't have access to this page.", 403)
            # API write check (POST/PUT/DELETE)
            if is_api and request.method in ("POST", "PUT", "DELETE", "PATCH"):
                res = self.resource_for(path, self.API_WRITE_RESOURCE_MAP)
                if res and not user.can_write(res):
                    return errors.json_response(request, errors.A403, "Write access denied", 403)
            return None
        
        # Skip auth check if disabled (but still add cache headers)
        if settings.auth_disabled:
            response = await call_next(request)
            return await add_cache_headers(response)
        
        # Check if path is public
        if any(path.startswith(p) for p in self.PUBLIC_PATHS):
            response = await call_next(request)
            return await add_cache_headers(response)
        
        # Check for access token in cookie
        access_token = request.cookies.get("access_token")
        refresh_token = request.cookies.get("refresh_token")
        session_token = request.cookies.get("session_token")
        
        # Build login URL for redirects
        return_url = str(request.url.path)
        if request.url.query:
            return_url += f"?{request.url.query}"
        login_url = f"/login?next={return_url}"

        def _unauthorized_response(reason: str):
            if is_api:
                return errors.json_response(request, errors.A401, "Authentication required", 401,
                                            reason=reason, login=login_url)
            if is_htmx:
                from fastapi.responses import Response
                response = Response(content="", status_code=200)
                response.headers["HX-Redirect"] = login_url
                return response
            return RedirectResponse(url=login_url, status_code=302)
        
        if not access_token:
            # Prefer a valid local session before attempting any SSO token refresh.
            if session_token:
                from app.services.auth import get_auth_service
                auth_service = get_auth_service()
                user = auth_service.get_user_from_session(session_token)
                if user:
                    logger.debug(f"Local session valid for user: {user.username}, path: {path}")
                    perm_resp = _check_page_permission(user)
                    if perm_resp:
                        return perm_resp
                    response = await call_next(request)
                    return await add_cache_headers(response)

            # No access_token cookie — try refresh before redirecting to login
            if refresh_token:
                logger.info(f"No access token but refresh token exists for path: {path}, attempting refresh...")
                from app.services.auth import get_auth_service
                auth_service = get_auth_service()
                new_tokens = await auth_service.refresh_token(refresh_token)
                if new_tokens:
                    new_access_token = new_tokens.get("access_token")
                    user = auth_service.get_user_from_token(new_access_token)
                    if user:
                        logger.info(f"Silent refresh successful for {user.username}, continuing to {path}")
                        self.carry_token(request, new_access_token)
                        perm_resp = _check_page_permission(user)
                        if perm_resp:
                            return perm_resp
                        response = await call_next(request)
                        response = await add_cache_headers(response)
                        use_secure = settings.app_url.startswith("https://")
                        response.set_cookie(
                            key="access_token",
                            value=new_tokens["access_token"],
                            httponly=True,
                            secure=use_secure,
                            samesite="lax",
                            max_age=new_tokens.get("expires_in", 3600),
                        )
                        if "refresh_token" in new_tokens:
                            response.set_cookie(
                                key="refresh_token",
                                value=new_tokens["refresh_token"],
                                httponly=True,
                                secure=use_secure,
                                samesite="lax",
                                max_age=new_tokens.get("refresh_expires_in", 86400),
                            )
                        return response
                    else:
                        logger.warning("Refresh succeeded but new token failed validation")
                else:
                    logger.warning(f"Refresh token also failed for path: {path}")
            
            # No token and no valid refresh - redirect to login
            logger.info(f"No valid tokens for path: {path}, redirecting to login (is_htmx={is_htmx})")
            return _unauthorized_response("missing_or_invalid_tokens")
        
        # Token exists - validate it
        from app.services.auth import get_auth_service
        auth_service = get_auth_service()
        
        logger.debug(f"Validating token for path: {path}, is_htmx: {is_htmx}")
        user = auth_service.get_user_from_token(access_token)

        local_session_user = None
        if session_token:
            local_session_user = auth_service.get_user_from_session(session_token)

        if user is None and local_session_user:
            logger.info(
                f"Access token invalid for path: {path}; preferring local session for user: {local_session_user.username}"
            )
            perm_resp = _check_page_permission(local_session_user)
            if perm_resp:
                return perm_resp
            response = await call_next(request)
            return await add_cache_headers(response)
        
        # If token is invalid/expired, or about to expire soon, try to refresh
        new_tokens = None
        should_refresh = (user is None) or (user and refresh_token and auth_service.token_expires_soon(access_token, 60))
        
        if should_refresh and refresh_token:
            reason = "expired/invalid" if user is None else "expiring soon"
            logger.info(f"Access token {reason} for path: {path}, attempting refresh...")
            new_tokens = await auth_service.refresh_token(refresh_token)
            
            if new_tokens:
                # Validate the new access token
                new_access_token = new_tokens.get("access_token")
                user = auth_service.get_user_from_token(new_access_token)
                if user:
                    logger.info(f"Token refresh successful for user: {user.username}")
                    self.carry_token(request, new_access_token)
                else:
                    logger.warning("Refreshed token also failed validation")
                    new_tokens = None
        
        if user is None:
            # If Keycloak token is stale but a local session is valid, allow local auth to continue.
            if local_session_user:
                logger.info(f"Falling back to local session for user: {local_session_user.username}, path: {path}")
                perm_resp = _check_page_permission(local_session_user)
                if perm_resp:
                    return perm_resp
                response = await call_next(request)
                return await add_cache_headers(response)

            logger.warning(f"Token validation FAILED for path: {path}, is_htmx: {is_htmx}, redirecting to login")
            
            # Token invalid - redirect to login
            # Must use same attributes as when setting the cookies for proper deletion
            use_secure = settings.app_url.startswith("https://")
            
            if is_htmx:
                from fastapi.responses import Response
                response = Response(content="", status_code=200)
                # Use HX-Redirect for clean navigation
                response.headers["HX-Redirect"] = login_url
                # Clear invalid cookies with proper attributes
                response.delete_cookie(
                    key="access_token",
                    path="/",
                    httponly=True,
                    secure=use_secure,
                    samesite="lax",
                )
                response.delete_cookie(
                    key="refresh_token",
                    path="/",
                    httponly=True,
                    secure=use_secure,
                    samesite="lax",
                )
                return response

            if is_api:
                response = errors.json_response(request, errors.A401, "Authentication required", 401,
                                                reason="token_validation_failed", login=login_url)
                response.delete_cookie(
                    key="access_token",
                    path="/",
                    httponly=True,
                    secure=use_secure,
                    samesite="lax",
                )
                response.delete_cookie(
                    key="refresh_token",
                    path="/",
                    httponly=True,
                    secure=use_secure,
                    samesite="lax",
                )
                return response
            
            response = RedirectResponse(url=login_url, status_code=302)
            response.delete_cookie(
                key="access_token",
                path="/",
                httponly=True,
                secure=use_secure,
                samesite="lax",
            )
            response.delete_cookie(
                key="refresh_token",
                path="/",
                httponly=True,
                secure=use_secure,
                samesite="lax",
            )
            return response
        
        logger.debug(f"Token valid for user: {user.username}, path: {path}")
        
        # Check page-level permissions
        perm_resp = _check_page_permission(user)
        if perm_resp:
            return perm_resp
        
        # Token is valid, proceed
        response = await call_next(request)
        response = await add_cache_headers(response)
        
        # If we refreshed the token, update cookies on the response
        if new_tokens:
            use_secure = settings.app_url.startswith("https://")
            response.set_cookie(
                key="access_token",
                value=new_tokens["access_token"],
                httponly=True,
                secure=use_secure,
                samesite="lax",
                max_age=new_tokens.get("expires_in", 3600),
            )
            if "refresh_token" in new_tokens:
                response.set_cookie(
                    key="refresh_token",
                    value=new_tokens["refresh_token"],
                    httponly=True,
                    secure=use_secure,
                    samesite="lax",
                    max_age=new_tokens.get("refresh_expires_in", 86400),
                )
            logger.info(f"Updated cookies with refreshed tokens for {user.username}")
        
        return response


def create_app() -> FastAPI:
    """Application factory."""
    settings = get_settings()
    
    app = FastAPI(
        title="TIDE",
        description="Threat Informed Detection Engine",
        version=settings.tide_version,
        lifespan=lifespan,
        docs_url="/api/docs" if settings.debug else None,
        redoc_url="/api/redoc" if settings.debug else None,
        # Swagger UI's OAuth2 redirect page lives with the docs (FastAPI's default is /docs/...).
        swagger_ui_oauth2_redirect_url="/api/docs/oauth2-redirect",
    )
    
    # Add authentication middleware
    app.add_middleware(AuthMiddleware)

    # 4.1.0 P1: RequestContextMiddleware allocates the request_id, populates
    # the structured-logging contextvar, sets X-Request-ID, and emits one
    # tide.perf JSON line per request. Added LAST so it wraps the rest
    # outermost (Starlette middleware order: last-added = outermost). All
    # subsequent log records — including those emitted by AuthMiddleware and
    # the route handler — automatically inherit the request id, route, method,
    # plus the user_id / client_id that get_active_client backfills.
    app.add_middleware(RequestContextMiddleware)

    # Header-only middleware: the perf logging itself moved to
    # RequestContextMiddleware (above). This pass remains so DevTools still
    # sees Server-Timing and the Migration 37 advisory header continues to be
    # surfaced on every non-static response.
    @app.middleware("http")
    async def timing_middleware(request: Request, call_next):
        import time as _time
        path = request.url.path
        start = _time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (_time.perf_counter() - start) * 1000
        if not path.startswith("/static"):
            response.headers["Server-Timing"] = f"total;dur={elapsed_ms:.1f}"
            if elapsed_ms > 500:
                logger.warning(f"Slow request: {request.method} {path} took {elapsed_ms:.0f}ms")
            # 4.0.13 Migration 37 advisory header: surfaces the same "resync
            # required after upgrade" notice that the UI banner shows, so
            # external API consumers (sync_to_sigea, custom integrations,
            # CLI scripts, future SDK) can detect the empty post-migration
            # state without scraping HTML. The header is omitted entirely
            # when no resync is required so legacy clients don't see noise.
            try:
                from app.services.tenant_manager import get_tenant_db_path as _gtp
                if _gtp() is not None and migration37_resync_required():
                    response.headers["X-TIDE-Resync-Required"] = "1"
                    response.headers["X-TIDE-Resync-Reason"] = (
                        "migration-37: detection_rules wiped on upgrade to "
                        "4.0.13; trigger POST /api/admin/sync to repopulate"
                    )
            except Exception:
                pass
        return response
    
    # Failed requests (#117, app/services/errors.py). Every failure carries an error code: in the
    # answer (JSON's "code", or the alert app.js turns into a toast), in X-TIDE-Error-Code and in the
    # log. A 5xx also says its reference, the request id (X-TIDE-Error-Id), which finds its log line.
    from fastapi.encoders import jsonable_encoder
    from fastapi.exceptions import RequestValidationError
    from starlette.exceptions import HTTPException as StarletteHTTPException

    def _page_user(request: Request):
        """The signed-in user, for an error page's sidebar; None when that can't be told."""
        try:
            from app.services.auth import get_auth_service
            auth = get_auth_service()
            if settings.auth_disabled:
                return auth.get_dev_user()
            if request.cookies.get("session_token"):
                user = auth.get_user_from_session(request.cookies["session_token"])
                if user:
                    from app.api.deps import scope_user_to_request_client
                    return scope_user_to_request_client(request, user)
        except Exception:
            pass
        return None

    def _error_page(request: Request, code, why: str, status: int):
        """A failure as TIDE's own page (the Not Found page's), or a bare one when that can't be drawn."""
        ref = errors.request_id(request)
        try:
            page = render_template("pages/core/placeholder.html", request, {
                "user": _page_user(request), "active_page": "", "page_title": "Something went wrong",
                "page_subtitle": " ".join(why.split()).rstrip(" .") + ".",
                "error": {"code": code.code, "fix": code.fix, "reference": ref if status >= 500 and ref != "-" else None},
            })
            page.status_code = status
            return page
        except Exception:
            logger.warning("Could not draw the error page", exc_info=True)
            return errors.bare_page(request, code, why, status)

    def _request_fields(request: Request) -> dict:
        """The request's id, client and user for a log line written here: the request's own logging
        context has ended by the time an unhandled exception reaches its handler."""
        ctx = getattr(request.state, "tide_log_ctx", None) or {}
        return {k: ctx.get(k, "-") for k in ("request_id", "client_id", "user_id", "route", "method")}

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        if isinstance(exc, StarletteHTTPException):
            # Let the dedicated handler below take it (auth redirects etc.).
            raise exc
        code = errors.classify(exc)
        # A TideError with a 4xx code is a refusal, not a failure; anything else is logged, a write
        # conflict (D409) too, so Diagnostics counts how often it happens.
        if not (isinstance(exc, errors.TideError) and (code.status or 500) < 500):
            first = (str(exc).strip().splitlines() or [""])[0][:200]
            error_log(f"Unexpected error ({code}) on {request.method} {request.url.path}: {type(exc).__name__}"
                      + (f": {first}" if first else ""), exc=exc, code=code, event="unhandled_exception",
                      path=request.url.path, **_request_fields(request))
        return errors.response(request, code, errors.reason(exc, code), page=_error_page)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        # FastAPI's own answer, a list of what was wrong, stays the JSON's "detail".
        return errors.response(request, errors.T422, errors.invalid_fields(exc.errors()), 422,
                               detail=jsonable_encoder(exc.errors()), page=_error_page)

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        code = errors.classify(exc)
        if exc.status_code == 401 and not request.url.path.startswith("/api/external"):
            login_url = f"/login?next={request.url.path}"
            if request.headers.get("HX-Request"):
                response = HTMLResponse(content="", status_code=200)
                response.headers["HX-Redirect"] = login_url
                return response
            return RedirectResponse(url=login_url, status_code=302)

        # Unknown browser pages get the app's "Not Found" page instead of bare JSON/HTML.
        if exc.status_code == 404 and errors.is_page(request):
            try:
                page = render_template(
                    "pages/core/placeholder.html",
                    request,
                    {
                        "user": _page_user(request),
                        "active_page": "",
                        "page_title": "Page Not Found",
                        "page_subtitle": "No page exists at this address.",
                    },
                )
                page.status_code = 404
                page.headers.update(errors.error_headers(code, request))
                return page
            except Exception:
                logger.warning("Could not render the 404 page", exc_info=True)

        if exc.status_code >= 500:
            error_log(f"Refused ({code}) {request.method} {request.url.path}: {exc.detail}", code=code,
                      event="http_error", path=request.url.path, **_request_fields(request))
        return errors.response(request, code, errors.reason(exc, code), exc.status_code, detail=exc.detail,
                               headers=getattr(exc, "headers", None), page=_error_page)
    
    # Mount static files. TIDE's fonts (static/fonts) go out as fonts, not as unknown files.
    import mimetypes
    mimetypes.add_type("font/woff2", ".woff2")
    static_path = os.path.join(os.path.dirname(__file__), "static")
    app.mount("/static", StaticFiles(directory=static_path), name="static")

    # 4.1.0 P4 — Immutable-cache header for content-hashed bundles. Only
    # paths under /static/css/dist/ or /static/js/dist/ are eligible (those
    # filenames embed a 12-char content hash; safe to cache for a year).
    # All other /static/* assets keep whatever the StaticFiles app emitted.
    # Done in FastAPI rather than nginx because the nginx container does
    # not bind-mount the app static dir, so every /static request proxies
    # to uvicorn anyway — adding the header here is the only place it can
    # actually take effect.
    # The Content-Security-Policy on every page (#89 R3, app/services/csp.py): HTML only, as a policy
    # applies to the document; the partials htmx swaps in are held to the page's. Its sign-out address
    # is the Keycloak sign-in uses now (the integration's, which can change while TIDE runs; else .env's).
    # FastAPI's API docs (DEBUG only) load Swagger from a CDN with an inline script, so go without.
    from app.services import csp as _csp
    from app.services import keycloak_config as _keycloak_config
    _csp_skip = tuple(p for p in (app.docs_url, app.redoc_url, app.swagger_ui_oauth2_redirect_url) if p and settings.debug)

    @app.middleware("http")
    async def _content_security_policy(request: Request, call_next):
        response = await call_next(request)
        if str(response.headers.get("content-type") or "").startswith("text/html") \
                and not request.url.path.startswith(_csp_skip):
            response.headers[_csp.header_name()] = _csp.policy(_keycloak_config.current().url)
        return response

    @app.post(_csp.REPORT_PATH, include_in_schema=False)
    async def csp_report(request: Request):
        """A browser's report of what the Content-Security-Policy would block (or blocked)."""
        from fastapi.responses import Response
        from starlette.concurrency import run_in_threadpool
        if int(request.headers.get("content-length") or 0) > _csp.MAX_BODY:
            return Response(status_code=413)
        body = await request.body()
        if len(body) <= _csp.MAX_BODY:
            from app.services.database import get_database_service
            await run_in_threadpool(_csp.record, get_database_service(), _csp.parse(body))
        return Response(status_code=204)

    @app.middleware("http")
    async def _immutable_dist_cache(request: Request, call_next):
        response = await call_next(request)
        path = request.url.path
        if path.startswith("/static/css/dist/") or path.startswith("/static/js/dist/"):
            response.headers["Cache-Control"] = "public, immutable, max-age=31536000"
        return response

    # A browser can keep an ``active_client_id`` cookie for a client that has
    # since been deleted. Every tenant route then answered "Client not found"
    # (404) and the whole UI looked wiped. Drop such a cookie before routing so
    # every downstream resolver falls back to the user's default client, and
    # expire it in the response.
    _client_ids_seen: dict = {"at": 0.0, "ids": set()}

    def _client_exists(client_id: str) -> bool:
        now = time.time()
        if now - _client_ids_seen["at"] > 5:
            try:
                from app.services.database import get_database_service
                with get_database_service().get_shared_connection() as conn:
                    _client_ids_seen["ids"] = {r[0] for r in conn.execute("SELECT id FROM clients").fetchall()}
                _client_ids_seen["at"] = now
            except Exception:
                return True  # cannot tell: never strip a cookie on a lookup failure
        return client_id in _client_ids_seen["ids"]

    @app.middleware("http")
    async def _drop_stale_active_client(request: Request, call_next):
        if request.url.path.startswith("/static/"):
            return await call_next(request)
        cid = request.cookies.get("active_client_id")
        stale = bool(cid) and not _client_exists(cid)
        if stale:
            headers = []
            for k, v in request.scope["headers"]:
                if k == b"cookie":
                    kept = [p for p in v.decode("latin-1").split(";")
                            if p.split("=", 1)[0].strip() != "active_client_id"]
                    if kept:
                        headers.append((k, ";".join(kept).encode("latin-1")))
                else:
                    headers.append((k, v))
            request.scope["headers"] = headers
        response = await call_next(request)
        # Not when the answer sets it afresh (a sign-in): the later header would undo that.
        if stale and not any(k == b"set-cookie" and v.startswith(b"active_client_id=") for k, v in response.raw_headers):
            response.delete_cookie("active_client_id")
        return response

    # Setup templates
    templates_path = os.path.join(os.path.dirname(__file__), "templates")
    templates = Jinja2Templates(directory=templates_path)
    # Jinja's default template cache stays ON: it was previously replaced by a
    # no-op, which re-parsed and recompiled every template on every request
    # (≈2s of a 24-card Rule Health render). Verified identical output across
    # all pages with the cache enabled. ``auto_reload`` (default) still picks
    # up template edits in dev.
    app.state.templates = templates
    
    # --- Custom Jinja2 filter for query syntax highlighting ---
    import re
    from markupsafe import Markup, escape
    
    def highlight_query(query: str, language: str = "kuery") -> Markup:
        """Syntax highlight a detection query based on language."""
        if not query:
            return Markup("")
        
        # Escape HTML first
        text = str(escape(query))
        lang = (language or "kuery").lower()
        
        # Define patterns based on language
        if lang in ("esql", "sql"):
            keywords = r'\b(FROM|WHERE|AND|OR|NOT|IN|LIKE|BETWEEN|ORDER|GROUP|BY|HAVING|JOIN|LEFT|RIGHT|INNER|OUTER|ON|AS|DISTINCT|LIMIT|OFFSET|UNION|NULL|IS|TRUE|FALSE|CASE|WHEN|THEN|ELSE|END|STATS|METADATA|ROW|KEEP|EVAL|SORT|RENAME|DISSECT|GROK|ENRICH|MV_EXPAND)\b'
        elif lang == "eql":
            keywords = r'\b(sequence|join|until|maxspan|by|with|where|and|or|not|in|like|regex|true|false|null|any|process|file|registry|network|library|driver|pipe|dns)\b'
        else:  # kuery, lucene
            keywords = r'\b(and|or|not|AND|OR|NOT)\b'
        
        # Apply highlighting
        text = re.sub(keywords, r'<span class="hl-kw">\1</span>', text, flags=re.IGNORECASE)
        
        # Highlight strings: escape() writes a quote as &#34; or &#39; (an older escape as &quot;).
        text = re.sub(r'((?:&#34;|&quot;).*?(?:&#34;|&quot;))', r'<span class="hl-str">\1</span>', text)
        text = re.sub(r"(&#39;.*?&#39;)", r'<span class="hl-str">\1</span>', text)
        
        # Highlight field names (word.word:)
        text = re.sub(r'([a-zA-Z_][a-zA-Z0-9_\.]*)(\s*:)', r'<span class="hl-field">\1</span><span class="hl-op">\2</span>', text)
        
        return Markup(text)
    
    templates.env.filters["highlight_query"] = highlight_query

    from app.services.source_highlight import highlight as _highlight_source
    templates.env.filters["highlight_source"] = _highlight_source

    # --- Markdown filter for description fields ---
    import markdown as _md_lib
    import nh3 as _nh3
    import re as _re

    # Descriptions are typed by users (systems, baselines, baseline techniques) as well as bundled
    # (ATT&CK, NIST), and Markdown passes raw HTML and any link through. Keep only what Markdown
    # itself makes: no script, style, image or frame, no event, style or class attributes, and
    # links only to http(s), mailto or a path on TIDE.
    _MD_TAGS = {"p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "strong", "em", "b", "i", "code",
                "pre", "blockquote", "ul", "ol", "li", "a", "table", "thead", "tbody", "tr", "th", "td",
                "dl", "dt", "dd", "abbr", "sup", "sub"}
    _MD_ATTRS = {"a": {"href", "title"}, "abbr": {"title"}, "code": {"class"}}

    def _md_attr(tag: str, attr: str, value: str):
        """A code block keeps only its language (```kql: class="language-kql"), which a page may name
        it by (a simulation's searches, #126); any other class goes."""
        if tag == "code" and attr == "class":
            return value if _re.fullmatch(r"language-[a-z0-9]+", value) else None
        return value

    def md_filter(text: str) -> Markup:
        """Convert Markdown text to safe HTML."""
        if not text:
            return Markup("")
        html = _md_lib.markdown(str(text), extensions=["extra", "nl2br", "sane_lists"])
        html = _nh3.clean(html, tags=_MD_TAGS, attributes=_MD_ATTRS, attribute_filter=_md_attr,
                          url_schemes={"http", "https", "mailto"})
        # After cleaning: the ATT&CK links below gain TIDE's own hx-* attributes, built from a checked id.

        def _rewrite_attack_href(match) -> str:
            kind = (match.group(1) or "").lower()
            raw_id = (match.group(2) or "").strip("/")
            route_map = {
                "techniques": "technique",
                "groups": "groups",
                "tactics": "tactic",
                "software": "software",
                "campaigns": "campaigns",
                "mitigations": "mitigations",
            }
            route = route_map.get(kind, kind)
            if kind == "techniques":
                raw_id = raw_id.replace("/", ".")
            oid = raw_id.upper()
            if not _re.fullmatch(r"[A-Z]{1,2}\d{3,4}(\.\d{3})?", oid):
                return f'href="/mitre/{route}/{oid}"'
            # A click opens the object's window over the page; the address still works on its own
            # (new tab, copied link).
            return (f'href="/mitre/{route}/{oid}" hx-get="/api/mitre/window/{route}/{oid}" '
                    f'hx-target="#modal-container" hx-swap="innerHTML" hx-include="unset"')

        html = _re.sub(
            r'href=["\']https?://attack\.mitre\.org/(techniques|groups|tactics|software|campaigns|mitigations)/([^"\'#?]+)[^"\']*["\']',
            _rewrite_attack_href,
            html,
        )
        return Markup(html)

    templates.env.filters["md"] = md_filter

    # A Markdown block's searches coloured as a rule's query is (#126): each ```kql, ```esql and ```eql
    # block of md's output, which md has already made safe, in TIDE's query box (.query-display).
    _CODE_BLOCK = _re.compile(r'<pre><code class="language-(kql|esql|eql)">(.*?)</code></pre>', _re.S)
    _HL_LANGUAGE = {"kql": "kuery", "esql": "esql", "eql": "eql"}

    def highlight_code_filter(html) -> Markup:
        from html import unescape

        def coloured(m) -> str:
            lang = m.group(1)
            return (f'<pre class="query-display"><code class="language-{lang}">'
                    f'{highlight_query(unescape(m.group(2)), _HL_LANGUAGE[lang])}</code></pre>')
        return Markup(_CODE_BLOCK.sub(coloured, str(html)))

    templates.env.filters["highlight_code"] = highlight_code_filter
    from app.services.mitre_catalog import plain_summary as _attack_plain
    templates.env.filters["attack_plain"] = _attack_plain
    from app.models.rules import rule_language_name as _rule_language_name, rule_type_name as _rule_type_name
    templates.env.filters["rule_type_name"] = _rule_type_name           # "threat_match" -> "Indicator match"
    templates.env.filters["rule_language_name"] = _rule_language_name   # "kuery" -> "KQL"
    from app.services.icons import or_dash as _or_dash
    templates.env.filters["or_dash"] = _or_dash                          # nothing there -> a muted "—"

    # --- Add global template variables so all templates have access ---
    templates.env.globals["env"] = settings

    # Re-export the module-level helper as a Jinja global so every page can
    # render the Migration 37 banner without each route plumbing the flag
    # through context.
    templates.env.globals["migration37_resync_required"] = migration37_resync_required
    # The maintenance window's restart notice on every signed-in page (#82): read from data/, cheap.
    from app.services import maintenance as _maintenance
    templates.env.globals["maintenance_notice"] = _maintenance.notice
    templates.env.globals["maintenance_on"] = lambda: _maintenance.get_schedule()["enabled"] or bool(_maintenance.pending())

    # 4.1.0 P4 — content-hashed asset bundles. Reads app/static/manifest.json
    # produced by `python -m app.scripts.build_assets` (run at container
    # build time). Templates use `{{ asset('styles.css') }}` and get back
    # the immutable hashed URL `/static/css/dist/styles-<hash>.css`.
    # In dev (no manifest) we fall back to the un-hashed source path with
    # a version-based query string so the hot-reload workflow keeps working.
    import json as _json
    _manifest_path = os.path.join(static_path, "manifest.json")
    _asset_manifest: dict = {}
    _asset_manifest_mtime: float | None = None
    try:
        with open(_manifest_path, "r", encoding="utf-8") as _mf:
            _asset_manifest = _json.load(_mf)
        _asset_manifest_mtime = os.path.getmtime(_manifest_path)
        logger.info(f"Asset manifest loaded: {len(_asset_manifest)} bundle(s)")
    except FileNotFoundError:
        logger.warning(
            "Asset manifest missing at %s — falling back to un-hashed source paths. "
            "Run `python -m app.scripts.build_assets` to produce it.",
            _manifest_path,
        )
    except Exception as _exc:
        logger.warning(f"Asset manifest unreadable ({_exc}); using fallback paths")

    def _source_signature() -> tuple:
        """mtime+size of every bundle source. Changes whenever CSS/JS is edited."""
        from app.scripts.build_assets import BUNDLES
        sig = []
        for _bundle in BUNDLES.values():
            for _src in _bundle["sources"]:
                _st = os.stat(_src)
                sig.append((str(_src), _st.st_mtime_ns, _st.st_size))
        return tuple(sig)

    _built_signature: tuple | None = None

    def _ensure_bundles_fresh() -> None:
        """Rebuild the hashed bundles + manifest when sources changed.

        dist/ and manifest.json are git-ignored, so a fresh checkout, a
        bind-mounted source tree or a `git pull` leaves them missing or
        stale, and pages then render new templates against old CSS/JS.
        Rebuilding here keeps the served bundle in step with the source.
        A manifest written after every source last changed (the image's,
        built with it) is fresh: nothing is rebuilt, so app/static can stay
        read-only.
        """
        nonlocal _built_signature
        sig = None
        try:
            sig = _source_signature()
            if sig == _built_signature:
                return
            if _built_signature is None and os.path.exists(_manifest_path) and \
                    os.stat(_manifest_path).st_mtime_ns >= max(m for _p, m, _s in sig):
                _built_signature = sig
                return
            from app.scripts.build_assets import build as _build_assets
            _build_assets()
            _built_signature = sig
        except Exception as _exc:
            # Read-only FS or missing source: fall through to manifest/fallback, and don't try again
            # until the sources change.
            _built_signature = sig
            logger.warning(f"Asset rebuild failed ({_exc}); using existing manifest/fallback")

    _ensure_bundles_fresh()

    def _fallback_url(name: str) -> str:
        """Un-hashed source URL, cache-busted by mtime (not release version)."""
        path = "css/style.css" if name == "styles.css" else "js/app.js"
        try:
            v = os.stat(os.path.join(static_path, path)).st_mtime_ns
        except OSError:
            v = settings.tide_version
        return f"/static/{path}?v={v}"

    def asset(name: str) -> str:
        """Resolve a logical asset name to its URL.

        Order of resolution:
          1. manifest.json (rebuilt automatically when sources change)
          2. mtime-versioned source path (build impossible, e.g. read-only FS)
          3. /static/<name> as a last resort
        """
        nonlocal _asset_manifest, _asset_manifest_mtime
        _ensure_bundles_fresh()
        try:
            current_mtime = os.path.getmtime(_manifest_path)
            if _asset_manifest_mtime != current_mtime:
                with open(_manifest_path, "r", encoding="utf-8") as _mf:
                    _asset_manifest = _json.load(_mf)
                _asset_manifest_mtime = current_mtime
                logger.info(f"Asset manifest reloaded: {len(_asset_manifest)} bundle(s)")
        except FileNotFoundError:
            _asset_manifest = {}
            _asset_manifest_mtime = None
        except Exception as _exc:
            logger.warning(f"Asset manifest reload failed ({_exc}); using cached paths")
        if name in _asset_manifest:
            return _asset_manifest[name]
        if name in ("styles.css", "app.js"):
            return _fallback_url(name)
        return f"/static/{name}"

    templates.env.globals["asset"] = asset

    # MITRE technique id -> name for pill tooltips ("T1059 - Command and Scripting Interpreter").
    # Technique names are global MITRE data, so one process-wide cache with a short TTL is enough.
    _mitre_names: dict = {"at": 0.0, "names": {}}

    def mitre_name(technique_id) -> str:
        import time as _time
        now = _time.monotonic()
        if not _mitre_names["names"] or now - _mitre_names["at"] > 600:
            try:
                from app.services.database import get_database_service
                _mitre_names["names"] = {
                    str(t["id"]).upper(): t["name"]
                    for t in get_database_service().get_mitre_techniques()
                }
                _mitre_names["at"] = now
            except Exception:
                logger.warning("MITRE technique names unavailable for pill tooltips", exc_info=True)
        return _mitre_names["names"].get(str(technique_id or "").upper(), "")

    templates.env.globals["mitre_name"] = mitre_name
    # ATT&CK's tactics in kill-chain order, then Other (app/attack_tactics.py).
    from app.models.inventory import MITRE_TACTICS
    templates.env.globals["attack_tactic_order"] = MITRE_TACTICS

    def rule_dom_id(rule) -> str:
        """A DOM id for one rule *card or row*, unique per destination.

        A rule's id is shared by every copy of it across destinations -- that is the whole point
        of Move-as-copy -- so keying the element on rule_id alone put two or three identical ids
        on one grid. htmx resolves an out-of-band swap with ``querySelector("#" + id)``, which
        takes whichever comes first, so saving an edit or validating one copy repainted a
        different destination's card. The scope goes in the id, and is slugified because it ends
        up inside a CSS selector. ``rule`` may be a dict, such as a Rule Monitoring finding.
        """
        from app.api.rules import rule_dom_id as _dom_id
        field = rule.get if isinstance(rule, dict) else (lambda key: getattr(rule, key, None))
        return _dom_id(field('rule_id') or '', field('siem_id') or '', field('space'))

    templates.env.globals["rule_dom_id"] = rule_dom_id

    # 4.1.0 P5 — route-metadata-driven breadcrumbs. Templates use
    # `{{ crumbs(request) }}` (or implicitly via the breadcrumb macro)
    # to fetch the trail. Resolution order in route_metadata.get_crumbs:
    # handler override (request.state.crumbs) → static registry → empty.
    from app.services.route_metadata import get_crumbs as _get_crumbs

    templates.env.globals["crumbs"] = _get_crumbs

    # --- Helper function to render templates with global context ---
    # --- Helper function to render templates with global context ---

    def _activate_page_tenant(request: Request, user, db, _cid: str) -> None:
        """Set tenant DB context and enrich the log context for a page route that
        resolved *_cid* outside of the ActiveClient FastAPI dependency.

        Must be called AFTER _cid has been fully resolved (cookie → user default →
        system default) and BEFORE any tenant-scoped DB call.
        """
        if not _cid:
            return
        try:
            from app.services.tenant_manager import resolve_tenant_db_path, set_tenant_context
            from app.services.log_context import set_context_fields
            tenant_path = resolve_tenant_db_path(_cid, settings.data_dir)
            if tenant_path:
                set_tenant_context(tenant_path)
            set_context_fields(
                client_id=_cid,
                user_id=str(user.id) if user is not None else "-",
            )
        except Exception:
            pass

    def render_template(name: str, request: Request, context: dict = None):
        """Render template with global context variables (brand_hue, cache_bust, active_client)."""
        ctx = {
            "brand_hue": settings.brand_hue,
            "cache_bust": settings.tide_version,
            "settings": settings,
        }
        if context:
            ctx.update(context)

        # Inject active client info for the client switcher component
        if "active_client" not in ctx:
            try:
                from app.services.database import get_database_service
                _db = get_database_service()
                _user = ctx.get("user")

                # Resolve active client id (cookie → user default → system default)
                _cid = request.cookies.get("active_client_id")
                if not _cid and _user:
                    with _db.get_shared_connection() as conn:
                        row = conn.execute(
                            "SELECT client_id FROM user_clients WHERE user_id = ? AND is_default = true LIMIT 1",
                            [_user.id],
                        ).fetchone()
                        if row:
                            _cid = row[0]
                if not _cid:
                    with _db.get_shared_connection() as conn:
                        row = conn.execute(
                            "SELECT id FROM clients WHERE is_default = true LIMIT 1",
                        ).fetchone()
                        if row:
                            _cid = row[0]

                # Fetch client record
                ctx["active_client"] = _db.get_client(_cid) if _cid else None
                # The sidebar's Simulation: only while the user plays one of the client's (#118)
                ctx.setdefault("sim_playing", simulations_api.playing_cached(_db, _cid, _user))

                # Fetch user's available clients (admin sees all)
                if _user and hasattr(_user, "is_admin") and _user.is_admin():
                    ctx["user_clients"] = _db.list_clients()
                elif _user:
                    _ids = _db.get_user_client_ids(_user.id)
                    ctx["user_clients"] = [c for c in (_db.get_client(i) for i in _ids) if c]
                else:
                    ctx["user_clients"] = []

                # Build space → environment-role label mapping for the active client
                if _cid and "space_labels" not in ctx:
                    try:
                        _siems = _db.get_client_siems(_cid)
                        ctx["space_labels"] = {
                            s["space"]: s.get("name") or s["label"]
                            for s in _siems if s.get("space")
                        }
                    except Exception:
                        ctx["space_labels"] = {}
                elif "space_labels" not in ctx:
                    ctx["space_labels"] = {}
            except Exception:
                ctx["active_client"] = None
                ctx["user_clients"] = []
                ctx.setdefault("space_labels", {})

        return templates.TemplateResponse(request, name, ctx)

    # Expose for routers that live in their own modules so page renders pick up active_client / user_clients / space_labels
    # without each router re-deriving them.
    app.state.render_template = render_template
    
    # Include API routers
    app.include_router(auth.router)
    app.include_router(rules.router)
    app.include_router(bulk_edit_api.router)
    app.include_router(rule_monitoring_api.router)
    app.include_router(rule_tuning_api.router)
    app.include_router(simulations_api.router)
    app.include_router(maintenance_api.router)
    app.include_router(heatmap.router)
    app.include_router(threats.router)
    app.include_router(promotion.router)
    app.include_router(sigma.router)
    app.include_router(elastic_api.router)
    app.include_router(rule_upstream_api.router)
    app.include_router(hunting_api.router)
    app.include_router(settings_api.router)
    app.include_router(inventory.router)
    app.include_router(backlog_api.router)
    app.include_router(external_sharing.router)
    app.include_router(clients_api.router)
    app.include_router(management_api.router)
    app.include_router(mitre_api.router)
    app.include_router(diagnostics_api.router)
    app.include_router(dashboard_api.router)
    app.include_router(dashboard_api.home_router)
    
    # --- HEALTH CHECK ---
    
    @app.get("/health")
    async def health_check():
        """Health check endpoint for container orchestration."""
        body = {"status": "healthy", "version": settings.tide_version}
        # 4.1.0 P3 — surface pool counters so ops can watch hit-rate without
        # scraping logs. Cheap (one OrderedDict snapshot under a Lock).
        try:
            from app.services.connection_pool import get_pool
            body["db_pool"] = get_pool().stats()
        except Exception:  # pragma: no cover
            pass
        # Surface the Migration 37 advisory in the JSON body too so monitoring
        # tooling that polls /health can alert on it without parsing headers.
        if migration37_resync_required():
            body["resync_required"] = True
            body["resync_reason"] = (
                "migration-37: detection_rules wiped on upgrade to 4.0.13; "
                "POST /api/admin/sync to repopulate"
            )
        return body

    @app.get("/api/system/migration-status")
    async def migration_status():
        """Machine-readable migration / resync state for external API consumers.

        Returned regardless of auth state \u2014 contains no tenant data, only the
        global advisory flag set by Migration 37 (4.0.13). Lets sync_to_sigea,
        CLI scripts, and integration tests check post-upgrade state without
        scraping the HTML banner or relying on the response header.
        """
        return {
            "schema_version_expected": __import__(
                "app.services.database", fromlist=["SCHEMA_VERSION"]
            ).SCHEMA_VERSION,
            "resync_required": migration37_resync_required(),
            "resync_reason": (
                "migration-37"
                if migration37_resync_required() else None
            ),
        }
    
    # --- LOGIN PAGE (public) ---
    
    @app.get("/login", response_class=HTMLResponse, name="login_page")
    def login_page(request: Request, next: str = "/", logout: bool = False):
        """
        Login page - shows login button that redirects to Keycloak.
        This is a public route (no auth required).
        """
        next = auth.local_path(next)   # from the URL: only ever a path on TIDE
        # If auth is disabled, redirect to home
        if settings.auth_disabled:
            return RedirectResponse(url=next, status_code=302)
        
        # If coming from logout, force clear cookies and show login page
        # This handles the race condition where cookies aren't deleted yet
        if logout:
            use_secure = settings.app_url.startswith("https://")
            response = render_template(
                "pages/auth/login.html",
                request,
                {
                    "next": next,
                    "user": None,
                }
            )
            # Ensure cookies are deleted on this response too
            response.delete_cookie(
                key="access_token",
                path="/",
                httponly=True,
                secure=use_secure,
                samesite="lax",
            )
            response.delete_cookie(
                key="refresh_token",
                path="/",
                httponly=True,
                secure=use_secure,
                samesite="lax",
            )
            response.delete_cookie(
                key="session_token",
                path="/",
                httponly=True,
                secure=use_secure,
                samesite="lax",
            )
            return response
        
        # Check if user is already logged in with a valid token
        access_token = request.cookies.get("access_token")
        session_token = request.cookies.get("session_token")
        from app.services.auth import get_auth_service
        auth_service = get_auth_service()
        
        if access_token:
            user = auth_service.get_user_from_token(access_token)
            if user is not None:
                return RedirectResponse(url=next, status_code=302)
        
        if session_token:
            user = auth_service.get_user_from_session(session_token)
            if user is not None:
                return RedirectResponse(url=next, status_code=302)
        
        return render_template(
            "pages/auth/login.html",
            request,
            {
                "next": next,
                "user": None,
            }
        )
    
    # --- LOGOUT REDIRECT (to clear session properly) ---
    
    @app.get("/logout", response_class=HTMLResponse, name="logout")
    def logout_redirect(request: Request):
        """Redirect to auth logout endpoint."""
        return RedirectResponse(url="/auth/logout", status_code=302)
    
    # --- PAGE ROUTES ---
    
    @app.get("/", response_class=HTMLResponse, name="home")
    def home(request: Request, user: CurrentUser, db: DbDep, client_id: OptionalClient):
        """Home: what needs this person on the active client (app/services/home.py); with no client,
        only the page."""
        from app.services import dashboards, home as home_lists
        # Home is a dashboard: the one they made their own Home on this client, else the client's Home
        # dashboard (Home's lists, as TIDE lays them out until someone changes it). The page below is
        # what is left for someone on no client, or whose role opens nothing the Home dashboard shows.
        try:
            chosen, own = dashboards.home_for(db, client_id, user.id) if client_id and user else (None, False)
        except Exception:      # noqa: BLE001 - Home must open: the lists are shown as a plain page
            logger.exception("Home: could not read the dashboard that is Home on client %s", client_label(client_id))
            chosen, own = None, False
        if chosen:
            from app.api.dashboard import page_context
            ctx = page_context(db, client_id, user, chosen, editing=False, as_home="own" if own else "client")
            if own or ctx["items"]:
                ctx.update({"user": user, "active_page": "home"})
                return render_template("pages/core/dashboard.html", request, ctx)
        ctx = home_lists.page_context(db, client_id, user)
        # on_client: the active client is one they may open (the page's own active_client follows the
        # cookie, or the system default, whether or not they are on it).
        ctx.update({"user": user, "active_page": "home", "on_client": bool(client_id)})
        return render_template("pages/core/home.html", request, ctx)
    
    @app.get("/rules", response_class=HTMLResponse, name="rule_health")
    def rule_health_page(request: Request, user: CurrentUser):
        """Rule Health page."""
        from app.services.database import get_database_service
        db = get_database_service()
        
        # Resolve active client for tenant-scoped rule visibility
        # (mirrors the resolution chain in deps.get_active_client)
        _cid = request.cookies.get("active_client_id")
        if not _cid and user:
            with db.get_shared_connection() as conn:
                row = conn.execute(
                    "SELECT client_id FROM user_clients WHERE user_id = ? AND is_default = true LIMIT 1",
                    [user.id],
                ).fetchone()
                if row:
                    _cid = row[0]
        if not _cid:
            _cid = db.get_default_client_id()
        _activate_page_tenant(request, user, db, _cid)

        # Re-hydrate the last-applied grid filters from the query string so
        # a browser refresh (or bookmarked link) restores the same view
        # instead of always resetting to the unfiltered grid. The client
        # keeps this query string in sync via history.replaceState — see
        # the htmx:afterRequest listener in rule_health.html.
        from app.api.rules import (
            _filter_scope_options,
            _prune_orphan_scopes,
            _apply_lifecycle_counts,
            _parse_date_bound,
            _get_filtered_deduped_rules,
            _get_filtered_rules,
            _metrics_from_rules,
        )
        from app.models.rules import RULE_LANGUAGES, RULE_TYPES, RuleFilters
        from app.services import rule_issues, rule_origins
        qp = request.query_params
        search_q = qp.get("search") or ""
        space_q = qp.get("space") or ""
        # Rule Health opens on the enabled rules: most of a client's rules can be disabled,
        # and they'd fill the first screen. An address with any filter (a link to find a rule by its
        # name), or with "enabled=" (empty, as the page keeps it when Status is All), shows them all.
        filtered = any(qp.get(k) for k in ("search", "space", "state", "linked_to", "upstream", "rule_type", "language",
                                           "min_score", "max_score", "validation", "tuning", "validated_from",
                                           "validated_to", "updated_from", "updated_to"))
        enabled_q = qp.get("enabled", "" if filtered else "true")
        from app.services.database import VALIDATION_STATES, normalize_rule_states
        state_q = normalize_rule_states(qp.getlist("state"))
        linked_to_q = (qp.get("linked_to") or "") if "linked" in state_q else ""
        upstream_q = rule_origins.filter_values(u for u in qp.getlist("upstream") if u)
        rule_type_q = [t for t in qp.getlist("rule_type") if t]
        language_q = [l for l in qp.getlist("language") if l]
        min_score_q = qp.get("min_score") or ""
        max_score_q = qp.get("max_score") or ""
        validation_q = [v for v in qp.getlist("validation") if v]
        from app.services.rule_tuning import FILTER_STATES as tuning_options
        tuning_q = [t for t in qp.getlist("tuning") if t in dict(tuning_options)]
        validated_from_q = qp.get("validated_from") or ""
        validated_to_q = qp.get("validated_to") or ""
        updated_from_q = qp.get("updated_from") or ""
        updated_to_q = qp.get("updated_to") or ""
        # Table-header column sort (siem / state / severity / author / type / language) — when
        # active it replaces the score default so the filter selects don't claim a sort.
        from app.api.rules import _COLUMN_SORTS
        sort_col_q = qp.get("sort_col") if qp.get("sort_col") in _COLUMN_SORTS else ""
        sort_dir_q = qp.get("sort_dir") if (sort_col_q and qp.get("sort_dir") in ("asc", "desc")) else ""
        if not sort_dir_q:
            sort_col_q = ""
        sort_validated_q = qp.get("sort_validated") or ""
        sort_name_q = qp.get("sort_name") or ""
        sort_updated_q = qp.get("sort_updated") or ""
        # Score sorts High → Low by default, unless the address asks for another sort.
        sort_score_q = qp.get("sort_score") or (
            "" if (sort_col_q or sort_validated_q or sort_name_q or sort_updated_q) else "desc")
        min_score_int = int(min_score_q) if min_score_q.strip().lstrip('-').isdigit() else None
        max_score_int = int(max_score_q) if max_score_q.strip().lstrip('-').isdigit() else None

        # The SIEM filter's options: every destination holding rules, unfiltered -- they must NOT
        # follow the active filters below, or a filtered-out space would vanish from the dropdown
        # until the next full page load.
        scopes, spaces = _filter_scope_options(db, _cid)

        # Per-tenant since 4.1.13 — tenant context is set above; rule
        # health stats are computed from the same deduplicated rule list
        # the grid renders (see _get_filtered_deduped_rules), so a
        # migrated/merged identity's staging and production copies aren't
        # double-counted against the grid's single card.
        page_filters = RuleFilters(
            search=search_q or None,
            space=space_q or None,
            enabled=None if not enabled_q else (enabled_q.lower() == 'true'),
            state=state_q,
            linked_to=linked_to_q or None,
            upstream=upstream_q,
            rule_type=rule_type_q,
            language=language_q,
            min_score=min_score_int,
            max_score=max_score_int,
            validation=validation_q,
            tuning=tuning_q,
            validated_from=_parse_date_bound(validated_from_q, end_of_day=False),
            validated_to=_parse_date_bound(validated_to_q, end_of_day=True),
            updated_from=_parse_date_bound(updated_from_q, end_of_day=False),
            updated_to=_parse_date_bound(updated_to_q, end_of_day=True),
        )
        _all_rules, _deduped_rules = _get_filtered_rules(db, page_filters, _cid)
        metrics = _metrics_from_rules(_deduped_rules, _all_rules)
        # Hide orphan space buckets (rules whose (siem_id, space) is no
        # longer in client_siem_map after a mapping change). The sync
        # path eventually deletes the rows; this keeps the metrics card
        # honest in the meantime.
        _prune_orphan_scopes(metrics, db, _cid)
        _apply_lifecycle_counts(metrics, db, _cid, _deduped_rules)
        # Build (siem_id, space)-keyed labels — keying by space alone
        # collapses two SIEMs that share a Kibana space-name into one
        # legend entry (CLAUDE.md §8.2 g4 / §8.3 Bug C). The legacy
        # space-only ``space_labels`` is preserved for any partial that
        # has not been migrated yet.
        client_siems = db.get_client_siems(_cid) if _cid else []
        space_labels: dict = {}
        scope_labels: dict = {}
        for s in client_siems:
            sp = s.get("space")
            sid = s.get("id")
            if not sp or not sid:
                continue
            label = s.get("name") or s["label"]
            scope_labels[f'{sid}|{str(sp).lower()}'] = label
            # last-writer-wins for the legacy dict (intentionally lossy)
            space_labels[sp] = label


        # Destinations whose SIEM failed the reachability check before the last sync: their
        # rules are shown from TIDE's copy. A brief notice, not a banner (it fades after 10 s).
        offline = db.get_offline_scopes()
        offline_names = sorted({
            scope_labels.get(f"{sid}|{str(sp).lower()}") for sid, sp in offline
            if f"{sid}|{str(sp).lower()}" in scope_labels
        })
        offline_notice = ""
        if offline_names:
            offline_notice = (
                f"{', '.join(offline_names)} could not be reached at the last sync; "
                "their rules are shown from TIDE's last copy."
                if len(offline_names) <= 2 else
                f"{len(offline_names)} SIEMs could not be reached at the last sync; "
                "their rules are shown from TIDE's last copy."
            )

        return render_template(
            "pages/rules/rule_health.html",
            request,
            {
                "user": user,
                "active_page": "rules",
                "metrics": metrics,
                "spaces": spaces,
                "scopes": scopes,
                "space_labels": space_labels,
                "scope_labels": scope_labels,
                "client_siems": client_siems,
                "last_sync_time": get_last_sync_time(_all_rules),
                "last_sync": rule_issues.freshness(db, _cid),
                "search": search_q,
                "space": space_q,
                "enabled": enabled_q,
                "state": state_q,
                "linked_to": linked_to_q,
                "upstream": upstream_q,
                "upstream_options": rule_origins.FILTER_STATES,
                "rule_type": rule_type_q,
                "language": language_q,
                "type_options": RULE_TYPES,
                "language_options": RULE_LANGUAGES,
                # How many rules each SIEM, Status, State, Linked to, Upstream and Validate Show choice
                # would show, with the other filters as they are (kept up to date by the metrics'
                # filterCounts)
                "filter_counts": db.rule_filter_counts(page_filters, client_id=_cid),
                "min_score": min_score_q,
                "max_score": max_score_q,
                "validation": validation_q,
                "validation_options": VALIDATION_STATES,
                "tuning": tuning_q,
                "tuning_options": tuning_options,
                "can_tune": not user or user.can_write("tuning"),
                "can_fix": not user or user.can_write("rules"),
                "validated_from": validated_from_q,
                "validated_to": validated_to_q,
                "updated_from": updated_from_q,
                "updated_to": updated_to_q,
                "sort_by": "score_desc",
                "sort_score": sort_score_q,
                "sort_validated": sort_validated_q,
                "sort_name": sort_name_q,
                "sort_updated": sort_updated_q,
                "sort_col": sort_col_q,
                "sort_dir": sort_dir_q,
                "view": qp.get("view") if qp.get("view") in ("cards", "table") else "",
                "offline_notice": offline_notice,
            }
        )

    @app.get("/simulations", response_class=HTMLResponse, name="simulations")
    def simulations_page(request: Request, user: CurrentUser, db: DbDep, client_id: ActiveClient):
        """Simulations (#118): start one on the client's SIEM, follow it, end it, keep its results."""
        return render_template(
            "pages/simulations/simulations.html", request,
            {"user": user, "active_page": "simulations",
             **simulations_api.page_context(db, client_id, user, request.query_params.get("tab", ""))},
        )

    @app.get("/simulation", response_class=HTMLResponse, name="simulation")
    def simulation_page(request: Request, user: CurrentUser, db: DbDep, client_id: ActiveClient):
        """Simulation (#118): the open simulations this person was chosen to play; Home when there is none,
        so the page goes with its sidebar entry."""
        ctx = simulations_api.player_context(db, client_id, user)
        if not ctx["games"]:
            return RedirectResponse(url="/", status_code=303)
        tab = request.query_params.get("tab", "")
        return render_template("pages/simulations/simulation.html", request,
                               {"user": user, "active_page": "simulation", **ctx,
                                "tab": tab if tab in ("questions", "dashboard") else "questions"})

    @app.get("/rule-tuning", response_class=HTMLResponse, name="rule_tuning")
    def rule_tuning_page(request: Request, user: CurrentUser, db: DbDep, client_id: ActiveClient):
        """Rule Tuning: the rules whose alerts need tuning, the costliest first."""
        from app.api.rule_tuning import page_context
        return render_template(
            "pages/rules/rule_tuning.html", request,
            {"user": user, "active_page": "rule_tuning", **page_context(db, client_id, request.query_params, user)},
        )

    @app.get("/rule-monitoring", response_class=HTMLResponse, name="rule_monitoring")
    def rule_monitoring_page(request: Request, user: CurrentUser, db: DbDep, client_id: ActiveClient):
        """Rule Monitoring (#67): the rules that need action, grouped by cause. Its filters can come
        in the address (a Dashboard section's link)."""
        from app.api.rule_monitoring import page_context
        return render_template(
            "pages/rules/rule_monitoring.html", request,
            {"user": user, "active_page": "rule_monitoring", **page_context(db, client_id, request.query_params, user)},
        )

    @app.get("/backlog", response_class=HTMLResponse, name="detection_backlog")
    def detection_backlog_page(request: Request, user: CurrentUser, db: DbDep, client_id: ActiveClient):
        """Detection Backlog: the ATT&CK techniques systems' baselines still need covered, most urgent
        first. Its filters can come in the address."""
        from app.api.backlog import page_context
        return render_template(
            "pages/inventory/detection_backlog.html", request,
            {"user": user, "active_page": "detection_backlog", **page_context(db, client_id, request.query_params, user)},
        )

    @app.get("/heatmap", response_class=HTMLResponse, name="heatmap")
    def heatmap_page(request: Request, user: CurrentUser):
        """Heatmap page."""
        from app.services.database import get_database_service
        from app.models.threats import HeatmapData
        from app.services.report_generator import CLASSIFICATION_OPTIONS

        db = get_database_service()

        # Resolve the active tenant so OpenCTI-only actors are filtered out for
        # tenants without an OpenCTI link (mirrors the chain in /threats).
        _cid = request.cookies.get("active_client_id")
        if not _cid and user:
            with db.get_shared_connection() as conn:
                row = conn.execute(
                    "SELECT client_id FROM user_clients WHERE user_id = ? AND is_default = true LIMIT 1",
                    [user.id],
                ).fetchone()
                if row:
                    _cid = row[0]
        if not _cid:
            _cid = db.get_default_client_id()
        _activate_page_tenant(request, user, db, _cid)

        actors = db.get_threat_actors(client_id=_cid)

        # Derive distinct sources from loaded actors for the source filter.
        # 4.1.19: normalisation now lives in ``cti_source_labels`` so the
        # heatmap and threat landscape pages stay in lockstep.
        from app.services.cti_source_labels import filter_options as _cti_filter_options
        _raw = []
        for actor in actors:
            for s in (actor.source or []):
                if s:
                    _raw.append(s)
        sources = _cti_filter_options(_raw)

        # Empty initial data
        empty_data = HeatmapData(
            tactics=[],
            matrix={},
            selected_actors=[],
            total_ttps=0,
            gap_count=0,
            covered_count=0,
            defense_count=0,
            coverage_pct=0,
        )

        return render_template(
            "pages/threats/heatmap.html",
            request,
            {
                "user": user,
                "active_page": "heatmap",
                "actors": actors,
                "data": empty_data,
                "classification_options": CLASSIFICATION_OPTIONS,
                "sources": sources,
            }
        )
    
    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard_page(request: Request, user: CurrentUser, db: DbDep, client_id: ActiveClient):
        """The dashboard this user last opened, else the client's default."""
        return _dashboard_page(request, user, db, client_id, None)

    @app.get("/dashboard/{dashboard_id}", response_class=HTMLResponse)
    def dashboard_page_one(request: Request, dashboard_id: str, user: CurrentUser, db: DbDep, client_id: ActiveClient):
        """One of the client's dashboards; ?edit=1 opens its editor, for users who can change it."""
        return _dashboard_page(request, user, db, client_id, dashboard_id)

    def _dashboard_page(request: Request, user, db, client_id: str, dashboard_id: Optional[str]):
        from app.services import dashboards
        from app.api.dashboard import page_context

        user_id = user.id if user else None
        dashboard = dashboards.resolve(db, client_id, user_id, dashboard_id)
        if dashboard is None:                       # deleted, or another client's
            return RedirectResponse(url="/dashboard", status_code=302)
        dashboards.remember(db, client_id, user_id, dashboard["id"])
        editing = request.query_params.get("edit") == "1" and bool(user and user.can_write("overview"))
        ctx = page_context(db, client_id, user, dashboard, editing)
        ctx.update({"user": user, "active_page": "dashboard"})
        return render_template("pages/core/dashboard.html", request, ctx)
    
    @app.get("/threats", response_class=HTMLResponse)
    def threats_page(request: Request, user: CurrentUser):
        """Threat Landscape page."""
        from app.services.database import get_database_service
        db = get_database_service()
        
        # Resolve active client for tenant-scoped coverage
        # (mirrors the resolution chain in deps.get_active_client)
        _cid = request.cookies.get("active_client_id")
        if not _cid and user:
            with db.get_shared_connection() as conn:
                row = conn.execute(
                    "SELECT client_id FROM user_clients WHERE user_id = ? AND is_default = true LIMIT 1",
                    [user.id],
                ).fetchone()
                if row:
                    _cid = row[0]
        if not _cid:
            _cid = db.get_default_client_id()
        _activate_page_tenant(request, user, db, _cid)

        # Resilience guard (4.1.7 Phase C): a concurrent threat sync can
        # leave ``threat_actors`` in a transiently inconsistent shape (the
        # MITRE phase calls ``clear_threat_actors`` mid-run) which made
        # ``get_threat_landscape_metrics`` raise and the page 500. Render an
        # empty landscape with a banner instead so the user can come back in
        # a moment without seeing a stack trace.
        from app.models.threats import ThreatLandscapeMetrics
        from app.services import rule_issues
        metrics_error = None
        try:
            metrics = db.get_threat_landscape_metrics(client_id=_cid)
        except Exception as exc:
            logger.exception(
                "threats_page: get_threat_landscape_metrics failed for "
                "client=%s: %r", _cid, exc,
            )
            metrics = ThreatLandscapeMetrics()
            metrics_error = (
                "Threat landscape metrics are temporarily unavailable. "
                "Reload in a few seconds. "
                "If this persists, run `docker exec tide-app python -m "
                "app.scripts.diag_sync` and check section 6 for the "
                "underlying error."
            )

        # Derive filter options from metrics (avoids a second DB connection).
        # 4.1.19: normalise raw ``threat_actors.source`` strings via
        # ``cti_source_labels`` so the dropdown shows e.g. ``OpenCTI`` and
        # ``MITRE Enterprise`` instead of raw ``OCTI`` / ``MITRE: enterprise``.
        # The option value stays as the canonical raw DB string so the
        # ``/api/threats?source=...`` filter still matches.
        from app.services.cti_source_labels import filter_options as _cti_filter_options
        origins = sorted(metrics.origin_breakdown.keys()) if metrics.origin_breakdown else []
        sources = _cti_filter_options(metrics.source_breakdown.keys()) if metrics.source_breakdown else []

        return render_template(
            "pages/threats/threat_landscape.html",
            request,
            {
                "user": user,
                "active_page": "threats",
                "metrics": metrics,
                "metrics_error": metrics_error,
                "origins": origins,
                "sources": sources,
                # The list's filters are kept in the address (#119): a reload or a link shows the same.
                "tl": {k: request.query_params.get(k, "") for k in ("search", "origin", "source", "sort_by")},
                "last_sync": rule_issues.freshness(db, _cid),
            }
        )

    @app.get("/mitre", response_class=HTMLResponse)
    def mitre_index_page(request: Request, user: CurrentUser):
        return RedirectResponse(url="/mitre/technique", status_code=302)

    from app.services.mitre_catalog import (
        KINDS as _MITRE_KINDS,
        resolve_source as _resolve_mitre_source,
        source_context as _mitre_source_context,
        coverage_for as _get_mitre_coverage,
        resolve_detail as _resolve_mitre_detail,
    )

    def _mitre_catalog_page(request: Request, user, kind: str, src: str):
        """The shared MITRE catalogue page: header, metric strip, filter bar and a grid that loads
        itself (partials/mitre_grid.html). ``?open=<id>`` opens that object's window on arrival."""
        spec = _MITRE_KINDS[kind]
        qp = request.query_params
        src_key, _ = _resolve_mitre_source(src)
        from app.services.database import get_database_service
        db = get_database_service()
        # Options can depend on the source (a domain's tactics); ?tactic=ta0006 still selects TA0006.
        filter_options, filters = {}, {}
        for name, flt in spec.filters.items():
            filter_options[name] = flt.options_for(db, src_key)
            valid, value = {v for v, _ in filter_options[name]}, qp.get(name, "")
            filters[name] = value.upper() if value not in valid and value.upper() in valid else value
        return render_template(
            "pages/mitre/catalog.html",
            request,
            {
                "user": user,
                "active_page": "mitre",
                "active_sub": spec.active_sub,
                "spec": spec,
                "f": {
                    "q": qp.get("q", ""), "src": src_key, "sort": qp.get("sort", ""), "dir": qp.get("dir", ""),
                    "group": qp.get("group", ""), "view": qp.get("view", ""), **filters,
                },
                "filter_options": filter_options,
                "url_keys": [k for k in ("sort", "dir", "group", "view") if qp.get(k)],
                **_mitre_source_context(src_key),
            },
        )

    def _mitre_open_in_window(request: Request, user, db, kind: str, object_id: str, src: str):
        """An object opens in its window on its catalogue page; its old address (bookmarks, links
        from other pages and rewritten attack.mitre.org links) sends it there."""
        spec = _MITRE_KINDS[kind]
        src, _ = _resolve_mitre_source(src)
        resolved_src, detail = _resolve_mitre_detail(db, spec.detail_kind, object_id, src)
        if not detail:
            return render_template(
                "pages/core/placeholder.html",
                request,
                {
                    "user": user,
                    "active_page": "mitre",
                    "page_title": f"{spec.singular} Not Found",
                    "page_subtitle": f"No MITRE {spec.singular.lower()} found for {object_id}.",
                },
            )
        query = urlencode({"open": detail["id"], "src": resolved_src})
        return RedirectResponse(url=f"/mitre/{spec.key}?{query}", status_code=307)

    @app.get("/mitre/tactic", response_class=HTMLResponse)
    def mitre_tactics_page(request: Request, user: CurrentUser, src: str = "enterprise"):
        return _mitre_catalog_page(request, user, "tactic", src)

    @app.get("/mitre/tactic/{tactic_id}", response_class=HTMLResponse)
    def mitre_tactic_detail_page(
        request: Request,
        tactic_id: str,
        user: CurrentUser,
        db: DbDep,
        src: str = "enterprise",
    ):
        src, _ = _resolve_mitre_source(src)
        resolved_src, detail = _resolve_mitre_detail(db, "tactic", tactic_id, src)
        if not detail:
            return render_template(
                "pages/core/placeholder.html",
                request,
                {
                    "user": user,
                    "active_page": "mitre",
                    "page_title": "Tactic Not Found",
                    "page_subtitle": f"No MITRE tactic found for {tactic_id}.",
                },
            )
        query = urlencode({"tactic": detail["id"], "src": resolved_src})
        return RedirectResponse(url=f"/mitre/technique?{query}", status_code=307)

    @app.get("/mitre/technique", response_class=HTMLResponse)
    def mitre_techniques_page(request: Request, user: CurrentUser, src: str = "enterprise"):
        return _mitre_catalog_page(request, user, "technique", src)

    @app.get("/mitre/technique/{technique_id}", response_class=HTMLResponse)
    def mitre_technique_detail_page(request: Request, technique_id: str, user: CurrentUser, db: DbDep, src: str = "enterprise"):
        return _mitre_open_in_window(request, user, db, "technique", technique_id, src)

    @app.get("/mitre/groups", response_class=HTMLResponse)
    def mitre_groups_page(request: Request, user: CurrentUser, src: str = "enterprise"):
        return _mitre_catalog_page(request, user, "groups", src)

    @app.get("/mitre/groups/{group_id}", response_class=HTMLResponse)
    def mitre_group_detail_page(request: Request, group_id: str, user: CurrentUser, db: DbDep, src: str = "enterprise"):
        return _mitre_open_in_window(request, user, db, "groups", group_id, src)

    @app.get("/mitre/software", response_class=HTMLResponse)
    def mitre_software_page(request: Request, user: CurrentUser, src: str = "enterprise"):
        return _mitre_catalog_page(request, user, "software", src)

    @app.get("/mitre/software/{software_id}", response_class=HTMLResponse)
    def mitre_software_detail_page(request: Request, software_id: str, user: CurrentUser, db: DbDep, src: str = "enterprise"):
        return _mitre_open_in_window(request, user, db, "software", software_id, src)

    @app.get("/mitre/campaigns", response_class=HTMLResponse)
    def mitre_campaigns_page(request: Request, user: CurrentUser, src: str = "enterprise"):
        return _mitre_catalog_page(request, user, "campaigns", src)

    @app.get("/mitre/campaigns/{campaign_id}", response_class=HTMLResponse)
    def mitre_campaign_detail_page(request: Request, campaign_id: str, user: CurrentUser, db: DbDep, src: str = "enterprise"):
        return _mitre_open_in_window(request, user, db, "campaigns", campaign_id, src)

    @app.get("/mitre/mitigations", response_class=HTMLResponse)
    def mitre_mitigations_page(request: Request, user: CurrentUser, src: str = "enterprise"):
        return _mitre_catalog_page(request, user, "mitigations", src)

    @app.get("/mitre/mitigations/{mitigation_id}", response_class=HTMLResponse)
    def mitre_mitigation_detail_page(request: Request, mitigation_id: str, user: CurrentUser, db: DbDep, src: str = "enterprise"):
        return _mitre_open_in_window(request, user, db, "mitigations", mitigation_id, src)

    @app.get("/mitre/nist", response_class=HTMLResponse)
    def mitre_nist_page(request: Request, user: CurrentUser, db: DbDep, q: str = ""):
        groups = db.list_nist_capability_groups(search=q or None, domain="enterprise")
        for group in groups:
            detail = db.get_nist_capability_group_detail(group.get("code"), domain="enterprise")
            group["capabilities"] = detail.get("capabilities", []) if detail else []
        return render_template(
            "pages/mitre/nist.html",
            request,
            {
                "user": user,
                "active_page": "mitre",
                "active_sub": "nist",
                "nist_groups": groups,
                "nist_overview": db.get_nist_overview(),
                "query": q,
            },
        )

    @app.get("/mitre/nist/{group_code}", response_class=HTMLResponse)
    def mitre_nist_group_page(request: Request, group_code: str, user: CurrentUser, db: DbDep, q: str = ""):
        detail = db.get_nist_capability_group_detail(group_code, search=q or None, domain="enterprise")
        if not detail:
            return render_template(
                "pages/core/placeholder.html",
                request,
                {
                    "user": user,
                    "active_page": "mitre",
                    "page_title": "NIST Group Not Found",
                    "page_subtitle": f"No NIST 800-53 capability group found for {group_code}.",
                },
            )

        return render_template(
            "pages/mitre/nist_group.html",
            request,
            {
                "user": user,
                "active_page": "mitre",
                "active_sub": "nist",
                "nist_group": detail,
                "nist_overview": db.get_nist_overview(),
                "query": q,
            },
        )

    @app.get("/mitre/nist/{group_code}/{capability_slug}", response_class=HTMLResponse)
    def mitre_nist_capability_page(
        request: Request,
        group_code: str,
        capability_slug: str,
        user: CurrentUser,
        db: DbDep,
        client_id: ActiveClient,
    ):
        detail = db.get_nist_capability_detail(group_code, capability_slug, domain="enterprise")
        covered_ttps, ttp_rule_counts = _get_mitre_coverage(db, client_id)
        if not detail:
            return render_template(
                "pages/core/placeholder.html",
                request,
                {
                    "user": user,
                    "active_page": "mitre",
                    "page_title": "NIST Capability Not Found",
                    "page_subtitle": f"No NIST 800-53 capability found for {group_code} / {capability_slug}.",
                },
            )

        return render_template(
            "pages/mitre/nist_detail.html",
            request,
            {
                "user": user,
                "active_page": "mitre",
                "active_sub": "nist",
                "nist_capability": detail,
                "nist_overview": db.get_nist_overview(),
                "covered_ttps": covered_ttps,
                "ttp_rule_counts": ttp_rule_counts,
            },
        )
    
    @app.get("/promotion", include_in_schema=False)
    def promotion_page_moved():
        """Promotion is now an action in the rule modal on /rules."""
        return RedirectResponse(url="/rules", status_code=301)

    @app.get("/sigma", response_class=HTMLResponse)
    def sigma_page(
        request: Request,
        user: CurrentUser,
        db: DbDep,
        technique: str = "",
        rule: str = "",
        q: str = "",
    ):
        """Sigma Convert page. The browser's search and filters can be given in the address as its list
        takes them (``?q=mimikatz&product=windows&level=high``); the page keeps them there (library.js)."""
        from app import sigma_helper as sigma_mod
        from app.api.sigma import picked_filters

        # Load initial data
        backends = sigma_mod.get_available_backends()
        pipelines = sigma_mod.get_available_pipelines()
        
        # Get formats for default backend (elasticsearch)
        formats = sigma_mod.get_output_formats('elasticsearch')
        
        # The rule browser's first rows (filtered by technique when the URL gives one)
        from app.api.sigma import rules_list_context as _sigma_rows
        filters = picked_filters(request)
        rows = _sigma_rows(query=q, technique=technique, filters=filters)

        # Resolve active client and pin tenant context BEFORE any
        # detection_rules read — rules are per-tenant since 4.1.13 and the
        # shared DB no longer has the table (Migration 45).
        _cid = request.cookies.get("active_client_id")
        if not _cid and user:
            with db.get_shared_connection() as conn:
                row = conn.execute(
                    "SELECT client_id FROM user_clients WHERE user_id = ? AND is_default = true LIMIT 1",
                    [user.id],
                ).fetchone()
                if row:
                    _cid = row[0]
        if not _cid:
            _cid = db.get_default_client_id()
        _activate_page_tenant(request, user, db, _cid)

        # Coverage data for MITRE pills (single DB connection — now tenant-scoped)
        covered_ttps, ttp_rule_counts = db.get_sigma_coverage_data()

        pipeline_files = sigma_mod.list_saved_pipelines()
        template_files = sigma_mod.list_saved_templates()
        
        return render_template(
            "pages/rules/sigma.html",
            request,
            {
                "user": user,
                "active_page": "sigma",
                **rows,
                "picked": filters,
                "filter_options": sigma_mod.filter_options(),
                "backends": backends,
                "pipelines": pipelines,
                "formats": formats,
                "search_q": q,
                "technique_filter": technique,
                "selected_rule_id": rule,
                "covered_ttps": covered_ttps,
                "ttp_rule_counts": ttp_rule_counts,
                "pipeline_files": pipeline_files,
                "template_files": template_files,
            }
        )

    @app.get("/elastic", response_class=HTMLResponse)
    def elastic_page(
        request: Request,
        user: CurrentUser,
        db: DbDep,
        client_id: ActiveClient,
        tab: str = "",
        technique: str = "",
        rule: str = "",
        hunt: str = "",
        q: str = "",
    ):
        """Elastic Rules page: Elastic's detection rules bundled in the image. The browser's search and
        filters can be given in the address as its list takes them (``?q=lsass&platform=windows&severity=high``);
        the page keeps them there (library.js)."""
        from app.api.elastic import picked_filters, rules_list_context
        from app.services import elastic_rules as er

        if tab == "hunting":        # Elastic's hunting queries moved to the Hunting page
            return RedirectResponse(url="/hunting?source=elastic" + (f"&hunt=elastic/{hunt}" if hunt else ""),
                                    status_code=301)
        facets = {"rule_count": 0}
        with db.get_shared_connection() as conn:
            # A reference DB built before Elastic's rules were bundled has no such tables.
            if er.index_ready(conn):
                facets = er.rule_facets(conn)
        filters = picked_filters(request)
        return render_template(
            "pages/rules/elastic.html",
            request,
            {
                "user": user,
                "active_page": "elastic",
                "technique_filter": technique,
                "picked": filters,
                "facets": facets,
                "severities": er.SEVERITIES,
                "statuses": er.STATUSES,
                "source": er.commit(),
                # Deploy to: this client's destinations
                "destinations": [{"value": f"{s['id']}|{s.get('space') or 'default'}",
                                  "label": s.get("name") or s.get("space") or s.get("label")}
                                 for s in db.get_client_siems(client_id) or []],
                "search_q": q,
                **rules_list_context(db, client_id, q=q, technique=technique, filters=filters, selected=rule),
            },
        )

    @app.get("/hunting", response_class=HTMLResponse)
    def hunting_page(
        request: Request,
        user: CurrentUser,
        db: DbDep,
        client_id: ActiveClient,
        technique: str = "",
        source: str = "",
        hunt: str = "",
        q: str = "",
        platform: str = "",
    ):
        """Hunting page: Elastic's hunting queries and SigmaHQ's threat-hunting rules, bundled in the
        image. ``hunt`` (``<source>/<id>``) opens one on arrival; the list's search and filters can be
        given in the address too, and the page keeps them there (library.js)."""
        from app.api.hunting import list_context
        from app import sigma_helper
        from app.services import elastic_rules as er
        from app.services import hunt_runner, hunting

        source = source if source in dict(hunting.SOURCES) else ""
        with db.get_shared_connection() as conn:
            counts = hunting.counts(conn)
            platforms = hunting.platforms(conn)
        dests = hunt_runner.destinations_for(db, client_id)
        run = {"destinations": dests, "lookbacks": hunt_runner.LOOKBACKS, "lookback": "",
               "pipelines": sigma_helper.get_available_pipelines(),
               "index": (dests[0]["index"] if dests else "") or hunt_runner.DEFAULT_INDEX}
        return render_template(
            "pages/rules/hunting.html",
            request,
            {
                "user": user,
                "active_page": "hunting",
                "technique_filter": technique,
                "source_filter": source,
                "search_q": q,
                "platform_filter": platform,
                "sources": hunting.SOURCES,
                "counts": counts,
                "platforms": platforms,
                "elastic_commit": er.commit(),
                "run": run,
                **list_context(db, client_id, q=q, technique=technique, platform=platform, source=source, selected=hunt),
            },
        )

    @app.get("/attack-tree", response_class=HTMLResponse)
    def attack_tree_page(request: Request, user: CurrentUser):
        """Attack Tree page (placeholder)."""
        return render_template(
            "pages/core/placeholder.html",
            request,
            {
                "user": user,
                "active_page": "attack_tree",
                "page_title": "Attack Tree",
                "page_subtitle": "Visualize attack paths and detection coverage.",
            }
        )
    
    @app.get("/presentation", response_class=HTMLResponse)
    def presentation_page(request: Request, user: CurrentUser):
        """Presentation page (placeholder)."""
        return render_template(
            "pages/core/placeholder.html",
            request,
            {
                "user": user,
                "active_page": "presentation",
                "page_title": "Presentation",
                "page_subtitle": "Generate executive reports and presentations.",
            }
        )
    
    # Settings & Administration (/settings/*): one page with a tab each for Management, Diagnostics,
    # Documentation, Changelog and Profile & Preferences (pages/admin/settings_layout.html). Each tab
    # keeps its own access rule; the old addresses redirect to their tab.
    @app.get("/preferences")
    def preferences_page():
        return RedirectResponse(url="/settings/profile", status_code=302)

    @app.get("/settings")
    def settings_home(user: CurrentUser):
        """Settings opens on Management for those who may see it, else on Profile & Preferences."""
        return RedirectResponse(url="/settings/management" if user and user.is_admin() else "/settings/profile",
                                status_code=302)

    @app.get("/settings/profile", response_class=HTMLResponse)
    def settings_page(request: Request, user: CurrentUser, db: DbDep):
        """Profile & Preferences: your name and picture, theme, sign-in and API keys."""
        db_user = db.get_user_by_id(user.id) if user else None
        return render_template(
            "pages/admin/settings.html",
            request,
            {
                "user": user,
                "active_page": "settings",
                "account": db_user or {},
                "sso": {"realm": keycloak_config.current().realm},
            }
        )

    @app.get("/settings/docs/search.json")
    def docs_search_index(user: CurrentUser):
        """Every section of the guide, for the Documentation sidebar's search (docs.js)."""
        from fastapi.responses import JSONResponse
        from app.services import docs
        return JSONResponse(docs.search_index(settings.tide_version), headers={"Cache-Control": "no-store"})

    @app.get("/settings/docs/help/{topic}", response_class=HTMLResponse)
    def docs_help_panel(request: Request, user: CurrentUser, topic: str):
        """A page's ?: its section of the guide, in the side panel (macros/help.html)."""
        from fastapi import HTTPException
        from app.services import docs
        section = docs.help_section(topic, settings.tide_version)
        if section is None:
            raise HTTPException(status_code=404, detail="No help for this page")
        return render_template("partials/docs_help_panel.html", request, {"user": user, "help": section})

    @app.get("/settings/docs", response_class=HTMLResponse)
    @app.get("/settings/docs/{slug}", response_class=HTMLResponse)
    def docs_page(request: Request, user: CurrentUser, db: DbDep, client_id: OptionalClient, slug: str = ""):
        """Documentation: a landing page of the guide's groups, or one page of the guide, with the
        whole guide in the sidebar. Bookmarks to the README's old address land on the landing page.
        A page's own figures (``<tide-figures>``, TIDE at a glance) are the active client's, as its
        Dashboard shows them, for the pages the reader may open."""
        from fastapi import HTTPException
        from app.services import docs
        from app.services.route_metadata import set_crumbs
        if slug and slug not in docs.PAGES_BY_SLUG:
            raise HTTPException(status_code=404, detail="No such documentation page")
        current = docs.PAGES_BY_SLUG.get(slug)
        set_crumbs(request, [("Settings", "/settings"),
                             ("Documentation", "/settings/docs" if slug else None)] + ([(current.title, None)] if current else []))
        doc = docs.page(slug, settings.tide_version) if current else None
        if doc:
            doc = docs.live(doc, lambda source, metrics: _doc_figures(request, user, db, client_id, source, metrics))
        return render_template(
            "pages/admin/docs.html",
            request,
            {"user": user, "active_page": "docs", "doc": doc,
             "doc_page": current, "doc_nav": docs.nav(), "doc_slug": slug},
        )

    def _doc_figures(request: Request, user, db, client_id: Optional[str], source: str, metrics: list) -> str:
        """A guide page's ``<tide-figures>``: a Dashboard section's cards for the active client, or ""
        when there is no client, no such source, or the reader may not open its page."""
        from app.api.dashboard import section_view
        from app.services import dashboards
        src = dashboards.SOURCES.get(source)
        resource = AuthMiddleware.PATH_RESOURCE_MAP.get(src.page) if src else None
        if not client_id or not resource or (user and not user.can_read(resource)):
            return ""
        card = dashboards.clean([{"type": "section", "source": source, "w": 12, "name": "", "filters": {},
                                  "metrics": metrics}])[0]
        cards = request.app.state.templates.get_template("partials/dashboard_section.html").render({
            "request": request, "card": card, "view": section_view(db, client_id, card),
            "env": settings, "app_settings": db.get_all_settings()})
        return f'<div class="doc-figures"><div class="doc-figures__label">In your TIDE now</div><div class="metrics-grid">{cards}</div></div>'

    @app.get("/settings/changelog", response_class=HTMLResponse)
    def changelog_page(request: Request, user: CurrentUser):
        """Changelog: every change in this major version, from the CHANGELOG."""
        from app.services import docs
        return render_template(
            "pages/admin/docs.html",
            request,
            {"user": user, "active_page": "changelog", "doc": docs.page(docs.CHANGELOG.slug, settings.tide_version),
             "doc_page": docs.CHANGELOG, "doc_nav": None, "doc_slug": docs.CHANGELOG.slug},
        )

    @app.get("/clients")
    def clients_page():
        """The clients are listed in Settings → Management → Clients; the old address goes there."""
        return RedirectResponse(url="/settings/management?tab=clients", status_code=302)

    @app.get("/clients/{client_id}", response_class=HTMLResponse)
    def client_detail_page(request: Request, client_id: str, user: CurrentUser, db: DbDep):
        """Client detail page with SIEM linking and user assignment."""
        if user and not user.is_admin(client_id):   # admin of THIS client, not just the active one
            from fastapi.responses import RedirectResponse
            return RedirectResponse(url="/", status_code=302)
        client = db.get_client(client_id)
        if not client:
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Client not found")
        client_siems = db.get_client_siems(client_id)
        client_users = db.get_client_users(client_id)
        # Available SIEMs — show all so same SIEM can be linked as production + staging
        all_siems = db.list_siem_inventory()
        available_siems = all_siems
        # CTI connectors linked to this client (new generic framework).
        # Per-tenant linking lives here on the client detail page, mirroring
        # the SIEM/OpenCTI pattern, so operators add/remove connectors from
        # the same surface as every other tenant-scoped resource.
        try:
            from app.api.management import _client_connector_rows
            client_connectors, available_connectors = _client_connector_rows(client_id, db)
        except Exception as _exc:
            logger.warning(f"client_connectors read for client {client_label(client_id)} failed: {_exc}")
            client_connectors, available_connectors = [], []
        # Users not yet on this client, for Add users
        from app.api.management import users_to_add
        available_users = users_to_add(db, client_users)
        # Roles available for tenant assignment + each assigned user's roles here and how they sign in.
        all_roles = db.get_all_roles()
        from app.api.management import _decorate_client_users
        _decorate_client_users(db, client_id, client_users)
        # Systems and baselines assigned to this client
        from app.inventory_engine import list_systems, list_playbooks, get_system_summaries
        from app.services.tenant_manager import tenant_context_for
        with tenant_context_for(client_id):
            client_systems = list_systems(client_id=client_id)
            client_baselines = list_playbooks(client_id=client_id)
            all_systems = list_systems()
            all_baselines = list_playbooks()
            system_summaries = get_system_summaries(client_id=client_id)
        # Available systems/baselines not already assigned to this client
        assigned_sys_ids = {s.id for s in client_systems}
        available_systems = [s for s in all_systems if s.id not in assigned_sys_ids]
        assigned_bl_ids = {b.id for b in client_baselines}
        available_baselines = [b for b in all_baselines if b.id not in assigned_bl_ids]
        # SIEM rule counts keyed by (siem_id, space). Detection rules are
        # per-tenant since 4.1.13, so we read this client's tenant DB
        # directly. Two SIEMs sharing a Kibana space-name produce
        # different (siem_id, space) keys — display stays isolated.
        siem_rule_counts: dict = {}
        siem_rule_counts_by_pair: dict = {}
        try:
            from app.services.tenant_manager import resolve_tenant_db_path
            import duckdb
            tenant_path = resolve_tenant_db_path(client_id, settings.data_dir)
            if tenant_path and os.path.exists(tenant_path):
                conn = duckdb.connect(tenant_path, read_only=False)
                try:
                    rows = conn.execute(
                        "SELECT siem_id, space, COUNT(*) AS total, "
                        "SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END) AS enabled "
                        "FROM detection_rules "
                        "WHERE space IS NOT NULL AND siem_id IS NOT NULL "
                        "GROUP BY siem_id, space"
                    ).fetchall()
                finally:
                    conn.close()
                for sid, space, total, enabled in rows:
                    entry = {"total": int(total), "enabled": int(enabled or 0)}
                    siem_rule_counts_by_pair[f'{sid}|{str(space).lower()}'] = entry
                    siem_rule_counts[str(space)] = entry  # legacy fallback
        except Exception as _exc:
            logger.warning(f"siem_rule_counts read for client {client_label(client_id)} failed: {_exc}")
        from app.api.management import (
            can_switch_to_client, client_data_windows_context, client_gitlab_context, destination_colors_context,
        )
        return render_template(
            "pages/admin/client_detail.html",
            request,
            {
                "user": user,
                "active_page": "management",
                "active_tab": request.query_params.get("tab", ""),   # which of the page's tabs opens (#108)
                "client": client,
                "client_siems": client_siems,
                "client_users": client_users,
                "available_siems": available_siems,
                "available_users": available_users,
                "all_roles": all_roles,
                "client_connectors": client_connectors,
                "available_connectors": available_connectors,
                "siems": all_siems,
                "client_systems": client_systems,
                "client_baselines": client_baselines,
                "available_systems": available_systems,
                "available_baselines": available_baselines,
                "system_summaries": system_summaries,
                "siem_rule_counts": siem_rule_counts,
                "siem_rule_counts_by_pair": siem_rule_counts_by_pair,
                "all_clients": [c for c in db.list_clients() if c["id"] != client_id],
                "can_switch": can_switch_to_client(user, client_id, db),
                **client_data_windows_context(client_id, db),
                **{k: v for k, v in client_gitlab_context(client_id, db).items() if k != "client"},
                **destination_colors_context(client_siems),
            }
        )
    
    @app.get("/management")
    def management_redirect(request: Request):
        query = f"?{request.url.query}" if request.url.query else ""
        return RedirectResponse(url=f"/settings/management{query}", status_code=302)

    @app.get("/settings/management", response_class=HTMLResponse)
    def management_page(request: Request, user: CurrentUser, db: DbDep):
        """Management hub — admin-only area for Clients, SIEMs, Users, Permissions."""
        if user and not user.is_admin():
            return RedirectResponse(url="/", status_code=302)
        tab = request.query_params.get("tab", "clients")
        # Only the Tenants & users tabs honour ?tab=: Clients, Users and, for super admins, Role
        # defaults (#133). Anything else (the retired "permissions") opens Clients.
        if tab not in (("clients", "users", "role-defaults") if user and user.is_superadmin else ("clients", "users")):
            tab = "clients"
        return render_template(
            "pages/admin/management.html",
            request,
            {
                "user": user,
                "active_page": "management",
                "active_tab": tab,
            }
        )
    
    # --- SYNC API ---
    # A rule sync starts from Rule Health (app/api/rules.py); this is its progress tracker.

    @app.get("/api/sync/status", response_class=HTMLResponse)
    def get_sync_status(request: Request, user: CurrentUser, job_id: Optional[str] = None, seen: Optional[str] = None):
        """Return one sync job's status as an HTMX partial.

        ``job_id`` identifies which sync to watch (from the tracker Rule
        Health's Sync returned) — without it, or if the job is
        unknown (evicted, or from before a restart), this reports idle
        rather than guessing at someone else's sync. Once its rules are up to date (its first stage
        ended) and the tracker hasn't been told (``seen``), the answer refreshes the rules (refreshRules)
        and the tracker asks on as ``seen=rules``, so they are refreshed once while the checks go on.
        """
        job = _sync_jobs.get(job_id) if job_id else None
        if job is None:
            return HTMLResponse('<div id="sync-status"></div>')
        state = job["state"]
        message = job["message"]

        from app.services.icons import icon as _icon
        if state == "running":
            elapsed = ""
            if job["started_at"]:
                secs = int(time.time() - job["started_at"])
                elapsed = f" ({secs}s)"
            ready = job.get("rules_ready") is not None
            return HTMLResponse(f"""
            <div id="sync-status"
                 hx-get="/api/sync/status?job_id={job_id}{'&seen=rules' if ready else ''}"
                 hx-trigger="every 1s"
                 hx-swap="outerHTML"
                 class="sync-tracker sync-running">
                <span class="sync-spinner"></span>
                <span>{message}{elapsed}</span>
            </div>
            """, headers={"HX-Trigger": "refreshRules"} if ready and seen != "rules" else None)
        elif state == "complete":
            # Refreshes the rules and their metrics (refreshRules, syncComplete); the tracker
            # clears itself after 4 s (data-clear-after, actions.js).
            return HTMLResponse(f"""
            <div id="sync-status" class="sync-tracker sync-complete" data-clear-after="4000">
                {_icon("check-circle", "16")}
                <span>{"Checks complete" if job.get("checks") else "Sync complete"}</span>
            </div>
            """, headers={"HX-Trigger": "refreshRules, syncComplete"})
        elif state == "error":
            return HTMLResponse(f"""
            <div id="sync-status" class="sync-tracker sync-error" data-clear-after="6000">
                {_icon("circle-x", "16")}
                <span>Sync failed: {message}</span>
            </div>
            """)
        else:
            # idle
            return HTMLResponse('<div id="sync-status"></div>')

    # Add APM middleware last so it is index 0 at runtime and captures the
    # full request lifecycle across all existing middleware/handlers.
    if settings.elastic_apm_enabled:
        if ElasticAPM is None or elasticapm is None:
            logger.warning("Elastic APM enabled but elasticapm package is unavailable; continuing without APM")
        elif not settings.elastic_apm_server_url:
            logger.warning("Elastic APM enabled but ELASTIC_APM_SERVER_URL is empty; continuing without APM")
        else:
            apm_config = {
                "SERVICE_NAME": settings.elastic_apm_service_name,
                "SERVER_URL": settings.elastic_apm_server_url,
                "ENABLED": settings.elastic_apm_enabled,
                "CENTRAL_CONFIG": settings.elastic_apm_central_config,
                "ENVIRONMENT": "production",
            }
            if settings.elastic_apm_secret_token:
                apm_config["SECRET_TOKEN"] = settings.elastic_apm_secret_token
            if settings.elastic_apm_api_key:
                apm_config["API_KEY"] = settings.elastic_apm_api_key
            app.state.apm_client = elasticapm.Client(apm_config)
            app.add_middleware(ElasticAPM, client=app.state.apm_client)
            logger.info(
                "Elastic APM middleware enabled (service=%s, server=%s, central_config=%s)",
                settings.elastic_apm_service_name,
                settings.elastic_apm_server_url,
                settings.elastic_apm_central_config,
            )
    else:
        logger.info("Elastic APM disabled (ELASTIC_APM_ENABLED=false)")
    
    return app


# Create app instance
app = create_app()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)  # nosec B104 # only when run directly, in the container, which only nginx reaches
