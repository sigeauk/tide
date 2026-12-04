"""
Database service for TIDE - DuckDB operations.
Ported from the original Streamlit database.py to a FastAPI-friendly singleton pattern.
"""

import duckdb
import json
import os
import re

from app.services import errors
from app.services.credentials import PREFIX as CREDENTIAL_PREFIX, reveal_fields, reveal_or_none, seal
from app.services.search_query import SearchQuery
import time
import uuid
import pandas as pd
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional, Tuple, Set, Iterable
from contextlib import contextmanager
from threading import Lock

from app.config import get_settings
from app.models.rules import DetectionRule, RuleHealthMetrics, RuleFilters
from app.models.threats import ThreatActor, ThreatLandscapeMetrics

import logging

from app.log import rule_label, siem_label, client_label

logger = logging.getLogger(__name__)

_CONN_ERROR_LOCK = Lock()
_CONN_ERROR_LAST_MSG = ""
_CONN_ERROR_LAST_TS = 0.0
_CONN_ERROR_SUPPRESSED = 0


def _squash_null_runs(text: str) -> str:
    """Compact long comma-separated NULL runs produced by DuckDB internals."""

    def _replace(match: re.Match) -> str:
        run = match.group(0)
        null_count = run.upper().count("NULL")
        return f"NULL, ... [{null_count - 1} NULLs omitted]"

    # Keep small NULL lists intact; collapse only very long payload runs.
    return re.sub(r"NULL(?:\s*,\s*NULL){8,}", _replace, text, flags=re.IGNORECASE)


def _log_connection_error(prefix: str, exc: Exception, dedupe_window_s: float = 10.0) -> None:
    """Log compact connection errors without flooding repeated identical lines."""
    global _CONN_ERROR_LAST_MSG, _CONN_ERROR_LAST_TS, _CONN_ERROR_SUPPRESSED

    msg = _compact_exc_message(exc)
    code = {"code": errors.classify(exc)}
    now = time.time()
    with _CONN_ERROR_LOCK:
        if msg == _CONN_ERROR_LAST_MSG and (now - _CONN_ERROR_LAST_TS) < dedupe_window_s:
            _CONN_ERROR_SUPPRESSED += 1
            return

        if _CONN_ERROR_SUPPRESSED > 0 and _CONN_ERROR_LAST_MSG:
            logger.error(
                "%s: repeated %d similar errors suppressed (last=%s)",
                prefix,
                _CONN_ERROR_SUPPRESSED,
                _CONN_ERROR_LAST_MSG,
                extra=code,
            )
            _CONN_ERROR_SUPPRESSED = 0

        _CONN_ERROR_LAST_MSG = msg
        _CONN_ERROR_LAST_TS = now

    logger.error("%s: %s", prefix, msg, extra=code)


def _compact_exc_message(exc: Exception, max_len: int = 260) -> str:
    """Return a log-safe exception message.

    Some DuckDB failures include massive vector dumps (thousands of values)
    in ``str(exc)``. Logging those verbatim floods container logs and makes
    real errors hard to find.
    """
    text = str(exc or "").replace("\n", " ").strip()
    text = _squash_null_runs(text)
    # DuckDB can append very large vector dumps after "Chunk:"; keep the
    # actionable prefix and suppress the payload noise.
    cut_tokens = (" Chunk:", " Chunk -", "\tChunk:")
    for token in cut_tokens:
        idx = text.find(token)
        if idx != -1:
            text = text[:idx].rstrip() + " ... [payload omitted]"
            break
    if len(text) <= max_len:
        return text
    return f"{text[:max_len]} ... [truncated {len(text) - max_len} chars]"

def normalize_rule_states(states) -> List[str]:
    """The State filter's choices as the filter reads them: "unlinked", "linked", "offline",
    "deprecated" -- one per badge, so each rule has exactly one. "live" is the State filter before
    it was split into Unlinked and Linked (6.1.4): in saved dashboards and bookmarks it still means
    every live rule, so it reads as both."""
    out: List[str] = []
    for s in states or []:
        s = str(s).strip().lower()
        for v in (("unlinked", "linked") if s == "live" else (s,)):
            if v and v not in out:
                out.append(v)
    return out


def rule_state(rule, offline_scopes) -> str:
    """A rule's lifecycle state for the State filter and badge: "deprecated", "offline" or "live".

    ``offline_scopes`` is :meth:`DatabaseService.get_offline_scopes`."""
    if rule.deprecated:
        return "deprecated"
    if (rule.siem_id, rule.space) in offline_scopes:
        return "offline"
    return "live"


def _siem_address(url):
    """A SIEM's Kibana or Elasticsearch address as it is kept: without a trailing "/", which TIDE's calls
    would double ("//s/…"), and Kibana answers a path starting "//" with "Not Found". None stays None."""
    return url.strip().rstrip("/") if isinstance(url, str) else url


def destination_key(siem_id, space) -> str:
    """A destination as the SIEM filter names it: "siem_id|space", the space lowercased."""
    return f"{siem_id}|{str(space).lower()}"


def rule_badge(rule, offline_scopes, links, linked_to: Optional[str] = None) -> str:
    """A rule's State badge, which the State filter matches: "deprecated", "offline", "linked" or
    "unlinked" (``links``: :meth:`DatabaseService.rule_link_destinations`). With ``linked_to``
    ("siem_id|space"), Linked to narrows Linked: a rule linked only elsewhere is "linked_elsewhere"."""
    state = rule_state(rule, offline_scopes)
    if state != "live":
        return state
    dests = links.get((rule.rule_id, rule.siem_id, rule.space))
    if not dests:
        return "unlinked"
    return "linked" if not linked_to or destination_key(*linked_to.partition("|")[::2]) in dests else "linked_elsewhere"


# Validate's Show checklist: a rule's validation_status, worded as the metrics' Validated card.
VALIDATION_STATES = (("valid", "Validated"), ("amber", "Due soon"), ("expired", "Expired"), ("never", "Never validated"))


def in_validated_range(rule, lo: Optional[datetime], hi: Optional[datetime], statuses) -> bool:
    """Validate's date range narrows the validated rules to those validated in it. A never-validated
    rule has no date, so a range leaves it out unless Never validated is ticked."""
    d = rule.validation_date
    if d is None:
        return (lo is None and hi is None) or "never" in statuses
    return (lo is None or d >= lo) and (hi is None or d <= hi)


# Schema version for migrations
SCHEMA_VERSION = 120

# The per-client role that opens Diagnostics for that client. Only a super admin can grant or
# revoke it (set_user_roles(grant_support=...)).
SUPPORT_ROLE = "SUPPORT"
# The role that runs a client's simulations (page:simulations), beside ADMIN, ANALYST and ENGINEER
# (decided 2026-11-22). Only a super admin can grant or revoke it, as SUPPORT.
SIM_ADMIN_ROLE = "SIM_ADMIN"
SUPER_ADMIN_ROLES = (SUPPORT_ROLE, SIM_ADMIN_ROLE)     # roles only a super admin grants or revokes
# The roles Keycloak's Role mapping gives (#133, app.services.keycloak_roles): a starting role, and the
# clients a mapping names, for an account its first sign-in makes. After that a user's clients and roles
# are TIDE's alone. SUPPORT and SIM_ADMIN stay a super admin's to grant.
KEYCLOAK_ROLES = ("ADMIN", "ENGINEER", "ANALYST")
SSO_PROVIDERS = ("keycloak", "hybrid")

# Default colours offered (and auto-assigned) for a linked SIEM+space destination -- distinct
# from each other at a glance, and legible as small dots/pills in both light and dark themes.
DESTINATION_COLOR_PALETTE = [
    "#3b82f6",  # blue
    "#22c55e",  # green
    "#f97316",  # orange
    "#a855f7",  # purple
    "#ec4899",  # pink
    "#14b8a6",  # teal
    "#eab308",  # yellow
    "#ef4444",  # red
    "#6366f1",  # indigo
    "#84cc16",  # lime
]


def _scope_predicate(
    scopes: Optional[List[Tuple[str, str]]],
    table_alias: str = "",
) -> Tuple[str, list]:
    """Build a (siem_id, space) composite WHERE fragment for tenant scoping.

    Per CLAUDE.md §8.2 guarantee 4 / §8.3, ANY query that filters
    ``detection_rules`` by space alone leaks rules between two SIEMs that
    share a Kibana space name. This helper is the single source of truth for
    the correct predicate shape; every reader that takes a tenant scope must
    route through it.

    Args:
        scopes: List of ``(siem_id, space)`` tuples (typically from
            :py:meth:`get_client_siem_scopes`). Spaces are matched
            case-insensitively to mirror the LOWER() normalisation used at
            insert time.
        table_alias: Optional table alias / qualifier (e.g. ``"dr"``) to
            prefix the column references when used inside a JOIN.

    Returns:
        Tuple ``(sql_fragment, params)``. ``sql_fragment`` is wrapped in
        parentheses and is safe to drop straight after ``WHERE`` /
        ``AND`` / ``OR``. ``params`` is the flat positional bind list.
        When ``scopes`` is empty/None the helper returns ``("1=0", [])``
        so the caller's query short-circuits to zero rows rather than
        unintentionally returning the whole table.
    """
    if not scopes:
        return "1=0", []
    prefix = f"{table_alias}." if table_alias else ""
    frag = " OR ".join(
        f"({prefix}siem_id = ? AND LOWER({prefix}space) = ?)" for _ in scopes
    )
    params: list = []
    for sid, sp in scopes:
        params.append(sid)
        params.append((sp or "").lower())
    return f"({frag})", params


def validation_key(rule_id, raw_data=None) -> str:
    """The id a rule's validation is stored under.

    TIDE's ``rule_id`` is Kibana's saved-object id, which is different in every space and SIEM.
    Kibana's own ``rule_id`` (in the rule JSON) is kept when a rule is promoted, migrated or
    imported, so validation follows the rule by that id. Falls back to TIDE's id.
    """
    if isinstance(raw_data, str):
        try:
            raw_data = json.loads(raw_data)
        except Exception:
            raw_data = None
    if isinstance(raw_data, dict) and raw_data.get("rule_id"):
        return str(raw_data["rule_id"])
    return str(rule_id)


# SQL for the same key, for queries that do not load the rule JSON
VALIDATION_KEY_SQL = "COALESCE(json_extract_string(raw_data, '$.rule_id'), rule_id)"

# What Rule Health's search looks in (and the technique side panel's, which shows the grid's rules).
RULE_SEARCH_COLUMNS = ("name", "author", "rule_id", "array_to_string(mitre_ids, ',')")

# Why a rule left TIDE, in its history (record_rule_removals), for each removal TIDE makes itself.
_NO_RULES_LEFT = "Removed from TIDE: Kibana returned no rules for its space at a sync."
RULE_REMOVED_UNLINKED = "Removed from TIDE: its destination was unlinked from this client."
RULE_REMOVED_NOT_LINKED = "Removed from TIDE: its destination is no longer linked to this client."
RULE_REMOVED_NOT_HELD = ("Removed from TIDE: its Wazuh destination holds only the rules with an ATT&CK technique "
                         "and the custom ones.")


def rule_json_keys(raw_data) -> Tuple[str, Optional[str], str, Optional[datetime]]:
    """``(kibana_rule_id, rule_language, rule_type, rule_updated_at)`` from a rule's Kibana JSON
    (dict or text), as stored in detection_rules' columns of the same names: '' when the JSON has no
    rule_id or type, None when it has no language or no ``updated_at`` (when Kibana last changed the
    rule, as naive UTC: kibana_utc). Every writer of raw_data keeps them in step."""
    if isinstance(raw_data, str):
        try:
            raw_data = json.loads(raw_data)
        except Exception:
            raw_data = None
    if not isinstance(raw_data, dict):
        return "", None, "", None
    language = raw_data.get("language")
    return (str(raw_data.get("rule_id") or ""), (str(language) if language is not None else None),
            str(raw_data.get("type") or ""), kibana_utc(raw_data.get("updated_at")))


# A rule's score detail: its own column (app.services.rule_facts.KEPT), else inside its JSON for a row stored
# before it moved there (rule_facts.fill moves it at start-up).
SCORE_DETAIL_SQL = "COALESCE(score_detail, CAST(json_extract(raw_data, '$.score_detail') AS VARCHAR))"


def _loads_dict(value) -> Optional[Dict[str, Any]]:
    """A JSON object (text or already a dict) as a dict; None for anything else."""
    if isinstance(value, dict):
        return value
    try:
        found = json.loads(value) if value else None
    except (TypeError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def kibana_utc(value) -> Optional[datetime]:
    """A Kibana timestamp (ISO text or datetime) as a naive UTC datetime, or None. History keeps it
    in this form as ``elastic_timestamp``, which the sync matches on to record a change only once."""
    if not value:
        return None
    if not isinstance(value, datetime):
        try:
            value = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def utc_to_local(value: Optional[datetime]) -> Optional[datetime]:
    """A naive UTC datetime as TIDE's local time (naive): the time every history entry is kept in,
    as ``now()`` and ``datetime.now()`` give it."""
    return value.replace(tzinfo=timezone.utc).astimezone().replace(tzinfo=None) if value else None


# The rule history tables' secondary indexes: (table, index, columns).
HISTORY_INDEXES = (
    ("rule_lifecycle_history", "idx_rule_lifecycle_rule", "rule_id, siem_id, space, client_id"),
    ("rule_lifecycle_history", "idx_rule_lifecycle_created", "created_at DESC"),
    ("rule_score_history", "idx_rule_score_history_rule", "rule_id, siem_id, space, client_id"),
    ("rule_score_history", "idx_rule_score_history_created", "created_at DESC"),
)


@contextmanager
def history_index_dropped(conn, index: str):
    """Drop one of ``HISTORY_INDEXES`` while its columns are updated, and build it again after.
    DuckDB updates an indexed column by deleting and re-inserting the row in every index of the
    table, and an index missing rows then stops the commit and the process. With the column's
    index dropped the rows are updated in place, and the index is rebuilt whole from the rows."""
    table, columns = next((t, c) for t, i, c in HISTORY_INDEXES if i == index)
    conn.execute(f"DROP INDEX IF EXISTS {index}")
    try:
        yield
    finally:
        conn.execute(f"CREATE INDEX IF NOT EXISTS {index} ON {table} ({columns})")


# Fill kibana_rule_id / rule_language for rows written before they existed (rule_json_keys in SQL).
RULE_KEY_BACKFILL_SQL = (
    "UPDATE detection_rules SET "
    "kibana_rule_id = CASE WHEN json_valid(raw_data) THEN COALESCE(json_extract_string(raw_data, '$.rule_id'), '') ELSE '' END, "
    "rule_language = CASE WHEN json_valid(raw_data) THEN json_extract_string(raw_data, '$.language') END "
    "WHERE kibana_rule_id IS NULL"
)
# rule_type came later (6.3.5): filled on its own for rows that have the other two.
RULE_TYPE_BACKFILL_SQL = (
    "UPDATE detection_rules SET "
    "rule_type = CASE WHEN json_valid(raw_data) THEN COALESCE(json_extract_string(raw_data, '$.type'), '') ELSE '' END "
    "WHERE rule_type IS NULL"
)
# rule_updated_at (7.0.1, Rule Health's Last updated): Kibana writes updated_at in UTC ("…Z"), kept naive
# as kibana_utc does. A rule whose JSON has none stays NULL.
RULE_UPDATED_AT_SQL = "TRY_CAST(replace(substr(json_extract_string(raw_data, '$.updated_at'), 1, 19), 'T', ' ') AS TIMESTAMP)"
RULE_UPDATED_BACKFILL_SQL = (
    f"UPDATE detection_rules SET rule_updated_at = {RULE_UPDATED_AT_SQL} "
    "WHERE rule_updated_at IS NULL AND json_valid(raw_data) AND json_extract_string(raw_data, '$.updated_at') IS NOT NULL"
)


def validation_for(validation_data: Dict[str, Dict[str, str]], rule_id, rule_name) -> Dict[str, str]:
    """The validation record for a rule: by rule id, else (rows not yet bound to an id) by name."""
    return validation_data.get(str(rule_id)) or validation_data.get(str(rule_name)) or {}


class DatabaseService:
    """
    Singleton database service for DuckDB operations.
    Thread-safe with connection pooling and retry logic.
    """
    
    _instance: Optional["DatabaseService"] = None
    _lock: Lock = Lock()
    
    def __new__(cls) -> "DatabaseService":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        
        self.settings = get_settings()
        self.db_path = self.settings.db_path
        self._conn_lock = Lock()
        
        # Ensure directories exist
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)

        # Reference data (ATT&CK, NIST, Sigma index) must be built before the
        # first connection opens, because every connection attaches it read-only.
        try:
            from app.services.reference_db import ensure_reference_db
            state = ensure_reference_db()
            logger.info("Reference DB: updated=%s reason=%s", state.get("updated"), state.get("reason"))
        except Exception as exc:
            logger.error("Reference DB build failed: %s", exc, exc_info=True, extra={"code": errors.D565})

        # Initialize database
        self._init_db()
        self._initialized = True
        logger.info("DuckDB Service initialized")
    
    @contextmanager
    def get_connection(self, read_only: bool = False, retries: int = 5, delay: float = 0.5):
        """
        Context manager for database connections with retry logic.
        Routes to the tenant DB when a tenant context is active,
        otherwise connects to the shared DB.
        """
        from app.services.tenant_manager import get_tenant_db_path
        db_path = get_tenant_db_path() or self.db_path

        # 4.1.0 P2 — Tenant-scope guard. If we're inside a request that the
        # middleware classified as tenant-required AND no tenant context is
        # active, the caller is about to read from the *shared* DB on a route
        # that should be tenant-scoped. This is the exact class of bug that
        # caused the 4.0.13 OpenCTI leak. Emit a tide.error JSON line so the
        # incident is greppable; default mode is warn-only (logs the leak,
        # serves the request) but `TIDE_ISOLATION_STRICT=1` upgrades to a
        # hard 500 so the regression cannot ship.
        if get_tenant_db_path() is None:
            try:
                from app.services.log_context import get_context
                ctx = get_context()
                if ctx.get("tenant_required"):
                    msg = (
                        f"isolation_violation route={ctx.get('route')} "
                        f"user={ctx.get('user_id')} req={ctx.get('request_id')}"
                    )
                    logger.error(msg)
                    if os.getenv("TIDE_ISOLATION_STRICT", "0") == "1":
                        raise RuntimeError(
                            "Tenant context required for "
                            f"{ctx.get('method')} {ctx.get('route')} "
                            "(set X-Client-ID header or use ActiveClient dep)"
                        )
            except RuntimeError:
                raise
            except Exception:  # pragma: no cover - guard must never break a request
                pass

        # 4.1.0 P3 — connection pool. The pool itself handles per-path
        # mutual exclusion (Queue with maxsize=MAX_PER_TENANT) so we no
        # longer need self._conn_lock around the connect() call. We do
        # still retry on lock contention because a *different* process
        # (e.g. the sync worker) could be holding a write lock on the
        # underlying file.
        from app.services.connection_pool import get_pool
        pool = get_pool()
        attempt = 0
        while attempt < retries:
            try:
                with pool.acquire(db_path) as conn:
                    yield conn
                return
            except duckdb.IOException as e:
                if "lock" in str(e).lower():
                    attempt += 1
                    logger.warning(f"DB Locked. Retrying ({attempt}/{retries})...")
                    time.sleep(delay)
                else:
                    raise
            except Exception as e:
                _log_connection_error("DB Connection failed", e)
                raise
        raise duckdb.IOException("Database locked by another process.")

    @contextmanager
    def get_shared_connection(self, read_only: bool = False, retries: int = 5, delay: float = 0.5):
        """
        Context manager that always connects to the shared database,
        ignoring any active tenant context.  Used for auth, RBAC,
        client management, and SIEM inventory operations.
        """
        from app.services.connection_pool import get_pool
        pool = get_pool()
        attempt = 0
        while attempt < retries:
            try:
                with pool.acquire(self.db_path) as conn:
                    yield conn
                return
            except duckdb.IOException as e:
                if "lock" in str(e).lower():
                    attempt += 1
                    logger.warning(f"Shared DB Locked. Retrying ({attempt}/{retries})...")
                    time.sleep(delay)
                else:
                    raise
            except Exception as e:
                _log_connection_error("Shared DB Connection failed", e)
                raise
        raise duckdb.IOException("Shared database locked by another process.")
    
    def _get_schema_version(self, conn) -> int:
        """Get current schema version from database."""
        try:
            result = conn.execute("""
                SELECT table_name FROM information_schema.tables 
                WHERE table_name = 'schema_version'
            """).fetchone()
            
            if result:
                version = conn.execute(
                    "SELECT version FROM schema_version ORDER BY applied_at DESC LIMIT 1"
                ).fetchone()
                return version[0] if version else 0
            return 0
        except:
            return 0
    
    def _ensure_wazuh_tables_in_tenants(self, conn, migration: int) -> None:
        """Create the Wazuh tables (app.services.wazuh_assets.DDL) in every tenant DB that exists. New
        tenant DBs get them from _create_tenant_schema."""
        from app.services import wazuh_assets
        self._in_every_tenant(conn, migration, wazuh_assets.ensure, "Wazuh tables ensured")

    @staticmethod
    def add_system_platforms_column(tconn) -> None:
        """Migration 109 for one tenant DB (and every new tenant). Idempotent. The platforms a person
        adds to a system (Edit system), beside those its devices show (app.services.attack_detection)."""
        tconn.execute("ALTER TABLE systems ADD COLUMN IF NOT EXISTS platforms VARCHAR[]")

    def _in_every_tenant(self, conn, migration: int, apply, done: str) -> None:
        """Run ``apply(tenant_conn)`` on every tenant DB that exists. Additive changes only; a tenant that
        can't be opened is logged and skipped."""
        try:
            rows = conn.execute("SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL").fetchall()
        except Exception as exc:
            logger.warning(f"Migration {migration}: could not list tenant DBs: {exc}")
            rows = []
        data_dir = os.path.dirname(self.db_path)
        migrated = 0
        for cid, cname, fname in rows:
            tdb_path = os.path.join(data_dir, fname)
            if not os.path.exists(tdb_path):
                logger.warning(f"Migration {migration}: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                continue
            try:
                tconn = duckdb.connect(tdb_path)
                try:
                    apply(tconn)
                    migrated += 1
                finally:
                    tconn.close()
            except Exception as exc:
                logger.error(f"Migration {migration}: failed on {fname} ({cname}): {exc}")
        logger.info("Migration %d: %s in %d tenant DB(s).", migration, done, migrated)

    def _set_schema_version(self, conn, version: int):
        """Record schema version in database."""
        conn.execute("""
            CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY,
                applied_at TIMESTAMP
            )
        """)
        conn.execute("""
            INSERT INTO schema_version (version, applied_at)
            VALUES (?, now())
            ON CONFLICT (version) DO UPDATE SET applied_at = now()
        """, [version])

    def _backfill_legacy_opencti_to_connectors(self, conn) -> int:
        """No-op since 5.0.0.

        The legacy OpenCTI GraphQL path has been fully retired and
        migration 50 drops the source tables (``opencti_inventory`` /
        ``client_opencti_map``) along with any ``cti_connectors`` rows
        whose vendor is the legacy ``opencti``. This method is kept as
        a stub so older callers (e.g. migration 47, which is now also
        a no-op for fresh installs since migration 50 unconditionally
        wipes its output) don't blow up when they import it.
        """
        return 0

    def _backfill_legacy_opencti_to_connectors_DISABLED(self, conn) -> int:
        """Original 4.1.20 implementation retained for archaeology only."""
        import json as _json
        backfilled = 0
        try:
            tables = {
                r[0] for r in conn.execute(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'main'"
                ).fetchall()
            }
            if "opencti_inventory" not in tables or "cti_connectors" not in tables:
                return 0
            src_rows = conn.execute(
                "SELECT id, label, url, token_enc, is_active, "
                "COALESCE(kind, 'actors'), created_at, updated_at "
                "FROM opencti_inventory"
            ).fetchall()
            for (oid, label, url, token_enc, is_active, kind,
                 created_at, updated_at) in src_rows:
                existing = conn.execute(
                    "SELECT 1 FROM cti_connectors "
                    "WHERE vendor = 'opencti' AND label = ? LIMIT 1",
                    [label],
                ).fetchone()
                if existing:
                    continue
                config = seal(_json.dumps({
                    "url": url or "",
                    "token": reveal_or_none(token_enc) or "",
                    "legacy_opencti_id": oid,
                }))
                conn.execute(
                    "INSERT INTO cti_connectors "
                    "(vendor, label, is_active, kind, config_json, "
                    "created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ["opencti", label, bool(is_active),
                     kind if kind in ("actors", "cti", "both") else "actors",
                     config,
                     created_at, updated_at],
                )
                new_id_row = conn.execute(
                    "SELECT id FROM cti_connectors "
                    "WHERE vendor = 'opencti' AND label = ? "
                    "ORDER BY created_at DESC LIMIT 1",
                    [label],
                ).fetchone()
                if new_id_row:
                    new_id = new_id_row[0]
                    try:
                        client_links = conn.execute(
                            "SELECT client_id FROM client_opencti_map "
                            "WHERE opencti_id = ?", [oid]
                        ).fetchall()
                    except Exception:
                        client_links = []
                    for (cid,) in client_links:
                        conn.execute(
                            "INSERT INTO cti_connector_clients "
                            "(connector_id, client_id) VALUES (?, ?) "
                            "ON CONFLICT DO NOTHING",
                            [new_id, cid],
                        )
                backfilled += 1
            if backfilled:
                logger.info(
                    "Legacy OpenCTI back-fill: copied %d row(s) into cti_connectors",
                    backfilled,
                )
        except Exception as exc:
            logger.warning(
                f"Legacy OpenCTI back-fill skipped: {exc!r}"
            )
        return backfilled

    def _run_migrations(self, conn):
        """Run database migrations."""
        current_version = self._get_schema_version(conn)
        
        if current_version >= SCHEMA_VERSION:
            return
        
        logger.info(f"Running migrations from v{current_version} to v{SCHEMA_VERSION}...")
        
        # Migration 1: Initial schema
        if current_version < 1:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS threat_actors (
                    name VARCHAR PRIMARY KEY,
                    description VARCHAR,
                    ttps VARCHAR[],
                    ttp_count INTEGER,
                    aliases VARCHAR,
                    origin VARCHAR,
                    last_updated TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS detection_rules (
                    rule_id VARCHAR PRIMARY KEY,
                    name VARCHAR,
                    severity VARCHAR,
                    author VARCHAR,
                    enabled INTEGER,
                    space VARCHAR,
                    score INTEGER,
                    quality_score INTEGER,
                    meta_score INTEGER,
                    score_mapping INTEGER,
                    score_field_type INTEGER,
                    score_search_time INTEGER,
                    score_language INTEGER,
                    score_note INTEGER,
                    score_override INTEGER,
                    score_tactics INTEGER,
                    score_techniques INTEGER,
                    score_author INTEGER,
                    score_highlights INTEGER,
                    last_updated TIMESTAMP,
                    mitre_ids VARCHAR[], 
                    raw_data JSON
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS mitre_techniques (
                    id VARCHAR PRIMARY KEY,
                    name VARCHAR,
                    tactic VARCHAR,
                    url VARCHAR
                )
            """)
            self._set_schema_version(conn, 1)
            logger.info("Migration 1: Initial schema created")
        
        # Migration 2: Add/fix source column to threat_actors as VARCHAR[]
        if current_version < 2:
            # Check if source column exists and has wrong type
            cols = conn.execute("DESCRIBE threat_actors").fetchall()
            source_col = next((c for c in cols if c[0] == 'source'), None)
            
            if source_col and source_col[1] == 'VARCHAR':
                # Source column exists but has wrong type - need to fix
                logger.info("Converting source column from VARCHAR to VARCHAR[]...")
                conn.execute("ALTER TABLE threat_actors ADD COLUMN source_new VARCHAR[]")
                conn.execute("""
                    UPDATE threat_actors 
                    SET source_new = CASE 
                        WHEN source IS NOT NULL AND source != '' THEN [source]
                        ELSE []
                    END
                """)
                conn.execute("ALTER TABLE threat_actors DROP COLUMN source")
                conn.execute("ALTER TABLE threat_actors RENAME COLUMN source_new TO source")
            elif source_col is None:
                conn.execute("ALTER TABLE threat_actors ADD COLUMN source VARCHAR[]")
            
            self._set_schema_version(conn, 2)
            logger.info("Migration 2: Source column fixed as VARCHAR[]")
        
        # Migration 3: Composite PK for detection_rules
        if current_version < 3:
            conn.execute("DROP TABLE IF EXISTS detection_rules")
            conn.execute("""
                CREATE TABLE detection_rules (
                    rule_id VARCHAR,
                    name VARCHAR,
                    severity VARCHAR,
                    author VARCHAR,
                    enabled INTEGER,
                    space VARCHAR,
                    score INTEGER,
                    quality_score INTEGER,
                    meta_score INTEGER,
                    score_mapping INTEGER,
                    score_field_type INTEGER,
                    score_search_time INTEGER,
                    score_language INTEGER,
                    score_note INTEGER,
                    score_override INTEGER,
                    score_tactics INTEGER,
                    score_techniques INTEGER,
                    score_author INTEGER,
                    score_highlights INTEGER,
                    last_updated TIMESTAMP,
                    mitre_ids VARCHAR[], 
                    raw_data JSON,
                    PRIMARY KEY (rule_id, space)
                )
            """)
            self._set_schema_version(conn, 3)
            logger.info("Migration 3: Composite PK for detection_rules")
        
        # Migration 4: App settings table for runtime configuration
        if current_version < 4:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS app_settings (
                    key VARCHAR PRIMARY KEY,
                    value VARCHAR,
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            # Insert defaults
            conn.execute("""
                INSERT OR IGNORE INTO app_settings (key, value) VALUES
                    ('rule_log_enabled', 'false'),
                    ('rule_log_path', '/app/data/log/rules'),
                    ('rule_log_schedule', '00:00'),
                    ('rule_log_retention_days', '7')
            """)
            self._set_schema_version(conn, 4)
            logger.info("Migration 4: App settings table created")
        
        # Migration 5: Asset inventory — systems & software inventory
        if current_version < 5:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS systems (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    name VARCHAR NOT NULL,
                    hostname_pattern VARCHAR,
                    description VARCHAR,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS software_inventory (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    system_id VARCHAR NOT NULL,
                    name VARCHAR NOT NULL,
                    version VARCHAR,
                    vendor VARCHAR,
                    cpe VARCHAR,
                    source VARCHAR DEFAULT 'manual',
                    created_at TIMESTAMP DEFAULT now()
                )
            """)
            self._set_schema_version(conn, 5)
            logger.info("Migration 5: Asset inventory tables created (systems, software_inventory)")

        # Migration 6: Enterprise model — hosts + host_id on software_inventory
        if current_version < 6:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS hosts (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    system_id VARCHAR NOT NULL,
                    name VARCHAR NOT NULL,
                    ip_address VARCHAR,
                    os VARCHAR,
                    hardware_vendor VARCHAR,
                    model VARCHAR,
                    source VARCHAR DEFAULT 'manual',
                    created_at TIMESTAMP DEFAULT now()
                )
            """)
            # Add host_id column to existing software_inventory (nullable for backward compat)
            try:
                conn.execute("ALTER TABLE software_inventory ADD COLUMN host_id VARCHAR")
            except Exception:
                pass  # Column may already exist if migration was partially applied
            self._set_schema_version(conn, 6)
            logger.info("Migration 6: Enterprise model — hosts table + host_id column added")

        # Migration 7: Vulnerability detection assertions
        if current_version < 7:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vuln_detections (
                    cve_id  VARCHAR PRIMARY KEY,
                    note    TEXT,
                    rule_ref VARCHAR,
                    created_at TIMESTAMP DEFAULT now()
                )
            """)
            self._set_schema_version(conn, 7)
            logger.info("Migration 7: vuln_detections table created")

        # Migration 8: Per-system detection support
        if current_version < 8:
            # Preserve existing rows (if any) then rebuild with composite PK
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vuln_detections_v8_tmp AS
                SELECT cve_id,
                       ''                AS system_id,
                       note,
                       rule_ref,
                       created_at
                FROM vuln_detections
            """)
            conn.execute("DROP TABLE IF EXISTS vuln_detections")
            conn.execute("""
                CREATE TABLE vuln_detections (
                    cve_id     VARCHAR  NOT NULL,
                    system_id  VARCHAR  NOT NULL DEFAULT '',
                    note       TEXT,
                    rule_ref   VARCHAR,
                    created_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (cve_id, system_id)
                )
            """)
            conn.execute("INSERT INTO vuln_detections SELECT * FROM vuln_detections_v8_tmp")
            conn.execute("DROP TABLE IF EXISTS vuln_detections_v8_tmp")
            self._set_schema_version(conn, 8)
            logger.info("Migration 8: vuln_detections rebuilt with per-system PK")

        # Migration 9: Add classification column to systems
        if current_version < 9:
            try:
                conn.execute("ALTER TABLE systems ADD COLUMN classification VARCHAR")
            except Exception:
                pass  # Column may already exist
            self._set_schema_version(conn, 9)
            logger.info("Migration 9: Added classification column to systems")

        # Migration 10: Add cve_technique_overrides table for manual MITRE mappings
        if current_version < 10:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS cve_technique_overrides (
                    cve_id      VARCHAR NOT NULL,
                    technique_id VARCHAR NOT NULL,
                    PRIMARY KEY (cve_id, technique_id)
                )
            """)
            self._set_schema_version(conn, 10)
            logger.info("Migration 10: Created cve_technique_overrides table")

        # Migration 11: Custom classifications table
        if current_version < 11:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS classifications (
                    id   VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    name VARCHAR NOT NULL UNIQUE,
                    color VARCHAR NOT NULL DEFAULT '#6b7280'
                )
            """)
            # Seed default government classifications
            for name, color in [
                ('Official',     '#22c55e'),
                ('Confidential', '#f59e0b'),
                ('Secret',       '#ef4444'),
                ('Top Secret',   '#dc2626'),
            ]:
                conn.execute(
                    "INSERT INTO classifications (name, color) VALUES (?, ?) ON CONFLICT DO NOTHING",
                    [name, color],
                )
            self._set_schema_version(conn, 11)
            logger.info("Migration 11: Created classifications table with defaults")

        # Migration 12: Restructure vuln_detections to allow multiple detections per CVE
        if current_version < 12:
            conn.execute("CREATE TABLE IF NOT EXISTS vuln_detections_v12_tmp AS SELECT * FROM vuln_detections")
            conn.execute("DROP TABLE IF EXISTS vuln_detections")
            conn.execute("""
                CREATE TABLE vuln_detections (
                    id          VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    cve_id      VARCHAR NOT NULL,
                    rule_ref    VARCHAR,
                    note        TEXT,
                    source      VARCHAR DEFAULT 'manual',
                    created_at  TIMESTAMP DEFAULT now()
                )
            """)
            # Migrate existing rows: split comma-separated rule_refs into individual rows
            old_rows = conn.execute("SELECT cve_id, rule_ref, note, created_at FROM vuln_detections_v12_tmp").fetchall()
            for row in old_rows:
                cve_id, rule_ref, note, created_at = row
                if rule_ref:
                    for ref in rule_ref.split(','):
                        ref = ref.strip()
                        if ref:
                            conn.execute(
                                "INSERT INTO vuln_detections (cve_id, rule_ref, note, source, created_at) VALUES (?, ?, ?, 'manual', ?)",
                                [cve_id, ref, note, created_at])
                else:
                    conn.execute(
                        "INSERT INTO vuln_detections (cve_id, rule_ref, note, source, created_at) VALUES (?, ?, ?, 'manual', ?)",
                        [cve_id, rule_ref, note, created_at])
            conn.execute("DROP TABLE IF EXISTS vuln_detections_v12_tmp")
            self._set_schema_version(conn, 12)
            logger.info("Migration 12: vuln_detections restructured for multi-detection per CVE")

        # Migration 13: Track which detections are applied to systems/hosts (Tier 3)
        if current_version < 13:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS applied_detections (
                    id            VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    detection_id  VARCHAR NOT NULL,
                    system_id     VARCHAR,
                    host_id       VARCHAR,
                    applied_at    TIMESTAMP DEFAULT now()
                )
            """)
            self._set_schema_version(conn, 13)
            logger.info("Migration 13: Created applied_detections table for Tier 3 coverage")

        # Migration 14: Assurance Baselines (Threat Playbooks)
        if current_version < 14:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS playbooks (
                    id            VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    name          VARCHAR NOT NULL,
                    description   VARCHAR DEFAULT '',
                    created_at    TIMESTAMP DEFAULT now(),
                    updated_at    TIMESTAMP DEFAULT now()
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS playbook_steps (
                    id            VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    playbook_id   VARCHAR NOT NULL,
                    step_number   INTEGER NOT NULL,
                    title         VARCHAR NOT NULL,
                    technique_id  VARCHAR DEFAULT '',
                    required_rule VARCHAR DEFAULT '',
                    description   VARCHAR DEFAULT ''
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS system_baselines (
                    id            VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    system_id     VARCHAR NOT NULL,
                    playbook_id   VARCHAR NOT NULL,
                    applied_at    TIMESTAMP DEFAULT now()
                )
            """)
            self._set_schema_version(conn, 14)
            logger.info("Migration 14: Created playbooks, playbook_steps, system_baselines tables")

        # Migration 15: Baseline-CVE parity — tactic field, multi-technique & multi-detection per step
        if current_version < 15:
            # Add tactic column to playbook_steps
            try:
                conn.execute("ALTER TABLE playbook_steps ADD COLUMN tactic VARCHAR DEFAULT ''")
            except Exception:
                pass  # column may already exist

            # Junction table: many techniques per step
            conn.execute("""
                CREATE TABLE IF NOT EXISTS step_techniques (
                    id            VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    step_id       VARCHAR NOT NULL,
                    technique_id  VARCHAR NOT NULL
                )
            """)

            # Junction table: many detection rules per step (mirrors vuln_detections pattern)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS step_detections (
                    id            VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    step_id       VARCHAR NOT NULL,
                    rule_ref      VARCHAR DEFAULT '',
                    note          VARCHAR DEFAULT '',
                    source        VARCHAR DEFAULT 'manual'
                )
            """)

            # Migrate existing single technique_id -> step_techniques rows
            existing_steps = conn.execute(
                "SELECT id, technique_id FROM playbook_steps WHERE technique_id IS NOT NULL AND technique_id != ''"
            ).fetchall()
            for step_id, tech_id in existing_steps:
                dup = conn.execute(
                    "SELECT 1 FROM step_techniques WHERE step_id = ? AND technique_id = ?",
                    [step_id, tech_id],
                ).fetchone()
                if not dup:
                    conn.execute(
                        "INSERT INTO step_techniques (step_id, technique_id) VALUES (?, ?)",
                        [step_id, tech_id],
                    )

            # Migrate existing single required_rule -> step_detections rows
            existing_rules = conn.execute(
                "SELECT id, required_rule FROM playbook_steps WHERE required_rule IS NOT NULL AND required_rule != ''"
            ).fetchall()
            for step_id, rule_ref in existing_rules:
                dup = conn.execute(
                    "SELECT 1 FROM step_detections WHERE step_id = ? AND rule_ref = ?",
                    [step_id, rule_ref],
                ).fetchone()
                if not dup:
                    conn.execute(
                        "INSERT INTO step_detections (step_id, rule_ref) VALUES (?, ?)",
                        [step_id, rule_ref],
                    )

            self._set_schema_version(conn, 15)
            logger.info("Migration 15: Added tactic to steps, created step_techniques & step_detections tables")

        # Migration 16: Negative Coverage / Known Blind Spots
        if current_version < 16:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS blind_spots (
                    id            VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    entity_type   VARCHAR NOT NULL,
                    entity_id     VARCHAR NOT NULL,
                    system_id     VARCHAR,
                    host_id       VARCHAR,
                    reason        VARCHAR NOT NULL,
                    created_by    VARCHAR DEFAULT '',
                    created_at    TIMESTAMP DEFAULT now()
                )
            """)
            self._set_schema_version(conn, 16)
            logger.info("Migration 16: Created blind_spots table for negative coverage tracking")

        # Migration 17: Rename entity_type 'step' -> 'tactic' in blind_spots
        if current_version < 17:
            conn.execute("UPDATE blind_spots SET entity_type = 'tactic' WHERE entity_type = 'step'")
            self._set_schema_version(conn, 17)
            logger.info("Migration 17: Renamed blind_spots entity_type 'step' to 'tactic'")

        # Migration 18: Add override_type column to blind_spots for 4-tier status
        if current_version < 18:
            try:
                conn.execute("ALTER TABLE blind_spots ADD COLUMN override_type VARCHAR DEFAULT 'gap'")
            except Exception:
                pass  # Column may already exist
            self._set_schema_version(conn, 18)
            logger.info("Migration 18: Added override_type column to blind_spots (gap|na)")

        # Migration 19: Audit Snapshots — point-in-time baseline coverage
        if current_version < 19:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS system_baseline_snapshots (
                    id VARCHAR PRIMARY KEY,
                    system_id VARCHAR NOT NULL,
                    baseline_id VARCHAR NOT NULL,
                    captured_at TIMESTAMP NOT NULL,
                    captured_by VARCHAR,
                    label VARCHAR,
                    score_percentage FLOAT,
                    count_green INTEGER DEFAULT 0,
                    count_amber INTEGER DEFAULT 0,
                    count_red INTEGER DEFAULT 0,
                    count_grey INTEGER DEFAULT 0
                )
            """)
            self._set_schema_version(conn, 19)
            logger.info("Migration 19: Created system_baseline_snapshots table")

        # Migration 20: External API keys for sidecar query service
        if current_version < 20:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_hash VARCHAR PRIMARY KEY,
                    label VARCHAR NOT NULL,
                    created_at TIMESTAMP DEFAULT now(),
                    last_used_at TIMESTAMP
                )
            """)
            self._set_schema_version(conn, 20)
            logger.info("Migration 20: Created api_keys table")

        # Migration 21: Hybrid Auth & RBAC
        if current_version < 21:
            # Drop legacy users table (from _ensure_users_table) and rebuild
            conn.execute("DROP TABLE IF EXISTS users")
            conn.execute("""
                CREATE TABLE users (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    username VARCHAR UNIQUE NOT NULL,
                    email VARCHAR,
                    full_name VARCHAR,
                    password_hash VARCHAR,
                    keycloak_id VARCHAR,
                    auth_provider VARCHAR DEFAULT 'local',
                    is_active BOOLEAN DEFAULT true,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now(),
                    last_login TIMESTAMP
                )
            """)
            # Roles table with seeded roles
            conn.execute("""
                CREATE TABLE IF NOT EXISTS roles (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    name VARCHAR UNIQUE NOT NULL,
                    description VARCHAR
                )
            """)
            for role_name, role_desc in [
                ('ADMIN', 'Full platform administration'),
                ('ANALYST', 'View and edit detection rules, baselines, and threats'),
                ('ENGINEER', 'Read-only access to dashboards and reports'),
            ]:
                conn.execute(
                    "INSERT INTO roles (name, description) VALUES (?, ?) ON CONFLICT DO NOTHING",
                    [role_name, role_desc],
                )
            # User-to-Role join table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS user_roles (
                    user_id VARCHAR NOT NULL,
                    role_id VARCHAR NOT NULL,
                    assigned_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (user_id, role_id)
                )
            """)
            self._set_schema_version(conn, 21)
            logger.info("Migration 21: Created RBAC tables (users, roles, user_roles)")

        # Migration 22: Page / tab permissions per role
        if current_version < 22:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS role_permissions (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    role_id VARCHAR NOT NULL,
                    resource VARCHAR NOT NULL,
                    can_read BOOLEAN DEFAULT false,
                    can_write BOOLEAN DEFAULT false,
                    UNIQUE(role_id, resource)
                )
            """)
            # Seed default permissions for the three built-in roles
            role_rows = conn.execute("SELECT id, name FROM roles").fetchall()
            role_map = {name: rid for rid, name in role_rows}
            # Resource definitions: pages and settings tabs
            page_resources = [
                'page:home', 'page:dashboard', 'page:systems',
                'page:cve_overview', 'page:baselines',
                'page:rules', 'page:promotion', 'page:sigma',
                'page:threats', 'page:heatmap',
                'page:cti_indicators', 'page:cti_actors', 'page:cti_reports',
                'page:settings',
            ]
            tab_resources = [
                'tab:logging', 'tab:integrations', 'tab:sigma',
                'tab:classifications', 'tab:apikeys', 'tab:users',
            ]
            all_resources = page_resources + tab_resources
            # ADMIN: full read+write on everything
            if 'ADMIN' in role_map:
                for res in all_resources:
                    conn.execute(
                        "INSERT INTO role_permissions (role_id, resource, can_read, can_write) "
                        "VALUES (?, ?, true, true) ON CONFLICT DO NOTHING",
                        [role_map['ADMIN'], res],
                    )
            # ANALYST: read+write on most pages, read on settings (except users)
            if 'ANALYST' in role_map:
                analyst_rw = {
                    'page:home', 'page:dashboard', 'page:systems',
                    'page:cve_overview', 'page:baselines',
                    'page:rules', 'page:promotion', 'page:sigma',
                    'page:threats', 'page:heatmap',
                    'page:cti_indicators', 'page:cti_actors', 'page:cti_reports',
                }
                analyst_read = {
                    'page:settings',
                    'tab:logging', 'tab:integrations', 'tab:sigma',
                    'tab:classifications', 'tab:apikeys',
                }
                for res in analyst_rw:
                    conn.execute(
                        "INSERT INTO role_permissions (role_id, resource, can_read, can_write) "
                        "VALUES (?, ?, true, true) ON CONFLICT DO NOTHING",
                        [role_map['ANALYST'], res],
                    )
                for res in analyst_read:
                    conn.execute(
                        "INSERT INTO role_permissions (role_id, resource, can_read, can_write) "
                        "VALUES (?, ?, true, false) ON CONFLICT DO NOTHING",
                        [role_map['ANALYST'], res],
                    )
            # ENGINEER: read-only on dashboards and reports
            if 'ENGINEER' in role_map:
                engineer_read = {
                    'page:home', 'page:dashboard', 'page:systems',
                    'page:cve_overview', 'page:baselines',
                    'page:rules', 'page:threats', 'page:heatmap',
                    'page:cti_indicators', 'page:cti_actors', 'page:cti_reports',
                    'page:settings',
                    'tab:logging', 'tab:integrations', 'tab:sigma',
                    'tab:classifications', 'tab:apikeys',
                }
                for res in engineer_read:
                    conn.execute(
                        "INSERT INTO role_permissions (role_id, resource, can_read, can_write) "
                        "VALUES (?, ?, true, false) ON CONFLICT DO NOTHING",
                        [role_map['ENGINEER'], res],
                    )
            self._set_schema_version(conn, 22)
            logger.info("Migration 22: Created role_permissions table with defaults")

        # Migration 23: Profile tab rename + local auth password reset flow support
        if current_version < 23:
            # Rename settings permission resource from legacy tab:apikeys to tab:profile
            try:
                conn.execute(
                    "UPDATE role_permissions SET resource = 'tab:profile' WHERE resource = 'tab:apikeys'"
                )
            except Exception:
                pass

            # Ensure default Profile tab access matches expected role defaults.
            for role_name in ("ANALYST", "ENGINEER"):
                role_row = conn.execute("SELECT id FROM roles WHERE name = ?", [role_name]).fetchone()
                if not role_row:
                    continue
                role_id = role_row[0]
                exists = conn.execute(
                    "SELECT 1 FROM role_permissions WHERE role_id = ? AND resource = 'tab:profile'",
                    [role_id],
                ).fetchone()
                if exists:
                    conn.execute(
                        "UPDATE role_permissions SET can_read = true, can_write = true WHERE role_id = ? AND resource = 'tab:profile'",
                        [role_id],
                    )
                else:
                    conn.execute(
                        "INSERT INTO role_permissions (role_id, resource, can_read, can_write) VALUES (?, 'tab:profile', true, true)",
                        [role_id],
                    )

            # Ensure users table supports forced password change flow
            try:
                conn.execute("ALTER TABLE users ADD COLUMN change_on_next_login BOOLEAN DEFAULT false")
            except Exception:
                pass

            self._set_schema_version(conn, 23)
            logger.info("Migration 23: Renamed tab:apikeys to tab:profile and added users.change_on_next_login")

        # Migration 24: API key ownership metadata for role-based revocation
        if current_version < 24:
            try:
                conn.execute("ALTER TABLE api_keys ADD COLUMN created_by_user_id VARCHAR")
            except Exception:
                pass

            self._set_schema_version(conn, 24)
            logger.info("Migration 24: Added api_keys.created_by_user_id for ownership-aware revocation")

        # ── Migration 25: Multi-Tenant MSSP Architecture ──────────────
        if current_version < 25:
            # Step 1.2 — clients table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS clients (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    name VARCHAR UNIQUE NOT NULL,
                    slug VARCHAR UNIQUE NOT NULL,
                    description VARCHAR,
                    is_default BOOLEAN DEFAULT false,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            # Seed default client and capture its id
            conn.execute("""
                INSERT INTO clients (id, name, slug, description, is_default)
                VALUES (uuid(), 'Primary Client', 'primary', 'Default tenant — migrated from standalone deployment', true)
                ON CONFLICT (slug) DO NOTHING
            """)
            default_client_id = conn.execute(
                "SELECT id FROM clients WHERE slug = 'primary'"
            ).fetchone()[0]

            # Step 1.3 — user-to-client mapping table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS user_clients (
                    user_id VARCHAR NOT NULL,
                    client_id VARCHAR NOT NULL,
                    is_default BOOLEAN DEFAULT false,
                    assigned_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (user_id, client_id)
                )
            """)
            # Backfill: assign every existing user to Primary Client
            existing_users = conn.execute("SELECT id FROM users").fetchall()
            for (uid,) in existing_users:
                conn.execute(
                    "INSERT INTO user_clients (user_id, client_id, is_default) "
                    "VALUES (?, ?, true) ON CONFLICT DO NOTHING",
                    [uid, default_client_id],
                )

            # Step 1.4 — per-client SIEM connection configs
            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_siem_configs (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    client_id VARCHAR NOT NULL,
                    siem_type VARCHAR NOT NULL,
                    label VARCHAR NOT NULL,
                    base_url VARCHAR,
                    api_token_enc VARCHAR,
                    space_list VARCHAR,
                    extra_config JSON,
                    is_active BOOLEAN DEFAULT true,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            # Backfill: migrate current env-var Elastic config into a row
            _kibana_url = os.environ.get("KIBANA_URL", "")
            _kibana_spaces = os.environ.get("KIBANA_SPACE_LIST", "default")
            if _kibana_url:
                conn.execute(
                    "INSERT INTO client_siem_configs "
                    "(client_id, siem_type, label, base_url, space_list) "
                    "VALUES (?, 'elastic', 'Primary Elastic', ?, ?)",
                    [default_client_id, _kibana_url, _kibana_spaces],
                )

            # Step 1.5 — add client_id to tenant-scoped tables
            _tenant_tables = [
                "systems", "hosts", "software_inventory",
                "detection_rules", "playbooks", "system_baselines",
                "system_baseline_snapshots", "vuln_detections",
                "applied_detections", "cve_technique_overrides",
                "classifications", "blind_spots", "api_keys",
            ]
            for tbl in _tenant_tables:
                try:
                    conn.execute(f"ALTER TABLE {tbl} ADD COLUMN client_id VARCHAR")
                except Exception:
                    pass  # Column may already exist
                conn.execute(f"UPDATE {tbl} SET client_id = ? WHERE client_id IS NULL", [default_client_id])

            # Step 1.5b — app_settings: composite key (key, client_id)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS app_settings_new (
                    key VARCHAR NOT NULL,
                    value VARCHAR,
                    client_id VARCHAR NOT NULL,
                    updated_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (key, client_id)
                )
            """)
            conn.execute(f"""
                INSERT INTO app_settings_new (key, value, client_id, updated_at)
                SELECT key, value, '{default_client_id}', updated_at
                FROM app_settings
            """)
            conn.execute("DROP TABLE IF EXISTS app_settings")
            conn.execute("ALTER TABLE app_settings_new RENAME TO app_settings")

            # Step 1.6 — threat_actors hybrid scoping (nullable client_id)
            try:
                conn.execute("ALTER TABLE threat_actors ADD COLUMN client_id VARCHAR")
            except Exception:
                pass  # Column may already exist
            # Leave existing threat actors as NULL (shared/global MITRE data)

            # Step 1.7 — add page:clients permission resource for built-in roles
            role_rows = conn.execute("SELECT id, name FROM roles").fetchall()
            role_map = {name: rid for rid, name in role_rows}
            if 'ADMIN' in role_map:
                conn.execute(
                    "INSERT INTO role_permissions (role_id, resource, can_read, can_write) "
                    "VALUES (?, 'page:clients', true, true) ON CONFLICT DO NOTHING",
                    [role_map['ADMIN']],
                )
            for rname in ('ANALYST', 'ENGINEER'):
                if rname in role_map:
                    conn.execute(
                        "INSERT INTO role_permissions (role_id, resource, can_read, can_write) "
                        "VALUES (?, 'page:clients', true, false) ON CONFLICT DO NOTHING",
                        [role_map[rname]],
                    )

            self._set_schema_version(conn, 25)
            logger.info(
                f"Migration 25: Multi-tenant schema — clients table, user_clients, "
                f"client_siem_configs, client_id on {len(_tenant_tables)} tables, "
                f"app_settings composite key. Default client: {default_client_id}"
            )

        # ── Migration 26: SIEM Inventory & Management Hub ─────────────
        if current_version < 26:
            # Centralized SIEM inventory — shared SIEM objects linkable to clients
            conn.execute("""
                CREATE TABLE IF NOT EXISTS siem_inventory (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    label VARCHAR NOT NULL,
                    siem_type VARCHAR NOT NULL,
                    base_url VARCHAR,
                    api_token_enc VARCHAR,
                    space_list VARCHAR,
                    extra_config JSON,
                    is_active BOOLEAN DEFAULT true,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)

            # Join table: many-to-many between clients and SIEM inventory
            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_siem_map (
                    client_id VARCHAR NOT NULL,
                    siem_id VARCHAR NOT NULL,
                    assigned_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (client_id, siem_id)
                )
            """)

            # Migrate existing client_siem_configs into siem_inventory
            existing_configs = conn.execute(
                "SELECT id, label, siem_type, base_url, api_token_enc, "
                "space_list, extra_config, is_active, client_id "
                "FROM client_siem_configs"
            ).fetchall()
            for cfg in existing_configs:
                cfg_id, label, siem_type, base_url, api_token_enc, \
                    space_list, extra_config, is_active, client_id = cfg
                # Insert into inventory (reuse original id)
                conn.execute(
                    "INSERT INTO siem_inventory "
                    "(id, label, siem_type, base_url, api_token_enc, "
                    "space_list, extra_config, is_active) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    [cfg_id, label, siem_type, base_url, api_token_enc,
                     space_list, extra_config, is_active],
                )
                # Link to the original client
                conn.execute(
                    "INSERT INTO client_siem_map (client_id, siem_id) "
                    "VALUES (?, ?) ON CONFLICT DO NOTHING",
                    [client_id, cfg_id],
                )

            # Add page:management permission for ADMIN role
            role_rows = conn.execute("SELECT id, name FROM roles").fetchall()
            role_map = {name: rid for rid, name in role_rows}
            if 'ADMIN' in role_map:
                conn.execute(
                    "INSERT INTO role_permissions (role_id, resource, can_read, can_write) "
                    "VALUES (?, 'page:management', true, true) ON CONFLICT DO NOTHING",
                    [role_map['ADMIN']],
                )

            self._set_schema_version(conn, 26)
            logger.info(
                f"Migration 26: SIEM Inventory — siem_inventory table, "
                f"client_siem_map join table, migrated {len(existing_configs)} configs"
            )

        # ── Migration 27: Advanced SIEM fields ───────────────────────
        if current_version < 27:
            # Add separate URL fields and space fields
            conn.execute("ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS elasticsearch_url VARCHAR")
            conn.execute("ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS kibana_url VARCHAR")
            conn.execute("ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS production_space VARCHAR")
            conn.execute("ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS staging_space VARCHAR")

            # Migrate: base_url → kibana_url, space_list first entry → production_space
            conn.execute("UPDATE siem_inventory SET kibana_url = base_url WHERE kibana_url IS NULL AND base_url IS NOT NULL")
            # space_list was comma-separated; split into production/staging
            rows = conn.execute("SELECT id, space_list FROM siem_inventory WHERE space_list IS NOT NULL").fetchall()
            for row_id, space_list in rows:
                parts = [s.strip() for s in space_list.split(",") if s.strip()]
                prod = parts[0] if parts else None
                stag = parts[1] if len(parts) > 1 else None
                conn.execute(
                    "UPDATE siem_inventory SET production_space = ?, staging_space = ? WHERE id = ?",
                    [prod, stag, row_id],
                )

            self._set_schema_version(conn, 27)
            logger.info("Migration 27: Advanced SIEM fields — elasticsearch_url, kibana_url, production_space, staging_space")

        # ── Migration 28: Environment-Aware SIEM Roles ───────────────
        if current_version < 28:
            # Rebuild client_siem_map with new composite PK
            # (client_id, siem_id, environment_role) and split dual-space
            # configs into separate production/staging rows.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_siem_map_new (
                    client_id VARCHAR NOT NULL,
                    siem_id VARCHAR NOT NULL,
                    environment_role VARCHAR NOT NULL DEFAULT 'production',
                    space VARCHAR,
                    assigned_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (client_id, siem_id, environment_role)
                )
            """)

            # Copy existing mappings as 'production' rows, pulling
            # production_space from siem_inventory where available.
            conn.execute("""
                INSERT INTO client_siem_map_new
                    (client_id, siem_id, environment_role, space, assigned_at)
                SELECT m.client_id, m.siem_id, 'production',
                       s.production_space, m.assigned_at
                FROM client_siem_map m
                JOIN siem_inventory s ON s.id = m.siem_id
            """)

            # For SIEMs that also had a staging_space, create a second
            # 'staging' row so each space gets its own environment role.
            conn.execute("""
                INSERT INTO client_siem_map_new
                    (client_id, siem_id, environment_role, space, assigned_at)
                SELECT m.client_id, m.siem_id, 'staging',
                       s.staging_space, m.assigned_at
                FROM client_siem_map m
                JOIN siem_inventory s ON s.id = m.siem_id
                WHERE s.staging_space IS NOT NULL
                  AND s.staging_space != ''
            """)

            conn.execute("DROP TABLE client_siem_map")
            conn.execute("ALTER TABLE client_siem_map_new RENAME TO client_siem_map")

            self._set_schema_version(conn, 28)
            logger.info(
                "Migration 28: Environment-aware SIEM roles — "
                "environment_role + space on client_siem_map, "
                "split dual-space configs into separate rows"
            )

        # ── Migration 29: Database-Per-Tenant — db_filename on clients ──
        if current_version < 29:
            try:
                conn.execute(
                    "ALTER TABLE clients ADD COLUMN db_filename VARCHAR"
                )
            except Exception:
                pass  # Column may already exist
            self._set_schema_version(conn, 29)
            logger.info(
                "Migration 29: Added clients.db_filename for "
                "database-per-tenant physical isolation"
            )

        # ── Migration 30: Sigma Rules Index (shared DB only) ─────────
        if current_version < 30:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sigma_rules_index (
                    rule_id   VARCHAR PRIMARY KEY,
                    title     VARCHAR,
                    level     VARCHAR,
                    status    VARCHAR,
                    product   VARCHAR,
                    category  VARCHAR,
                    service   VARCHAR,
                    techniques VARCHAR[],
                    tactics   VARCHAR[],
                    file_path VARCHAR,
                    indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            try:
                conn.execute("CREATE INDEX idx_sigma_product  ON sigma_rules_index(product)")
                conn.execute("CREATE INDEX idx_sigma_service  ON sigma_rules_index(service)")
                conn.execute("CREATE INDEX idx_sigma_category ON sigma_rules_index(category)")
            except Exception:
                pass  # Indexes may already exist
            self._set_schema_version(conn, 30)
            logger.info(
                "Migration 30: Created sigma_rules_index table "
                "for Sigma logsource metadata indexing"
            )

        # ── Migration 31: OpenCTI and GitLab inventory tables ────────
        if current_version < 31:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS opencti_inventory (
                    id VARCHAR PRIMARY KEY DEFAULT (gen_random_uuid()::VARCHAR),
                    label VARCHAR NOT NULL,
                    url VARCHAR NOT NULL,
                    token_enc VARCHAR,
                    is_active BOOLEAN DEFAULT true,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_opencti_map (
                    client_id VARCHAR NOT NULL,
                    opencti_id VARCHAR NOT NULL,
                    assigned_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (client_id, opencti_id)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS gitlab_inventory (
                    id VARCHAR PRIMARY KEY DEFAULT (gen_random_uuid()::VARCHAR),
                    label VARCHAR NOT NULL,
                    url VARCHAR NOT NULL,
                    token_enc VARCHAR,
                    default_group VARCHAR,
                    is_active BOOLEAN DEFAULT true,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_gitlab_map (
                    client_id VARCHAR NOT NULL,
                    gitlab_id VARCHAR NOT NULL,
                    assigned_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (client_id, gitlab_id)
                )
            """)
            self._set_schema_version(conn, 31)
            logger.info(
                "Migration 31: Created opencti_inventory, client_opencti_map, "
                "gitlab_inventory, client_gitlab_map tables"
            )

        # ── Migration 32: Keycloak inventory table ────────────────────
        if current_version < 32:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS keycloak_inventory (
                    id VARCHAR PRIMARY KEY DEFAULT (gen_random_uuid()::VARCHAR),
                    label VARCHAR NOT NULL,
                    url VARCHAR NOT NULL,
                    realm VARCHAR NOT NULL DEFAULT 'master',
                    client_id_enc VARCHAR,
                    client_secret_enc VARCHAR,
                    is_active BOOLEAN DEFAULT true,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            self._set_schema_version(conn, 32)
            logger.info("Migration 32: Created keycloak_inventory table")

        # ── Migration 33: Management Hub consolidation ────────────────
        # 1. Per-instance Test-Connection status persistence
        # 2. Logging-on-SIEM (rule-score export configured per SIEM)
        # 3. Sigma asset (pipeline/template) tenant assignment
        # 4. Migrate legacy app_settings.rule_log_* keys to each tenant's
        #    primary client → first production SIEM (best-effort).
        if current_version < 33:
            for tbl in ("siem_inventory", "opencti_inventory",
                        "gitlab_inventory", "keycloak_inventory"):
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS last_test_status VARCHAR")
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS last_test_at TIMESTAMP")
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS last_test_message VARCHAR")

            conn.execute("ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS log_enabled BOOLEAN DEFAULT FALSE")
            conn.execute("ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS log_target_space VARCHAR")
            conn.execute("ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS log_schedule VARCHAR DEFAULT '00:00'")
            conn.execute("ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS log_retention_days INTEGER DEFAULT 7")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS sigma_asset_assignments (
                    asset_type VARCHAR NOT NULL,
                    filename   VARCHAR NOT NULL,
                    client_id  VARCHAR NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (asset_type, filename, client_id)
                )
            """)

            # Legacy app_settings rule_log_* migration → primary SIEM per client.
            # app_settings has composite PK (client_id, key, value).  We move the
            # global toggle/schedule/retention onto the FIRST production SIEM
            # linked to each client and drop the legacy rows.  log_target_space
            # stays NULL so the user explicitly picks production vs staging.
            try:
                migrated_clients = 0
                client_rows = conn.execute(
                    "SELECT DISTINCT client_id FROM app_settings "
                    "WHERE key IN ('rule_log_enabled','rule_log_schedule','rule_log_retention_days')"
                ).fetchall()
                for (cid,) in client_rows:
                    siem_row = conn.execute(
                        "SELECT siem_id FROM client_siem_map "
                        "WHERE client_id = ? AND environment_role = 'production' "
                        "ORDER BY assigned_at LIMIT 1",
                        [cid],
                    ).fetchone()
                    if not siem_row:
                        continue
                    siem_id = siem_row[0]
                    settings_map = dict(conn.execute(
                        "SELECT key, value FROM app_settings WHERE client_id = ? "
                        "AND key IN ('rule_log_enabled','rule_log_schedule','rule_log_retention_days')",
                        [cid],
                    ).fetchall())
                    enabled = str(settings_map.get('rule_log_enabled', 'false')).lower() == 'true'
                    schedule = settings_map.get('rule_log_schedule', '00:00') or '00:00'
                    try:
                        retention = int(settings_map.get('rule_log_retention_days', 7) or 7)
                    except (TypeError, ValueError):
                        retention = 7
                    conn.execute(
                        "UPDATE siem_inventory SET log_enabled = ?, log_schedule = ?, "
                        "log_retention_days = ? WHERE id = ?",
                        [enabled, schedule, retention, siem_id],
                    )
                    migrated_clients += 1
                conn.execute(
                    "DELETE FROM app_settings WHERE key IN "
                    "('rule_log_enabled','rule_log_schedule','rule_log_retention_days')"
                )
                logger.info(f"Migration 33: migrated logging config for {migrated_clients} client(s) to SIEM inventory")
            except Exception as exc:
                logger.warning(f"Migration 33: legacy log-settings migration skipped: {exc}")

            self._set_schema_version(conn, 33)
            logger.info(
                "Migration 33: Management Hub consolidation — last_test_* columns on "
                "all 4 inventory tables, log_enabled/log_target_space/log_schedule/"
                "log_retention_days on siem_inventory, sigma_asset_assignments table"
            )

        # ── Migration 34: Tenant-scoped roles + superadmin flag + KC group passthrough ──
        # - Adds users.is_superadmin (mapped from Keycloak `superadmin` group).
        # - Recreates user_roles with a client_id column so an ADMIN in DC is not
        #   automatically an ADMIN in Marvel. Existing global roles are expanded
        #   into one row per (user, client) the user is assigned to, preserving
        #   current effective behaviour.
        if current_version < 34:
            # 34.1 — superadmin flag on users.
            try:
                cols = {
                    r[1] for r in conn.execute("PRAGMA table_info('users')").fetchall()
                }
            except Exception:
                cols = set()
            if "is_superadmin" not in cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN is_superadmin BOOLEAN DEFAULT false"
                )

            # 34.2 — Recreate user_roles with client_id.
            # Read existing rows, drop, recreate with the new PK, then expand each
            # existing (user_id, role_id) into one row per assigned client.
            try:
                legacy_rows = conn.execute(
                    "SELECT user_id, role_id FROM user_roles"
                ).fetchall()
            except Exception:
                legacy_rows = []

            try:
                conn.execute("DROP TABLE IF EXISTS user_roles")
            except Exception:
                pass

            conn.execute(
                """
                CREATE TABLE user_roles (
                    user_id VARCHAR NOT NULL,
                    client_id VARCHAR NOT NULL,
                    role_id VARCHAR NOT NULL,
                    assigned_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (user_id, client_id, role_id)
                )
                """
            )

            # Backfill: each legacy global role → one row per (user, client) the
            # user is already assigned to. If the user has no client assignment,
            # fall back to the default client so they don't lose access.
            default_cid_row = conn.execute(
                "SELECT id FROM clients WHERE is_default = true LIMIT 1"
            ).fetchone()
            default_cid = default_cid_row[0] if default_cid_row else None

            backfilled = 0
            for uid, rid in legacy_rows:
                client_ids = [
                    r[0]
                    for r in conn.execute(
                        "SELECT client_id FROM user_clients WHERE user_id = ?",
                        [uid],
                    ).fetchall()
                ]
                if not client_ids and default_cid:
                    client_ids = [default_cid]
                for cid in client_ids:
                    conn.execute(
                        "INSERT INTO user_roles (user_id, client_id, role_id) "
                        "VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                        [uid, cid, rid],
                    )
                    backfilled += 1

            # 34.3 — Promote any existing 'admin' user account to superadmin so the
            # bootstrap account keeps full management access through the migration.
            try:
                conn.execute(
                    "UPDATE users SET is_superadmin = true "
                    "WHERE LOWER(username) = 'admin' AND auth_provider = 'local'"
                )
            except Exception:
                pass

            self._set_schema_version(conn, 34)
            logger.info(
                "Migration 34: Tenant-scoped roles — added users.is_superadmin, "
                "rebuilt user_roles with client_id, backfilled %d (user,client,role) "
                "rows from %d legacy global rows",
                backfilled,
                len(legacy_rows),
            )

        # ── Migration 35: Tenant-scoped role permissions ──
        # Adds `client_id` to role_permissions so the Role Templates matrix
        # is edited per-tenant from the client detail page. Existing global
        # rows (client_id IS NULL) are fanned out into one per current client
        # and then dropped, so every tenant starts with the previous defaults.
        if current_version < 35:
            try:
                conn.execute(
                    """
                    CREATE TABLE role_permissions_v35 (
                        id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                        role_id VARCHAR NOT NULL,
                        client_id VARCHAR,
                        resource VARCHAR NOT NULL,
                        can_read BOOLEAN DEFAULT false,
                        can_write BOOLEAN DEFAULT false,
                        UNIQUE(role_id, client_id, resource)
                    )
                    """
                )
                rp35_rows = 0
                client_rows = conn.execute("SELECT id FROM clients").fetchall()
                if client_rows:
                    legacy = conn.execute(
                        "SELECT role_id, resource, can_read, can_write FROM role_permissions"
                    ).fetchall()
                    for cid, in client_rows:
                        for role_id, resource, cr, cw in legacy:
                            conn.execute(
                                "INSERT INTO role_permissions_v35 "
                                "(role_id, client_id, resource, can_read, can_write) "
                                "VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                                [role_id, cid, resource, cr, cw],
                            )
                            rp35_rows += 1
                conn.execute("DROP TABLE role_permissions")
                conn.execute("ALTER TABLE role_permissions_v35 RENAME TO role_permissions")
            except Exception as exc:
                logger.error(f"Migration 35 failed: {exc}")
                raise
            self._set_schema_version(conn, 35)
            logger.info(
                "Migration 35: Tenant-scoped role permissions — fanned legacy "
                "global rows into %d per-(role,client,resource) rows.",
                rp35_rows,
            )

        # ── Migration 36: Per-SIEM rule-log destination path ──
        # Restores the operator-controlled output directory that existed pre-4.0.8
        # (when the global ``RULE_LOG_PATH`` setting drove the exporter). The new
        # column is per-SIEM so two SIEMs can write to different mounts; NULL means
        # "use the container default" (``/app/data/log/rules/<siem_label>/``).
        if current_version < 36:
            try:
                conn.execute(
                    "ALTER TABLE siem_inventory ADD COLUMN IF NOT EXISTS log_destination_path VARCHAR"
                )
            except Exception as exc:
                logger.error(f"Migration 36 failed: {exc}")
                raise
            self._set_schema_version(conn, 36)
            logger.info(
                "Migration 36: Added siem_inventory.log_destination_path "
                "(per-SIEM rule-log output directory; NULL = container default)"
            )

        # ── Migration 37: SIEM-aware detection_rules ──
        # Pre-4.0.13 the table PK was (rule_id, space) only — a global identifier
        # with no notion of which SIEM the rule came from. When a tenant has two
        # SIEMs that both expose the same Kibana space name (e.g. 'production'),
        # rules from both SIEMs collide on insert (last writer wins) and the
        # Test Rule / Promotion / coverage queries silently route to the wrong
        # Kibana — manifesting as 401s, missing rules, and incorrect counts.
        # Adds a NOT NULL ``siem_id`` column, rebuilds PK as (rule_id, siem_id),
        # and WIPES the table. The next sync rebuilds it correctly with each
        # row's true ``siem_id`` populated by the per-SIEM fetch loop in
        # ``services/sync.py``. No operator data is lost (the table is purely
        # cached SIEM state — no manual notes, overrides, or annotations live
        # here). The UI surfaces a banner asking the operator to run a sync.
        if current_version < 37:
            try:
                row_count = conn.execute(
                    "SELECT COUNT(*) FROM detection_rules"
                ).fetchone()[0]
            except Exception:
                row_count = 0

            try:
                conn.execute("DROP TABLE IF EXISTS detection_rules")
                conn.execute("""
                    CREATE TABLE detection_rules (
                        rule_id VARCHAR NOT NULL,
                        siem_id VARCHAR NOT NULL,
                        name VARCHAR,
                        severity VARCHAR,
                        author VARCHAR,
                        enabled INTEGER,
                        space VARCHAR,
                        score INTEGER,
                        quality_score INTEGER,
                        meta_score INTEGER,
                        score_mapping INTEGER,
                        score_field_type INTEGER,
                        score_search_time INTEGER,
                        score_language INTEGER,
                        score_note INTEGER,
                        score_override INTEGER,
                        score_tactics INTEGER,
                        score_techniques INTEGER,
                        score_author INTEGER,
                        score_highlights INTEGER,
                        last_updated TIMESTAMP,
                        mitre_ids VARCHAR[],
                        raw_data JSON,
                        PRIMARY KEY (rule_id, siem_id)
                    )
                """)
            except Exception as exc:
                logger.error(f"Migration 37 failed: {exc}")
                raise
            self._set_schema_version(conn, 37)
            logger.warning(
                "Migration 37: detection_rules rebuilt with PK (rule_id, siem_id) "
                "and WIPED (%d rows removed). Trigger a sync (Settings → Sync, or "
                "POST /api/admin/sync) to repopulate with siem_id correctly "
                "assigned per SIEM. The next scheduled sync will also do this "
                "automatically. See CHANGELOG [4.0.13].",
                row_count,
            )

        # ── Migration 38: Move space ownership to client_siem_map only ──
        # The 4.1.x data model: ``siem_inventory`` is a credentials holder
        # only (URL + API key). The ONLY place that decides which Kibana space
        # a tenant uses for which environment role is ``client_siem_map``
        # (one row per client × siem × role × space).
        #
        # Migration 27 added ``production_space`` and ``staging_space`` to
        # ``siem_inventory`` as a property of the SIEM itself. That broke the
        # model: a SIEM with ``production_space='one'`` and
        # ``staging_space='two'`` was synced from BOTH spaces even when no
        # tenant had linked it (sync.py fell back to those columns when
        # ``client_siem_map`` had no row), and operators couldn't have two
        # tenants use the same SIEM with different role↔space mappings.
        #
        # This migration: (1) for every existing ``siem_inventory`` row that
        # has a ``production_space`` and at least one client linked to that
        # SIEM, ensure a ``client_siem_map`` row exists for
        # ``(client, siem, 'production', production_space)`` — INSERT-only
        # with ``ON CONFLICT DO NOTHING`` so any operator-set row wins.
        # Same for staging. (2) Drop the two columns from ``siem_inventory``.
        if current_version < 38:
            try:
                # Discover every (client_id, siem_id) pair currently linked.
                pairs = conn.execute(
                    "SELECT DISTINCT client_id, siem_id FROM client_siem_map"
                ).fetchall()
                # Build {siem_id: (production_space, staging_space)}
                rows = conn.execute(
                    "SELECT id, "
                    "       NULLIF(TRIM(production_space), ''), "
                    "       NULLIF(TRIM(staging_space), '') "
                    "FROM siem_inventory"
                ).fetchall()
                siem_spaces = {r[0]: (r[1], r[2]) for r in rows}
                inserted = 0
                for client_id, siem_id in pairs:
                    prod, stage = siem_spaces.get(siem_id, (None, None))
                    if prod:
                        cur = conn.execute(
                            "INSERT INTO client_siem_map "
                            "(client_id, siem_id, environment_role, space) "
                            "VALUES (?, ?, 'production', ?) "
                            "ON CONFLICT DO NOTHING",
                            [client_id, siem_id, prod],
                        )
                        try:
                            inserted += cur.rowcount or 0
                        except Exception:
                            pass
                    if stage:
                        cur = conn.execute(
                            "INSERT INTO client_siem_map "
                            "(client_id, siem_id, environment_role, space) "
                            "VALUES (?, ?, 'staging', ?) "
                            "ON CONFLICT DO NOTHING",
                            [client_id, siem_id, stage],
                        )
                        try:
                            inserted += cur.rowcount or 0
                        except Exception:
                            pass

                # Drop the now-redundant columns. DuckDB supports
                # ``ALTER TABLE ... DROP COLUMN`` since 0.7; wrap in try so
                # an older engine doesn't brick the upgrade.
                for col in ("production_space", "staging_space"):
                    try:
                        conn.execute(
                            f"ALTER TABLE siem_inventory DROP COLUMN IF EXISTS {col}"
                        )
                    except Exception as exc:
                        logger.warning(
                            f"Migration 38: could not drop "
                            f"siem_inventory.{col}: {exc!r}. The column "
                            f"will be ignored by application code regardless."
                        )
            except Exception as exc:
                logger.error(f"Migration 38 failed: {exc}")
                raise
            self._set_schema_version(conn, 38)
            logger.info(
                "Migration 38: client_siem_map is now the sole source of "
                "(siem, role, space). Inserted %d backfilled rows from "
                "legacy siem_inventory.production_space/staging_space; "
                "those columns dropped.",
                inserted,
            )

        # ── Migration 39: NEUTERED in 4.1.8 ─────────────────────────────
        # Original 4.1.5 intent: rewrite ``client_siem_map.space`` rows
        # whose value was literally ``'production'`` / ``'staging'`` to
        # ``'default'``, on the theory that those values were always
        # operator confusion between the environment-role dropdown and the
        # Kibana-space input. That theory was wrong — Kibana permits space
        # ids with those names, and at least one standalone deployment
        # legitimately uses them. Migration 39 was destroying valid
        # mappings on every container restart, then the form-side reject
        # made it impossible to recreate them. Now a no-op: we only bump
        # ``schema_version`` so existing DBs that already ran the original
        # migration still advance to ``39`` cleanly. Any rows the original
        # migration rewrote to ``'default'`` cannot be recovered
        # automatically — operators must re-pick the correct space via the
        # link-to-tenant form (which now accepts ``production`` / ``staging``
        # iff Kibana confirms they exist).
        if current_version < 39:
            logger.info(
                "Migration 39: skipped (neutered in 4.1.8). 'production' / "
                "'staging' are now allowed as Kibana space ids when the "
                "live Kibana validator confirms they exist on the SIEM."
            )
            self._set_schema_version(conn, 39)

        # ── Migration 40: drop stale threat_actors snapshot from tenant DBs ─
        # Pre-4.1.5 tenant DBs received a full ``threat_actors`` mirror at
        # provisioning time and on every subsequent shared-data sync. That
        # mirrored EVERY tenant's OpenCTI feed into EVERY other tenant. From
        # 4.1.5 onward MITRE actors are read live from the shared DB and
        # OpenCTI is written per-tenant by the sync service, so the stale
        # snapshot must go. The next OpenCTI sync re-populates each tenant
        # with only its own intel; MITRE is unaffected because it is no
        # longer mirrored.
        if current_version < 40:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients "
                    "WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(
                    f"Migration 40: could not list tenant DBs: {exc}"
                )
                rows = []
            wiped_total = 0
            tenant_count = 0
            import os as _os
            data_dir = _os.path.dirname(self.db_path)
            for cid, cname, fname in rows:
                tdb_path = _os.path.join(data_dir, fname)
                if not _os.path.exists(tdb_path):
                    logger.warning(
                        f"Migration 40: tenant DB missing for client "
                        f"{cname} ({cid[:8]}): {tdb_path} — skipping"
                    )
                    continue
                try:
                    # Use a fresh standalone connection per tenant DB so we
                    # don't fight the connection pool during boot.
                    import duckdb as _duckdb
                    tconn = _duckdb.connect(tdb_path)
                    try:
                        try:
                            cnt = tconn.execute(
                                "SELECT COUNT(*) FROM threat_actors"
                            ).fetchone()[0] or 0
                        except Exception:
                            cnt = 0
                        if cnt:
                            tconn.execute("DELETE FROM threat_actors")
                            wiped_total += cnt
                            logger.info(
                                f"Migration 40: wiped {cnt} stale "
                                f"threat_actors row(s) from tenant DB "
                                f"{fname} ({cname})"
                            )
                        tenant_count += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(
                        f"Migration 40: failed to wipe {fname} ({cname}): "
                        f"{exc}"
                    )
            if tenant_count:
                logger.warning(
                    "Migration 40: cleared %d stale threat_actors row(s) "
                    "across %d tenant DB(s). Re-run OpenCTI sync from "
                    "Management to re-populate per-tenant intel.",
                    wiped_total, tenant_count,
                )
            else:
                logger.info(
                    "Migration 40: no tenant DBs registered — nothing to "
                    "clean up."
                )
            self._set_schema_version(conn, 40)

        # ── Migration 41: persistent Kibana spaces cache ───────────────────
        # Pre-4.1.6 the spaces dropdown on the tenant link form relied on a
        # 60-second in-memory cache populated only by Test Connection. After
        # an app restart the dropdown silently went empty until either an
        # operator hit Test, or a successful sync back-filled detection_rules.
        # Persist the spaces a Test Connection discovers so the dropdown
        # survives restarts and works without a sync-first chicken-and-egg.
        if current_version < 41:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS siem_kibana_spaces (
                    siem_id VARCHAR NOT NULL,
                    space VARCHAR NOT NULL,
                    discovered_at TIMESTAMP DEFAULT now(),
                    PRIMARY KEY (siem_id, space)
                )
            """)
            self._set_schema_version(conn, 41)

        # ── Migration 42: structured sync history (4.1.7 Phase D) ──────────
        # Both run_mitre_sync (Phase C) and run_elastic_sync now produce
        # structured per-run results that are useful for support triage and
        # for the new read-only Query tab's predefined searches. Persist a
        # bounded history so an operator can answer "did MITRE sync the last
        # time it ran, and how long did it take?" without scraping logs.
        # Idempotent: CREATE TABLE IF NOT EXISTS, no destructive operations.
        if current_version < 42:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sync_history (
                    id           VARCHAR PRIMARY KEY,
                    sync_kind    VARCHAR NOT NULL,
                    status       VARCHAR NOT NULL,
                    started_at   TIMESTAMP NOT NULL DEFAULT now(),
                    duration_ms  INTEGER,
                    total_count  INTEGER,
                    detail_json  VARCHAR,
                    error        VARCHAR
                )
            """)
            # Lookup index for the lookup pattern used by the Query tab
            # ("recent sync runs by kind"). DuckDB silently ignores this if
            # already present.
            try:
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_sync_history_kind_started "
                    "ON sync_history (sync_kind, started_at DESC)"
                )
            except Exception as exc:  # noqa: BLE001 — non-fatal optimisation
                logger.warning(f"Migration 42: index create skipped: {exc!r}")
            # Also add an index on siem_kibana_spaces.siem_id for the
            # persistent fallback lookup, which is now hit on every render
            # of the link-to-tenant dropdown thanks to the Phase B refactor.
            # DuckDB's primary-key index covers (siem_id, space), but a
            # standalone (siem_id) index is cheaper for the COUNT(*)/SELECT
            # pattern. Best-effort.
            try:
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_siem_kibana_spaces_siem "
                    "ON siem_kibana_spaces (siem_id)"
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Migration 42: spaces index skipped: {exc!r}")
            self._set_schema_version(conn, 42)

        # ── Migration 43: Query templates + SIEM URL compatibility ──────────
        # Adds persistent templates for the Management Query tab so operators
        # can save/delete named SQL snippets. Also backfills legacy
        # siem_inventory.base_url from kibana_url so older diagnostics that
        # still project base_url do not show misleading NULL values.
        if current_version < 43:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS query_templates (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    name VARCHAR NOT NULL UNIQUE,
                    sql_text VARCHAR NOT NULL,
                    target_key VARCHAR NOT NULL DEFAULT 'shared',
                    created_by_user_id VARCHAR,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            try:
                conn.execute(
                    "UPDATE siem_inventory SET base_url = kibana_url "
                    "WHERE (base_url IS NULL OR TRIM(base_url) = '') "
                    "AND kibana_url IS NOT NULL"
                )
            except Exception as exc:
                logger.warning(f"Migration 43: base_url backfill skipped: {exc!r}")
            self._set_schema_version(conn, 43)
            logger.info(
                "Migration 43: added query_templates and backfilled "
                "siem_inventory.base_url from kibana_url"
            )

        # ── Migration 44: detection_rules PK adds space ────────────────────
        # Pre-4.1.12 the PK was (rule_id, siem_id). That collides whenever a
        # single SIEM exposes the same rule_id in more than one Kibana space
        # (e.g. an operator clones the base prebuilt rule into both ``one``
        # and ``two`` so different tenants can map their staging vs production
        # routes onto the same SIEM). Sync wrote both rows into the shared
        # cache, then ``_distribute_rules_to_tenants`` blew up with
        # ``Constraint Error: Duplicate key "rule_id: ..., siem_id: ..."``
        # the moment a tenant's mapping resolved to two of those spaces.
        # Tenant DBs ended up with ZERO rows, so Rule Health and Promotion
        # showed nothing for that client.
        #
        # Fix: rebuild the table with PK ``(rule_id, siem_id, space)``. The
        # composite isolation contract from 4.1.12 is unchanged — readers
        # still filter on ``(siem_id, space)`` pairs from
        # ``client_siem_map`` — but a single rule can now legitimately exist
        # in N rows of the same SIEM (one per Kibana space). Tenant
        # ``detection_rules`` PK is bumped in lockstep by
        # ``services/sync._ensure_tenant_detection_rules_schema`` and
        # ``services/tenant_manager`` (new tenant DBs).
        #
        # Cache-only data: WIPE and let the next sync repopulate. No
        # operator state is lost (no manual notes/overrides live here).
        if current_version < 44:
            try:
                row_count = conn.execute(
                    "SELECT COUNT(*) FROM detection_rules"
                ).fetchone()[0]
            except Exception:
                row_count = 0
            try:
                conn.execute("DROP TABLE IF EXISTS detection_rules")
                conn.execute("""
                    CREATE TABLE detection_rules (
                        rule_id VARCHAR NOT NULL,
                        siem_id VARCHAR NOT NULL,
                        name VARCHAR,
                        severity VARCHAR,
                        author VARCHAR,
                        enabled INTEGER,
                        space VARCHAR NOT NULL,
                        score INTEGER,
                        quality_score INTEGER,
                        meta_score INTEGER,
                        score_mapping INTEGER,
                        score_field_type INTEGER,
                        score_search_time INTEGER,
                        score_language INTEGER,
                        score_note INTEGER,
                        score_override INTEGER,
                        score_tactics INTEGER,
                        score_techniques INTEGER,
                        score_author INTEGER,
                        score_highlights INTEGER,
                        last_updated TIMESTAMP,
                        mitre_ids VARCHAR[],
                        raw_data JSON,
                        PRIMARY KEY (rule_id, siem_id, space)
                    )
                """)
            except Exception as exc:
                logger.error(f"Migration 44 failed: {exc}")
                raise
            self._set_schema_version(conn, 44)
            logger.warning(
                "Migration 44: detection_rules rebuilt with PK "
                "(rule_id, siem_id, space) and WIPED (%d rows removed). "
                "Trigger a sync (Settings → Sync, or POST /api/admin/sync) "
                "to repopulate. Tenant DBs will be re-distributed on the "
                "same call. See CHANGELOG [4.1.12].",
                row_count,
            )

        # ── Migration 45: drop shared detection_rules ─────────────────────
        # Detection rules are per-tenant since 4.1.13. The shared cache
        # ``detection_rules`` table in ``tide.duckdb`` is no longer used —
        # ``run_elastic_sync(client_id)`` writes directly to the tenant's
        # own DuckDB file via ``tenant_context_for(client_id)`` and every
        # reader (`get_rules`, `get_rule_health_metrics`, etc.) routes to
        # the tenant DB through the contextvar in ``DatabaseService.get_connection()``.
        #
        # Cache-only data: drop the table outright. The next user-triggered
        # sync per tenant repopulates that tenant's DuckDB file. No
        # operator state is lost. See CHANGELOG [4.1.13].
        if current_version < 45:
            try:
                row_count = conn.execute(
                    "SELECT COUNT(*) FROM detection_rules"
                ).fetchone()[0]
            except Exception:
                row_count = 0
            try:
                conn.execute("DROP TABLE IF EXISTS detection_rules")
            except Exception as exc:
                logger.error(f"Migration 45 failed to drop shared detection_rules: {exc}")
                raise
            self._set_schema_version(conn, 45)
            logger.warning(
                "Migration 45: shared detection_rules dropped (%d rows removed). "
                "Detection rules are per-tenant since 4.1.13 — sync writes "
                "directly to the tenant DuckDB file. Each tenant must trigger "
                "a sync (Sync button on /rules or /promotion) to repopulate "
                "its own rules. See CHANGELOG [4.1.13].",
                row_count,
            )

        # ── Migration 46: opencti_inventory.kind column ──────────────────
        # The native CTI engine reuses ``opencti_inventory`` rows as the
        # source list for the new transitional STIX-bundle fetcher, but
        # the legacy actor-only sync (cti_helper.get_threat_landscape →
        # save_octi_threat_actors_to_active_db) must keep working
        # untouched on existing rows. ``kind`` lets a single inventory
        # row declare which fetcher(s) it participates in:
        #   * 'actors'  — legacy intrusion-set/TTP sync only (default,
        #                 matches pre-4.1.20 behaviour for existing rows)
        #   * 'cti'     — new STIX bundle pull into the per-tenant
        #                 cti_<tenant>.duckdb only
        #   * 'both'    — same instance serves both fetchers
        # The column is additive; no code path is changed by this
        # migration. The CTI fetcher introduced in a follow-up step will
        # filter ``WHERE kind IN ('cti', 'both')`` and the legacy sync
        # is unchanged.
        if current_version < 46:
            try:
                conn.execute(
                    "ALTER TABLE opencti_inventory "
                    "ADD COLUMN IF NOT EXISTS kind VARCHAR DEFAULT 'actors'"
                )
                # Backfill any pre-existing NULLs (DuckDB DEFAULT only
                # applies to subsequent INSERTs, not to rows present
                # before the column existed).
                conn.execute(
                    "UPDATE opencti_inventory SET kind = 'actors' "
                    "WHERE kind IS NULL"
                )
            except Exception as exc:
                logger.error(f"Migration 46 failed: {exc}")
                raise
            self._set_schema_version(conn, 46)
            logger.info(
                "Migration 46: added opencti_inventory.kind "
                "(default 'actors'; new CTI fetcher will opt-in via "
                "'cti' or 'both')."
            )

        # ── Migration 47: cti_connectors + cti_connector_clients ─────────
        # Generic per-vendor connector framework. Replaces the
        # OpenCTI-only ``opencti_inventory`` shape with a vendor-tagged
        # table whose vendor-specific knobs live in ``config_json``.
        # The legacy ``opencti_inventory`` / ``client_opencti_map`` tables
        # are kept for one release and back-filled into
        # ``cti_connectors(vendor='opencti')`` so the new UI shows them
        # on day one. The legacy CRUD paths and the
        # ``cti_helper.get_threat_landscape`` actor sync are untouched
        # by this migration.
        if current_version < 47:
            try:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS cti_connectors (
                        id VARCHAR PRIMARY KEY DEFAULT (gen_random_uuid()::VARCHAR),
                        vendor VARCHAR NOT NULL,
                        label VARCHAR NOT NULL,
                        is_active BOOLEAN DEFAULT true,
                        kind VARCHAR DEFAULT 'cti',
                        duration_period VARCHAR,
                        confidence_floor INTEGER,
                        marking_definition VARCHAR,
                        config_json VARCHAR,
                        last_run_at TIMESTAMP,
                        last_status VARCHAR,
                        last_message VARCHAR,
                        created_at TIMESTAMP DEFAULT now(),
                        updated_at TIMESTAMP DEFAULT now()
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS cti_connector_clients (
                        connector_id VARCHAR NOT NULL,
                        client_id VARCHAR NOT NULL,
                        assigned_at TIMESTAMP DEFAULT now(),
                        PRIMARY KEY (connector_id, client_id)
                    )
                """)

                # Back-fill from opencti_inventory if it exists. Done as a
                # left-anti join on (vendor='opencti', label) so re-runs
                # are idempotent. Delegates to the shared backfill helper
                # which is also invoked at app startup so any rows added
                # after this migration ran (e.g. from a legacy import on
                # an older release) eventually land in cti_connectors.
                self._backfill_legacy_opencti_to_connectors(conn)
            except Exception as exc:
                logger.error(f"Migration 47 failed: {exc}")
                raise
            self._set_schema_version(conn, 47)
            logger.info(
                "Migration 47: created cti_connectors + "
                "cti_connector_clients (generic per-vendor connector "
                "framework; opencti_inventory back-filled, legacy tables "
                "retained for one release)."
            )

        # ── Migration 48: per-tenant rule validation thresholds ──────
        # The amber/expired week thresholds used to colour the rule
        # validation badge were a single global env var pair
        # (RULE_VALIDATION_AMBER_WEEKS / RULE_VALIDATION_EXPIRED_WEEKS).
        # Different tenants run different review cadences, so we now
        # store per-tenant overrides on the ``clients`` table; NULL
        # means "use the global default". Surfaced on the client
        # detail page in the Linked SIEMs section.
        if current_version < 48:
            try:
                cols = {
                    r[1] for r in conn.execute(
                        "PRAGMA table_info('clients')"
                    ).fetchall()
                }
                if "rule_validation_amber_weeks" not in cols:
                    conn.execute(
                        "ALTER TABLE clients "
                        "ADD COLUMN rule_validation_amber_weeks INTEGER"
                    )
                if "rule_validation_expired_weeks" not in cols:
                    conn.execute(
                        "ALTER TABLE clients "
                        "ADD COLUMN rule_validation_expired_weeks INTEGER"
                    )
            except Exception as exc:
                logger.error(f"Migration 48 failed: {exc}")
                raise
            self._set_schema_version(conn, 48)
            logger.info(
                "Migration 48: added rule_validation_amber_weeks / "
                "rule_validation_expired_weeks to clients (per-tenant "
                "override of the global validation thresholds; NULL = "
                "inherit settings default)."
            )

        # ── Migration 54: validation mode + per-criticality thresholds ─
        # The original amber/expired pair remains the master cadence.
        # Tenants can now switch to a criticality-aware mode where each
        # severity level carries its own pair.
        if current_version < 54:
            try:
                cols = {
                    r[1] for r in conn.execute(
                        "PRAGMA table_info('clients')"
                    ).fetchall()
                }
                if "rule_validation_mode" not in cols:
                    conn.execute(
                        "ALTER TABLE clients ADD COLUMN rule_validation_mode VARCHAR"
                    )
                for name in (
                    "rule_validation_low_amber_weeks",
                    "rule_validation_low_expired_weeks",
                    "rule_validation_medium_amber_weeks",
                    "rule_validation_medium_expired_weeks",
                    "rule_validation_high_amber_weeks",
                    "rule_validation_high_expired_weeks",
                    "rule_validation_critical_amber_weeks",
                    "rule_validation_critical_expired_weeks",
                ):
                    if name not in cols:
                        conn.execute(f"ALTER TABLE clients ADD COLUMN {name} INTEGER")
                conn.execute(
                    "UPDATE clients SET rule_validation_mode = COALESCE(rule_validation_mode, 'master')"
                )
            except Exception as exc:
                logger.error(f"Migration 54 failed: {exc}")
                raise
            self._set_schema_version(conn, 54)
            logger.info(
                "Migration 54: added rule_validation_mode and per-severity "
                "validation thresholds to clients (criticality mode augments "
                "the existing master cadence)."
            )

        # ── Migration 55: CTI page RBAC + default index per SIEM link ──
        # Adds explicit page resources for the three CTI list pages so the
        # Role Templates matrix can control them independently, and adds an
        # optional default index pattern on each (client, siem, role) mapping
        # row used to prefill Rule Health/Sigma create flows.
        if current_version < 55:
            try:
                # 55.1 — per-link default index setting.
                cols = {
                    r[1] for r in conn.execute(
                        "PRAGMA table_info('client_siem_map')"
                    ).fetchall()
                }
                if "default_index" not in cols:
                    conn.execute(
                        "ALTER TABLE client_siem_map ADD COLUMN default_index VARCHAR"
                    )

                # 55.2 — seed CTI page permissions for built-in roles per tenant.
                resources = [
                    "page:cti_indicators",
                    "page:cti_actors",
                    "page:cti_reports",
                ]
                role_rows = conn.execute("SELECT id, name FROM roles").fetchall()
                role_map = {name: rid for rid, name in role_rows}
                client_rows = conn.execute("SELECT id FROM clients").fetchall()

                for cid, in client_rows:
                    if "ADMIN" in role_map:
                        for res in resources:
                            conn.execute(
                                "INSERT INTO role_permissions "
                                "(role_id, client_id, resource, can_read, can_write) "
                                "VALUES (?, ?, ?, true, true) ON CONFLICT DO NOTHING",
                                [role_map["ADMIN"], cid, res],
                            )
                    if "ANALYST" in role_map:
                        for res in resources:
                            conn.execute(
                                "INSERT INTO role_permissions "
                                "(role_id, client_id, resource, can_read, can_write) "
                                "VALUES (?, ?, ?, true, true) ON CONFLICT DO NOTHING",
                                [role_map["ANALYST"], cid, res],
                            )
                    if "ENGINEER" in role_map:
                        for res in resources:
                            conn.execute(
                                "INSERT INTO role_permissions "
                                "(role_id, client_id, resource, can_read, can_write) "
                                "VALUES (?, ?, ?, true, false) ON CONFLICT DO NOTHING",
                                [role_map["ENGINEER"], cid, res],
                            )
            except Exception as exc:
                logger.error(f"Migration 55 failed: {exc}")
                raise
            self._set_schema_version(conn, 55)
            logger.info(
                "Migration 55: added client_siem_map.default_index and seeded "
                "CTI page permissions (indicators/actors/reports) per tenant."
            )

        # ── Migration 49: TAXII 2.1 cursor store ─────────────────────
        # Persistent per-(connector, api_root, collection) watermark
        # captured from the TAXII server's ``X-TAXII-Date-Added-Last``
        # response header. Read by the generic TAXII client
        # (``app.services.cti_fetchers.taxii21``) on each poll and
        # written back at the end of each successful collection pull
        # so subsequent runs are delta syncs (``added_after=...``).
        # No FK to ``cti_connectors`` — DuckDB FKs are optional and
        # this table is intentionally orphan-tolerant so a connector
        # delete doesn't blow up on the cursor row; orphans are cleaned
        # up lazily by the connector delete path.
        if current_version < 49:
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS cti_taxii_cursors (
                        connector_id VARCHAR NOT NULL,
                        api_root     VARCHAR NOT NULL,
                        collection_id VARCHAR NOT NULL,
                        added_after  VARCHAR NOT NULL,
                        last_run_at  TIMESTAMP DEFAULT now(),
                        PRIMARY KEY (connector_id, api_root, collection_id)
                    )
                    """
                )
            except Exception as exc:
                logger.error(f"Migration 49 failed: {exc}")
                raise
            self._set_schema_version(conn, 49)
            logger.info(
                "Migration 49: created cti_taxii_cursors (per-collection "
                "added_after watermark for the TAXII 2.1 client)."
            )

        # ── Migration 50: retire the legacy OpenCTI GraphQL surface ──
        # The pre-5.0.0 OpenCTI GraphQL fetcher wrote ``opencti:<uuid>``
        # source IDs and was driven by two shared tables
        # (``opencti_inventory`` and ``client_opencti_map``). The new
        # TAXII 2.1 ingest path replaces both, so this migration:
        #   1. Deletes any ``cti_connectors`` row whose vendor is the
        #      legacy ``opencti`` (the back-fill mirror introduced by
        #      migration 47). These rows kept resurrecting themselves
        #      across restarts because the boot-time back-fill kept
        #      copying them out of ``opencti_inventory`` until the
        #      back-fill helper was no-op'd in 5.0.0.
        #   2. Cleans the ``cti_connector_clients`` membership and
        #      ``cti_taxii_cursors`` watermark rows for those connectors
        #      so a TAXII connector that is later created with the same
        #      id starts clean.
        #   3. Drops ``opencti_inventory`` and ``client_opencti_map``
        #      entirely so no code path can re-introduce GraphQL rows.
        # Operators on existing installs must re-create their OpenCTI
        # source using the ``opencti_taxii`` vendor under Management →
        # Connectors.
        if current_version < 50:
            try:
                # Snapshot the ids we are about to nuke so we can clean
                # up the FK-soft children (memberships, cursors).
                tables = {
                    r[0] for r in conn.execute(
                        "SELECT table_name FROM information_schema.tables "
                        "WHERE table_schema = 'main'"
                    ).fetchall()
                }
                legacy_ids: list = []
                if "cti_connectors" in tables:
                    legacy_ids = [
                        r[0] for r in conn.execute(
                            "SELECT id FROM cti_connectors "
                            "WHERE vendor = 'opencti'"
                        ).fetchall()
                    ]
                for lid in legacy_ids:
                    if "cti_connector_clients" in tables:
                        conn.execute(
                            "DELETE FROM cti_connector_clients "
                            "WHERE connector_id = ?", [lid],
                        )
                    if "cti_taxii_cursors" in tables:
                        conn.execute(
                            "DELETE FROM cti_taxii_cursors "
                            "WHERE connector_id = ?", [lid],
                        )
                if legacy_ids:
                    conn.execute(
                        "DELETE FROM cti_connectors WHERE vendor = 'opencti'"
                    )
                    logger.info(
                        "Migration 50: removed %d legacy GraphQL OpenCTI "
                        "connector row(s)", len(legacy_ids),
                    )
                # Drop the legacy tables. ``client_opencti_map`` first
                # because it referenced opencti_inventory.id (soft).
                for tbl in ("client_opencti_map", "opencti_inventory"):
                    if tbl in tables:
                        conn.execute(f"DROP TABLE {tbl}")
                        logger.info("Migration 50: dropped %s", tbl)
            except Exception as exc:
                logger.error(f"Migration 50 failed: {exc}")
                raise
            self._set_schema_version(conn, 50)
            logger.info(
                "Migration 50: retired the legacy OpenCTI GraphQL "
                "surface (dropped opencti_inventory + client_opencti_map; "
                "removed vendor='opencti' rows from cti_connectors)."
            )

        # ── Migration 51: scrub legacy OCTI-only threat_actors rows ──
        # 5.0.0 retired the GraphQL fetcher that wrote ``source=['OCTI']``
        # into the shared ``threat_actors`` table. Those rows still
        # render on the Threat Landscape page with a CTI badge from a
        # connector that no longer exists. We only delete rows whose
        # source list is exclusively ['OCTI'] (i.e. they never matched
        # a MITRE baseline) so curated MITRE actors keep their CTI
        # enrichment when a connector merge-projects into them later.
        if current_version < 51:
            try:
                removed = 0
                row = conn.execute(
                    "SELECT COUNT(*) FROM threat_actors "
                    "WHERE source IS NOT NULL "
                    "  AND list_contains(source, 'OCTI') "
                    "  AND len(source) = 1"
                ).fetchone()
                if row and row[0]:
                    removed = int(row[0])
                    conn.execute(
                        "DELETE FROM threat_actors "
                        "WHERE source IS NOT NULL "
                        "  AND list_contains(source, 'OCTI') "
                        "  AND len(source) = 1"
                    )
                logger.info(
                    "Migration 51: removed %d OCTI-only threat_actors row(s)",
                    removed,
                )
            except Exception as exc:
                logger.error(f"Migration 51 failed: {exc}")
                raise
            self._set_schema_version(conn, 51)
            logger.info(
                "Migration 51: scrubbed legacy OCTI-only actors from "
                "the shared threat_actors table."
            )

        # ── Migration 52: add CTI connector auto-sync interval columns ──
        # The 5.0.x background-job scheduler reads these two columns
        # to decide which connectors are due for a re-pull. Existing
        # rows keep ``sync_interval_minutes IS NULL`` (auto-sync off)
        # so the migration is non-disruptive — operators opt in per
        # connector by editing the connector and choosing an interval.
        if current_version < 52:
            try:
                conn.execute(
                    "ALTER TABLE cti_connectors "
                    "ADD COLUMN IF NOT EXISTS sync_interval_minutes INTEGER"
                )
                conn.execute(
                    "ALTER TABLE cti_connectors "
                    "ADD COLUMN IF NOT EXISTS last_sync_started_at TIMESTAMP"
                )
            except Exception as exc:
                logger.error(f"Migration 52 failed: {exc}")
                raise
            self._set_schema_version(conn, 52)
            logger.info(
                "Migration 52: added sync_interval_minutes + "
                "last_sync_started_at to cti_connectors."
            )

        # ── Migration 53: rule lifecycle history audit trail ──────────
        # Tracks rule create/edit/enable/disable/validate/promote/demote
        # events with actor, timestamp, and before/after detail (JSON).
        # Per-tenant scoped via client_id for tenant isolation.
        if current_version < 53:
            try:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS rule_lifecycle_history (
                        id VARCHAR PRIMARY KEY DEFAULT (uuid()::VARCHAR),
                        rule_id VARCHAR NOT NULL,
                        siem_id VARCHAR NOT NULL,
                        space VARCHAR NOT NULL,
                        client_id VARCHAR NOT NULL,
                        action VARCHAR NOT NULL,
                        actor_user_id VARCHAR,
                        actor_name VARCHAR,
                        detail JSON,
                        created_at TIMESTAMP DEFAULT now()
                    )
                """)
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_rule_lifecycle_rule "
                    "ON rule_lifecycle_history (rule_id, siem_id, space, client_id)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_rule_lifecycle_created "
                    "ON rule_lifecycle_history (created_at DESC)"
                )
            except Exception as exc:
                logger.error(f"Migration 53 failed: {exc}")
                raise
            self._set_schema_version(conn, 53)
            logger.info(
                "Migration 53: created rule_lifecycle_history table "
                "for audit trail tracking."
            )

        # Migration 56: offline MITRE knowledge-base tables for air-gapped ATT&CK pages.
        if current_version < 56:
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_tactics (
                        stix_id VARCHAR PRIMARY KEY,
                        tactic_id VARCHAR,
                        name VARCHAR,
                        shortname VARCHAR,
                        description VARCHAR,
                        domain VARCHAR,
                        url VARCHAR
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_groups (
                        stix_id VARCHAR PRIMARY KEY,
                        group_id VARCHAR,
                        name VARCHAR,
                        aliases VARCHAR,
                        description VARCHAR,
                        domain VARCHAR,
                        url VARCHAR
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_mitigations (
                        stix_id VARCHAR PRIMARY KEY,
                        mitigation_id VARCHAR,
                        name VARCHAR,
                        description VARCHAR,
                        domain VARCHAR,
                        url VARCHAR
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_group_techniques (
                        group_stix_id VARCHAR,
                        technique_stix_id VARCHAR,
                        group_id VARCHAR,
                        technique_id VARCHAR,
                        domain VARCHAR,
                        PRIMARY KEY (group_stix_id, technique_stix_id, domain)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_technique_tactics (
                        technique_stix_id VARCHAR,
                        tactic_stix_id VARCHAR,
                        technique_id VARCHAR,
                        tactic_id VARCHAR,
                        domain VARCHAR,
                        PRIMARY KEY (technique_stix_id, tactic_stix_id, domain)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_technique_mitigations (
                        technique_stix_id VARCHAR,
                        mitigation_stix_id VARCHAR,
                        technique_id VARCHAR,
                        mitigation_id VARCHAR,
                        domain VARCHAR,
                        PRIMARY KEY (technique_stix_id, mitigation_stix_id, domain)
                    )
                    """
                )

                technique_cols = {
                    r[1] for r in conn.execute("PRAGMA table_info('mitre_techniques')").fetchall()
                }
                if "stix_id" not in technique_cols:
                    conn.execute("ALTER TABLE mitre_techniques ADD COLUMN stix_id VARCHAR")
                if "description" not in technique_cols:
                    conn.execute("ALTER TABLE mitre_techniques ADD COLUMN description VARCHAR")
                if "is_subtechnique" not in technique_cols:
                    conn.execute("ALTER TABLE mitre_techniques ADD COLUMN is_subtechnique BOOLEAN")
                if "domain" not in technique_cols:
                    conn.execute("ALTER TABLE mitre_techniques ADD COLUMN domain VARCHAR")
            except Exception as exc:
                logger.error(f"Migration 56 failed: {exc}")
                raise
            self._set_schema_version(conn, 56)
            logger.info(
                "Migration 56: created offline MITRE KB entity and relationship tables."
            )

        # Migration 57: add ATT&CK-like relationship detail columns for group pages.
        if current_version < 57:
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_group_associations (
                        group_stix_id VARCHAR,
                        associated_group_stix_id VARCHAR,
                        group_id VARCHAR,
                        associated_group_id VARCHAR,
                        domain VARCHAR,
                        description VARCHAR,
                        PRIMARY KEY (group_stix_id, associated_group_stix_id, domain)
                    )
                    """
                )
                gt_cols = {
                    r[1] for r in conn.execute("PRAGMA table_info('mitre_group_techniques')").fetchall()
                }
                if "use_description" not in gt_cols:
                    conn.execute("ALTER TABLE mitre_group_techniques ADD COLUMN use_description VARCHAR")
            except Exception as exc:
                logger.error(f"Migration 57 failed: {exc}")
                raise
            self._set_schema_version(conn, 57)
            logger.info(
                "Migration 57: added MITRE group association table and use_description column."
            )

        # Migration 58: add MITRE software/campaign entities and relationship tables.
        if current_version < 58:
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_software (
                        stix_id VARCHAR PRIMARY KEY,
                        software_id VARCHAR,
                        name VARCHAR,
                        description VARCHAR,
                        software_type VARCHAR,
                        platforms VARCHAR,
                        domain VARCHAR,
                        url VARCHAR
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_campaigns (
                        stix_id VARCHAR PRIMARY KEY,
                        campaign_id VARCHAR,
                        name VARCHAR,
                        description VARCHAR,
                        first_seen VARCHAR,
                        last_seen VARCHAR,
                        domain VARCHAR,
                        url VARCHAR
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_group_software (
                        group_stix_id VARCHAR,
                        software_stix_id VARCHAR,
                        group_id VARCHAR,
                        software_id VARCHAR,
                        domain VARCHAR,
                        use_description VARCHAR,
                        PRIMARY KEY (group_stix_id, software_stix_id, domain)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_software_techniques (
                        software_stix_id VARCHAR,
                        technique_stix_id VARCHAR,
                        software_id VARCHAR,
                        technique_id VARCHAR,
                        domain VARCHAR,
                        use_description VARCHAR,
                        PRIMARY KEY (software_stix_id, technique_stix_id, domain)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_campaign_techniques (
                        campaign_stix_id VARCHAR,
                        technique_stix_id VARCHAR,
                        campaign_id VARCHAR,
                        technique_id VARCHAR,
                        domain VARCHAR,
                        use_description VARCHAR,
                        PRIMARY KEY (campaign_stix_id, technique_stix_id, domain)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_campaign_software (
                        campaign_stix_id VARCHAR,
                        software_stix_id VARCHAR,
                        campaign_id VARCHAR,
                        software_id VARCHAR,
                        domain VARCHAR,
                        use_description VARCHAR,
                        PRIMARY KEY (campaign_stix_id, software_stix_id, domain)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mitre_campaign_groups (
                        campaign_stix_id VARCHAR,
                        group_stix_id VARCHAR,
                        campaign_id VARCHAR,
                        group_id VARCHAR,
                        domain VARCHAR,
                        description VARCHAR,
                        PRIMARY KEY (campaign_stix_id, group_stix_id, domain)
                    )
                    """
                )
            except Exception as exc:
                logger.error(f"Migration 58 failed: {exc}")
                raise
            self._set_schema_version(conn, 58)
            logger.info(
                "Migration 58: added MITRE software/campaign tables and relationship edges."
            )

        # Migration 59: explicit MITRE page RBAC resources for role templates.
        if current_version < 59:
            try:
                resources = [
                    "page:mitre",
                    "page:mitre_tactic",
                    "page:mitre_technique",
                    "page:mitre_groups",
                    "page:mitre_software",
                    "page:mitre_campaigns",
                    "page:mitre_mitigations",
                ]
                role_rows = conn.execute("SELECT id, name FROM roles").fetchall()
                role_map = {name: rid for rid, name in role_rows}
                client_rows = conn.execute("SELECT id FROM clients").fetchall()

                for cid, in client_rows:
                    if "ADMIN" in role_map:
                        for res in resources:
                            conn.execute(
                                "INSERT INTO role_permissions "
                                "(role_id, client_id, resource, can_read, can_write) "
                                "VALUES (?, ?, ?, true, true) ON CONFLICT DO NOTHING",
                                [role_map["ADMIN"], cid, res],
                            )
                    if "ANALYST" in role_map:
                        for res in resources:
                            conn.execute(
                                "INSERT INTO role_permissions "
                                "(role_id, client_id, resource, can_read, can_write) "
                                "VALUES (?, ?, ?, true, true) ON CONFLICT DO NOTHING",
                                [role_map["ANALYST"], cid, res],
                            )
                    if "ENGINEER" in role_map:
                        for res in resources:
                            conn.execute(
                                "INSERT INTO role_permissions "
                                "(role_id, client_id, resource, can_read, can_write) "
                                "VALUES (?, ?, ?, true, false) ON CONFLICT DO NOTHING",
                                [role_map["ENGINEER"], cid, res],
                            )
            except Exception as exc:
                logger.error(f"Migration 59 failed: {exc}")
                raise
            self._set_schema_version(conn, 59)
            logger.info(
                "Migration 59: seeded explicit MITRE page permissions in per-client role templates."
            )

        # Migration 60: tenant detection-rule lifecycle metadata. Tenant
        # files are repaired lazily by sync schema bootstrap because rules
        # are stored per tenant, not in the shared database.
        if current_version < 60:
            self._set_schema_version(conn, 60)
            logger.info(
                "Migration 60: tenant detection-rule lifecycle columns are "
                "managed by the per-tenant schema repair."
            )

        if current_version < 61:
            conn.execute(
                "ALTER TABLE clients ADD COLUMN IF NOT EXISTS "
                "delete_source_after_promotion BOOLEAN DEFAULT true"
            )
            conn.execute(
                "UPDATE clients SET delete_source_after_promotion = true "
                "WHERE delete_source_after_promotion IS NULL"
            )
            self._set_schema_version(conn, 61)
            logger.info(
                "Migration 61: added the client default for deleting source rules after promotion."
            )
            conn.execute("FORCE CHECKPOINT")

        # Migration 62: persisted per-SIEM field catalogue (one row per index
        # pattern) so rule mapping checks read stored answers instead of
        # asking Elasticsearch on every sync.
        if current_version < 62:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS siem_field_catalogue (
                    siem_id VARCHAR NOT NULL,
                    pattern VARCHAR NOT NULL,
                    status VARCHAR NOT NULL,
                    fields_json VARCHAR,
                    field_count INTEGER,
                    fingerprint VARCHAR,
                    fetched_at TIMESTAMP,
                    last_error VARCHAR,
                    PRIMARY KEY (siem_id, pattern)
                )
            """)
            self._set_schema_version(conn, 62)
            logger.info("Migration 62: added the per-SIEM field catalogue.")

        # Migration 63: per-client rule scoring weights (points per check).
        if current_version < 63:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_scoring_weights (
                    client_id VARCHAR PRIMARY KEY,
                    weights_json VARCHAR NOT NULL,
                    updated_at TIMESTAMP DEFAULT now(),
                    updated_by VARCHAR
                )
            """)
            self._set_schema_version(conn, 63)
            logger.info("Migration 63: added per-client rule scoring weights.")

        # Migration 64: per-tenant tables live only in tenant DBs.
        if current_version < 64:
            self._retire_shared_tenant_tables(conn)
            self._set_schema_version(conn, 64)
            logger.info("Migration 64: removed per-tenant tables from the shared DB.")

        # ── Migration 65: named SIEM destinations, not a staging/production role ──
        # A linked (client, siem, space) triple used to be forced into exactly one of two
        # roles (PK included environment_role, capping a client at one staging + one
        # production row per SIEM). It's now a free-text name the operator chooses, and the
        # PK moves to (client_id, siem_id, space) -- what actually distinguishes destinations
        # on one cluster, letting every space in a SIEM be linked as its own destination.
        if current_version < 65:
            try:
                cols = {r[1] for r in conn.execute("PRAGMA table_info('client_siem_map')").fetchall()}
                if "name" not in cols:
                    conn.execute("ALTER TABLE client_siem_map ADD COLUMN name VARCHAR")
                if "environment_role" in cols:
                    conn.execute("""
                        UPDATE client_siem_map SET name = CASE
                            WHEN environment_role = 'production' THEN 'Production'
                            WHEN environment_role = 'staging' THEN 'Staging'
                            ELSE environment_role
                        END
                        WHERE name IS NULL
                    """)
                    # A client could only ever have had one row per (siem_id, role) under the
                    # old PK, but two DIFFERENT roles could coincidentally target the same
                    # space -- that's now a straight PK collision. Keep the first, rename it
                    # to note the merge rather than silently dropping the other's identity.
                    dupes = conn.execute("""
                        SELECT client_id, siem_id, COALESCE(space, 'default') AS space, COUNT(*) c
                        FROM client_siem_map GROUP BY 1, 2, 3 HAVING COUNT(*) > 1
                    """).fetchall()
                    for cid, sid, space, _ in dupes:
                        rows = conn.execute(
                            "SELECT environment_role, name FROM client_siem_map "
                            "WHERE client_id = ? AND siem_id = ? AND COALESCE(space, 'default') = ? "
                            "ORDER BY environment_role", [cid, sid, space],
                        ).fetchall()
                        keep_role = rows[0][0]
                        merged_name = " / ".join(r[1] or r[0] for r in rows)
                        conn.execute(
                            "UPDATE client_siem_map SET name = ? "
                            "WHERE client_id = ? AND siem_id = ? AND COALESCE(space, 'default') = ? "
                            "AND environment_role = ?",
                            [merged_name, cid, sid, space, keep_role],
                        )
                        conn.execute(
                            "DELETE FROM client_siem_map WHERE client_id = ? AND siem_id = ? "
                            "AND COALESCE(space, 'default') = ? AND environment_role != ?",
                            [cid, sid, space, keep_role],
                        )
                        logger.warning(
                            "Migration 65: %s/%s/%s had roles %s pointing at the same space -- "
                            "merged into one destination named %r.",
                            cid[:8], sid[:8], space, [r[0] for r in rows], merged_name,
                        )
                    dst_cols = {r[1] for r in conn.execute("PRAGMA table_info('client_siem_map')").fetchall()}
                    extra_cols = [c for c in ("assigned_at", "default_index") if c in dst_cols]
                    extra_select = "".join(f", {c}" for c in extra_cols)
                    extra_ddl = "".join(
                        f", {c} TIMESTAMP DEFAULT now()" if c == "assigned_at" else f", {c} VARCHAR"
                        for c in extra_cols
                    )
                    conn.execute(f"""
                        CREATE OR REPLACE TABLE client_siem_map_v65 (
                            client_id VARCHAR NOT NULL,
                            siem_id VARCHAR NOT NULL,
                            space VARCHAR NOT NULL,
                            name VARCHAR NOT NULL
                            {extra_ddl},
                            PRIMARY KEY (client_id, siem_id, space)
                        )
                    """)
                    conn.execute(f"""
                        INSERT INTO client_siem_map_v65 (client_id, siem_id, space, name{extra_select})
                        SELECT client_id, siem_id, COALESCE(NULLIF(TRIM(space), ''), 'default'), name{extra_select}
                        FROM client_siem_map
                    """)
                    conn.execute("DROP TABLE client_siem_map")
                    conn.execute("ALTER TABLE client_siem_map_v65 RENAME TO client_siem_map")
            except Exception as exc:
                logger.error(f"Migration 65 failed: {exc}")
                raise
            self._set_schema_version(conn, 65)
            logger.info("Migration 65: client_siem_map now keys on (client_id, siem_id, space) with a free-text name.")

        # ── Migration 66: repair rule_links siem_id drift from the rule_migrations backfill ──
        # rule_links (Migration 65) was backfilled from the old rule_migrations table, which
        # recorded whichever siem_id was true AT THE TIME a rule was promoted/demoted. Some
        # tenants' detection_rules rows have since been re-synced under a different siem_id for
        # the same (rule_id, space) -- an existing sync-attribution drift, not something the
        # backfill got wrong. That left links whose stored siem_id no longer matches any real
        # row, so the linked-rule lookup silently failed on one side (or both). This walks every
        # tenant DB's rule_links and repoints each side's siem_id to whatever siem_id
        # detection_rules actually has for that (rule_id, space) today, when exactly one such
        # siem_id exists. Where the rule_id/space has no row at all any more (the other rule was
        # since deleted from TIDE), the link is left untouched -- there's nothing to repoint it
        # to, and the display layer (not this migration) is responsible for showing that
        # gracefully instead of a raw id.
        if current_version < 66:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 66: could not list tenant DBs: {exc}")
                rows = []
            import os as _os
            data_dir = _os.path.dirname(self.db_path)
            fixed_total = 0
            for cid, cname, fname in rows:
                tdb_path = _os.path.join(data_dir, fname)
                if not _os.path.exists(tdb_path):
                    logger.warning(f"Migration 66: tenant DB missing for client {cname} ({cid[:8]}): {tdb_path} — skipping")
                    continue
                try:
                    import duckdb as _duckdb
                    tconn = _duckdb.connect(tdb_path)
                    try:
                        fixed_here = self.repair_rule_link_siem_ids(tconn)
                        if fixed_here:
                            logger.info(
                                "Migration 66: repointed %d stale siem_id reference(s) in "
                                "rule_links for tenant %s (%s).", fixed_here, cname, fname,
                            )
                        fixed_total += fixed_here
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 66: failed to repair {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 66)
            logger.info(f"Migration 66: repaired {fixed_total} stale rule_links siem_id reference(s) across all tenant DBs.")

        # ── Migration 67: a colour per linked SIEM+space destination ──────────────
        # Lets a rule card show which destination it's from at a glance, distinct from the
        # card's own left-edge colour (validation status). Every client's own destinations get a
        # distinct colour from DESTINATION_COLOR_PALETTE, assigned once here in a stable order
        # (by name) so a re-run is idempotent; a client with more destinations than palette
        # colours cycles back to the start. New destinations linked from now on get the next
        # unused colour in link_client_siem, and any of these can be changed by hand afterward.
        if current_version < 67:
            cols = {r[1] for r in conn.execute("PRAGMA table_info('client_siem_map')").fetchall()}
            if "color" not in cols:
                conn.execute("ALTER TABLE client_siem_map ADD COLUMN color VARCHAR")
            rows = conn.execute(
                "SELECT client_id, siem_id, space FROM client_siem_map WHERE color IS NULL ORDER BY client_id, name"
            ).fetchall()
            by_client: Dict[str, List[Tuple[str, str]]] = {}
            for cid, sid, sp in rows:
                by_client.setdefault(cid, []).append((sid, sp))
            assigned = 0
            for cid, pairs in by_client.items():
                for i, (sid, sp) in enumerate(pairs):
                    color = DESTINATION_COLOR_PALETTE[i % len(DESTINATION_COLOR_PALETTE)]
                    conn.execute(
                        "UPDATE client_siem_map SET color = ? WHERE client_id = ? AND siem_id = ? AND space = ?",
                        [color, cid, sid, sp],
                    )
                    assigned += 1
            self._set_schema_version(conn, 67)
            logger.info(f"Migration 67: assigned a default colour to {assigned} client_siem_map destination(s).")

        # ── Migration 68: a baseline's rule mapping records WHICH destination it means ────────
        # step_detections.rule_ref is a bare string: no siem_id, no space. Since a rule now
        # legitimately lives at several destinations at once, "covered by rule X" no longer says
        # where, and the display layer was resolving it to whichever row it happened to find
        # first. Adds the scope columns (plus who/when, which the mapping has never recorded at
        # all) and backfills the scope wherever detection_rules can answer unambiguously.
        #
        # A ref that resolves to nothing is LEFT ALONE, not deleted: it is somebody's mapping
        # work, and a rule that is temporarily missing (SIEM unlinked, sync not yet run) must not
        # cost them that. Those stay NULL and are surfaced as "needs relinking" in the UI.
        if current_version < 68:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 68: could not list tenant DBs: {exc}")
                rows = []
            import os as _os
            import re as _re
            data_dir = _os.path.dirname(self.db_path)
            _uuidish = _re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
            resolved_total = unresolved_total = 0
            for cid, cname, fname in rows:
                tdb_path = _os.path.join(data_dir, fname)
                if not _os.path.exists(tdb_path):
                    logger.warning(f"Migration 68: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    import duckdb as _duckdb
                    tconn = _duckdb.connect(tdb_path)
                    try:
                        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
                        if "step_detections" not in tables:
                            continue
                        cols = {r[1] for r in tconn.execute("PRAGMA table_info('step_detections')").fetchall()}
                        for col, ddl in (
                            ("siem_id", "VARCHAR"), ("space", "VARCHAR"),
                            ("created_at", "TIMESTAMP"), ("created_by", "VARCHAR"),
                        ):
                            if col not in cols:
                                tconn.execute(f"ALTER TABLE step_detections ADD COLUMN {col} {ddl}")
                        # When each mapping was made has never been stored. The parent baseline's
                        # created_at is the tightest true upper bound available, so use it rather
                        # than stamping "now" and implying these were all made today.
                        if "playbooks" in tables and "playbook_steps" in tables:
                            tconn.execute("""
                                UPDATE step_detections SET created_at = (
                                    SELECT p.created_at FROM playbook_steps s
                                    JOIN playbooks p ON p.id = s.playbook_id
                                    WHERE s.id = step_detections.step_id
                                ) WHERE created_at IS NULL
                            """)
                        if "detection_rules" not in tables:
                            continue
                        refs = tconn.execute(
                            "SELECT DISTINCT rule_ref FROM step_detections "
                            "WHERE rule_ref IS NOT NULL AND rule_ref <> '' AND siem_id IS NULL"
                        ).fetchall()
                        for (ref,) in refs:
                            if not _uuidish.match(str(ref or "").strip()):
                                continue  # a Sigma rule name or free text: not a rule reference
                            # Prefer a live row over a deprecated one, then the least recently
                            # updated, so the choice is stable across re-runs.
                            cands = tconn.execute(
                                "SELECT siem_id, space FROM detection_rules WHERE rule_id = ? "
                                "ORDER BY deprecated ASC, last_updated ASC, siem_id, space",
                                [ref],
                            ).fetchall()
                            if not cands:
                                unresolved_total += 1
                                continue
                            tconn.execute(
                                "UPDATE step_detections SET siem_id = ?, space = ? "
                                "WHERE rule_ref = ? AND siem_id IS NULL",
                                [cands[0][0], cands[0][1], ref],
                            )
                            resolved_total += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 68: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 68)
            logger.info(
                "Migration 68: baseline rule mappings now record their destination — "
                "%d reference(s) resolved, %d left for manual relinking.",
                resolved_total, unresolved_total,
            )

        # ── Migration 69: which destinations count toward a system's coverage ────────────────
        # Per SYSTEM, not per tenant: a system is watched by whichever SIEM+space actually
        # watches it, and a tenant with several estates has no single answer. A row here means
        # "rules at this destination count toward this system's coverage"; no row means they
        # don't. Seeded with every (system x linked destination) pair, so every system keeps
        # counting exactly what it counted before and nobody's coverage moves on upgrade --
        # unticking is then a deliberate act.
        if current_version < 69:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 69: could not list tenant DBs: {exc}")
                rows = []
            import os as _os
            data_dir = _os.path.dirname(self.db_path)
            seeded_total = 0
            for cid, cname, fname in rows:
                tdb_path = _os.path.join(data_dir, fname)
                if not _os.path.exists(tdb_path):
                    logger.warning(f"Migration 69: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    import duckdb as _duckdb
                    tconn = _duckdb.connect(tdb_path)
                    try:
                        tconn.execute("""
                            CREATE TABLE IF NOT EXISTS system_coverage_destinations (
                                id         VARCHAR PRIMARY KEY DEFAULT (uuid()),
                                system_id  VARCHAR NOT NULL,
                                siem_id    VARCHAR NOT NULL,
                                space      VARCHAR NOT NULL,
                                client_id  VARCHAR,
                                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                                created_by VARCHAR
                            )
                        """)
                        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
                        if "systems" not in tables or "client_siem_map" not in tables:
                            continue
                        seeded = tconn.execute("""
                            INSERT INTO system_coverage_destinations
                                (system_id, siem_id, space, client_id, created_by)
                            SELECT s.id, m.siem_id, m.space, s.client_id, 'upgrade'
                            FROM systems s
                            JOIN client_siem_map m ON m.client_id = s.client_id
                            WHERE NOT EXISTS (
                                SELECT 1 FROM system_coverage_destinations d
                                WHERE d.system_id = s.id AND d.siem_id = m.siem_id AND d.space = m.space
                            )
                            RETURNING 1
                        """).fetchall()
                        seeded_total += len(seeded)
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 69: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 69)
            logger.info(
                "Migration 69: every system now counts every destination it is linked to "
                "(%d pair(s) seeded); untick from a system's page.", seeded_total,
            )

        # ── Migration 70: technique history (replaces baseline snapshots as the record) ──────
        # Mapping and gap rows are hard-deleted, so nothing recorded when coverage was lost.
        # technique_events is append-only from here on. The backfill reconstructs what can be
        # known -- when each surviving mapping and gap was made, and by whom -- from those rows'
        # own timestamps. Removals before this migration are unrecoverable by any means.
        # Snapshots held totals only (no per-technique detail), so they could not seed it
        # (migration 90 removed them).
        if current_version < 70:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 70: could not list tenant DBs: {exc}")
                rows = []
            import os as _os
            data_dir = _os.path.dirname(self.db_path)
            mapped_total = gaps_total = 0
            for cid, cname, fname in rows:
                tdb_path = _os.path.join(data_dir, fname)
                if not _os.path.exists(tdb_path):
                    logger.warning(f"Migration 70: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    import duckdb as _duckdb
                    tconn = _duckdb.connect(tdb_path)
                    try:
                        tconn.execute("""
                        CREATE TABLE IF NOT EXISTS technique_events (
                            id           VARCHAR PRIMARY KEY DEFAULT (uuid()),
                            -- Append-only history of how a baseline technique (a step) came to be covered, or
                            -- not: rules mapped and unmapped, known gaps and N/A added and removed, and changes
                            -- to which SIEM destinations a system counts. Mappings are baseline-wide, so their
                            -- events have no system_id; gaps and SIEM coverage belong to one system.
                            event        VARCHAR NOT NULL,
                            step_id      VARCHAR,
                            system_id    VARCHAR,
                            detection_id VARCHAR,
                            rule_id      VARCHAR,
                            siem_id      VARCHAR,
                            space        VARCHAR,
                            -- As they were at the time, so the history still reads after a rename or rescore.
                            rule_name    VARCHAR,
                            destination  VARCHAR,
                            score        INTEGER,
                            source       VARCHAR,
                            reason       VARCHAR,
                            detail       VARCHAR,
                            actor        VARCHAR,
                            client_id    VARCHAR,
                            -- The row this event was reconstructed from on upgrade (NULL for live events), so
                            -- the backfill can never insert the same event twice.
                            source_ref   VARCHAR,
                            created_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                        )
                        """)
                        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
                        if "step_detections" in tables:
                            has_rules = "detection_rules" in tables
                            mapped_total += len(tconn.execute(f"""
                                INSERT INTO technique_events
                                    (event, step_id, detection_id, rule_id, siem_id, space, rule_name,
                                     source, actor, client_id, source_ref, created_at)
                                SELECT 'rule_mapped', sd.step_id, sd.id, sd.rule_ref, sd.siem_id, sd.space,
                                       {"COALESCE(NULLIF(dr.name, ''), NULLIF(sd.note, ''), sd.rule_ref)" if has_rules else "COALESCE(NULLIF(sd.note, ''), sd.rule_ref)"},
                                       sd.source, sd.created_by, ?, sd.id, sd.created_at
                                FROM step_detections sd
                                {"LEFT JOIN detection_rules dr ON dr.rule_id = sd.rule_ref AND dr.siem_id = sd.siem_id AND dr.space = sd.space" if has_rules else ""}
                                WHERE sd.created_at IS NOT NULL
                                  AND NOT EXISTS (SELECT 1 FROM technique_events e
                                                  WHERE e.source_ref = sd.id AND e.event = 'rule_mapped')
                                RETURNING 1
                            """, [cid]).fetchall())
                        if "blind_spots" in tables:
                            gaps_total += len(tconn.execute("""
                                INSERT INTO technique_events
                                    (event, step_id, system_id, reason, actor, client_id, source_ref, created_at)
                                SELECT CASE WHEN COALESCE(b.override_type, 'gap') = 'na' THEN 'na_added' ELSE 'gap_added' END,
                                       b.entity_id, b.system_id, b.reason, NULLIF(b.created_by, ''), ?, b.id, b.created_at
                                FROM blind_spots b
                                WHERE b.entity_type = 'tactic' AND b.created_at IS NOT NULL
                                  AND NOT EXISTS (SELECT 1 FROM technique_events e
                                                  WHERE e.source_ref = b.id AND e.event IN ('gap_added', 'na_added'))
                                RETURNING 1
                            """, [cid]).fetchall())
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 70: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 70)
            logger.info(
                "Migration 70: technique history started; reconstructed %d rule mapping(s) and "
                "%d known gap/N-A record(s) from their own timestamps.", mapped_total, gaps_total,
            )

        # ── Migration 71: a baseline on a system is that system's own copy ─────────────────────
        # Until now one baseline was shared by every system it was applied to, so a rule mapped
        # or a technique edited for one system changed all of them. From here a baseline with no
        # system_id is a template (techniques and descriptions only), and applying it makes the
        # system its own copy. Each existing (system, baseline) pair becomes a copy carrying what
        # that system showed: the rule mappings applied to it, its known gaps and N/A, and its
        # history. Templates then keep only their techniques (and Sigma suggestions), so
        # SIEM/manual mappings on a template no system used are not carried anywhere. Coverage
        # Quests are retired with the quests table. No rollback other than a copy of data/.
        if current_version < 71:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 71: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            copies_total = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 71: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        copies_total += self.split_system_baselines(tconn)
                        tconn.execute("DROP TABLE IF EXISTS quests")
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 71: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 71)
            logger.info(
                "Migration 71: %d system baseline(s) now have their own copy; templates keep "
                "techniques only; Coverage Quests removed.", copies_total,
            )

        # ── Migration 72: a known gap / N/A mark can be reviewed and edited ──────────────────
        # blind_spots recorded only who made a mark and when. Air-gapped sites have no mail to
        # chase a re-check, so the mark itself carries the date it should be looked at again
        # (review_by, NULL = no date set), and who last edited it in place. Additive only.
        if current_version < 72:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 72: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            migrated = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 72: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        if self.add_blind_spot_review_columns(tconn):
                            migrated += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 72: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 72)
            logger.info("Migration 72: known gap / N/A review and edit columns added in %d tenant DB(s).", migrated)

        # ── Migration 73: Sigma suggestions an analyst dismissed for a technique ─────────────
        # A technique's Sigma suggestions come from its template and from rules carrying its
        # ATT&CK tags. A dismissal is kept per technique (so per system), so an irrelevant rule
        # is not suggested again there. New table only; nothing existing changes.
        if current_version < 73:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 73: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            migrated = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 73: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        self.create_sigma_dismissals_table(tconn)
                        migrated += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 73: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 73)
            logger.info("Migration 73: Sigma suggestion dismissals table created in %d tenant DB(s).", migrated)

        # ── Migration 74: rule_links in tenant DBs created before 6.0.0, plus destination status ──
        # rule_links was only ever created for brand-new tenant DBs, so every tenant that existed
        # before 6.0.0 had no such table and Rule Health failed as soon as it held one rule. This
        # creates it, fills it from the promotions rule_migrations recorded (Migration 66 then
        # repoints stale siem_ids), and adds siem_space_status: whether each linked (siem_id,
        # space) answered the reachability check before the last sync. Additive only.
        if current_version < 74:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 74: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            migrated = backfilled = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 74: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        backfilled += self.create_rule_link_tables(tconn)
                        self.repair_rule_link_siem_ids(tconn)
                        migrated += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 74: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 74)
            logger.info(
                "Migration 74: rule_links and siem_space_status ensured in %d tenant DB(s); "
                "%d link(s) recovered from earlier promotions.", migrated, backfilled,
            )

        # ── Migration 75: a system's baselines keep no trace of the template they came from ──
        # Applying a template now copies only each technique's title, ATT&CK techniques and
        # description, with no link back. Existing copies are brought in line: the link to the
        # template is cleared, and the Sigma suggestions and required rule a technique carried
        # over from it are dropped (the technique window suggests Sigma rules from its ATT&CK
        # ids). Rule mappings, known gaps and history are untouched; templates are untouched.
        if current_version < 75:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 75: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            totals = [0, 0, 0]
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 75: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        for i, n in enumerate(self.detach_system_baselines(tconn)):
                            totals[i] += n
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 75: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 75)
            logger.info(
                "Migration 75: %d system baseline(s) unlinked from their template; %d carried-over "
                "Sigma suggestion(s) and %d required rule(s) removed from system techniques.", *totals,
            )

        # ── Migration 76: Risks and non-alerting coverage on a system's techniques ─────────────
        # Priority and category for each technique on a system, and step_coverage: the dashboards,
        # reports and logs recorded as watching it (each with a title, optional link and
        # rationale). Additive only: every existing technique starts with nothing set.
        if current_version < 76:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 76: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            migrated = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 76: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        self.add_step_risk_columns(tconn)
                        migrated += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 76: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 76)
            logger.info("Migration 76: technique risks and coverage entries added in %d tenant DB(s).", migrated)

        # ── Migration 77: relink rule mappings that recorded Kibana's saved-object id ──────────
        # Older mappings stored the rule's Kibana object id (raw_data.id) instead of its rule_id
        # and no destination, so the technique window could not find the rule: no name, score or
        # link, and "Needs relinking". Where exactly one detection_rules row carries that object
        # id, the mapping is pointed at that row (rule_id, siem_id, space). Ambiguous or deleted
        # ones are left as they are.
        if current_version < 77:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 77: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            relinked = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 77: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        relinked += self.relink_mappings_by_object_id(tconn)
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 77: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 77)
            logger.info("Migration 77: relinked %d rule mapping(s) recorded by Kibana object id.", relinked)

        # ── Migration 78: tls_insecure column (superseded by 79) ───────
        # Added a per-integration column that nothing ever read or wrote;
        # migration 79 replaces it with tls_verify.
        if current_version < 78:
            existing_tables = {r[0] for r in conn.execute("SHOW TABLES").fetchall()}
            for tbl in ("siem_inventory", "opencti_inventory", "gitlab_inventory",
                        "keycloak_inventory", "cti_connectors"):
                if tbl in existing_tables:
                    conn.execute(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS tls_insecure BOOLEAN DEFAULT false")
            self._set_schema_version(conn, 78)
            logger.info("Migration 78: added tls_insecure to siem_inventory, opencti_inventory, "
                        "gitlab_inventory, keycloak_inventory, cti_connectors.")

        # ── Migration 79: per-integration "Verify TLS certificate" ──────
        # Each SIEM, GitLab and Keycloak entry gets its own tls_verify
        # setting, off by default: TIDE is built to run standalone against
        # self-signed certificates (app.services.tls). CTI connectors keep
        # theirs in their config (verify_tls). The unused tls_insecure
        # column from migration 78 is dropped; it was never set.
        if current_version < 79:
            existing_tables = {r[0] for r in conn.execute("SHOW TABLES").fetchall()}
            for tbl in ("siem_inventory", "gitlab_inventory", "keycloak_inventory"):
                if tbl in existing_tables:
                    conn.execute(f"ALTER TABLE {tbl} ADD COLUMN IF NOT EXISTS tls_verify BOOLEAN DEFAULT false")
            for tbl in ("siem_inventory", "opencti_inventory", "gitlab_inventory",
                        "keycloak_inventory", "cti_connectors"):
                if tbl in existing_tables:
                    conn.execute(f"ALTER TABLE {tbl} DROP COLUMN IF EXISTS tls_insecure")
            self._set_schema_version(conn, 79)
            logger.info("Migration 79: added tls_verify (off) to siem_inventory, gitlab_inventory, "
                        "keycloak_inventory; dropped the unused tls_insecure column.")

        # ── Migration 80: page:diagnostics in every client's Role Templates ──
        # The Diagnostics page is for super admins (its routes require it), so no role is given
        # access here; the row is in the matrix so later roles can be. New clients copy an
        # existing client's permissions, so seeding every client now covers them too.
        if current_version < 80:
            role_ids = [r[0] for r in conn.execute(
                "SELECT id FROM roles WHERE name IN ('ADMIN', 'ANALYST', 'ENGINEER')").fetchall()]
            for (cid,) in conn.execute("SELECT id FROM clients").fetchall():
                for rid in role_ids:
                    conn.execute(
                        "INSERT INTO role_permissions (role_id, client_id, resource, can_read, can_write) "
                        "VALUES (?, ?, 'page:diagnostics', false, false) ON CONFLICT DO NOTHING",
                        [rid, cid],
                    )
            self._set_schema_version(conn, 80)
            logger.info("Migration 80: added page:diagnostics (no access) to every client's role templates.")

        # ── Migration 81: the per-client SUPPORT role ────────────────────
        # Held alongside a user's other roles on a client, it opens Diagnostics for that client
        # (and nothing else). Only super admins grant it: set_user_roles(grant_support=...).
        if current_version < 81:
            conn.execute(
                "INSERT INTO roles (name, description) VALUES (?, ?) ON CONFLICT DO NOTHING",
                [SUPPORT_ROLE, "Diagnostics for this client: checks, look-ups and allowed fixes. Granted by super admins."],
            )
            support_id = conn.execute("SELECT id FROM roles WHERE name = ?", [SUPPORT_ROLE]).fetchone()[0]
            for (cid,) in conn.execute("SELECT id FROM clients").fetchall():
                conn.execute(
                    "INSERT INTO role_permissions (role_id, client_id, resource, can_read, can_write) "
                    "VALUES (?, ?, 'page:diagnostics', true, true) ON CONFLICT DO NOTHING",
                    [support_id, cid],
                )
            self._set_schema_version(conn, 81)
            logger.info("Migration 81: added the SUPPORT role with Diagnostics access on every client.")

        # ── Migration 82: Diagnostics fixes ──────────────────────────────
        # Each client's own "Allow diagnostic fixes" switch (off; only a super admin turns it on),
        # and a record of every fix: who, when, what changed, the backup taken first, and the rows
        # needed to undo it (app.services.diagnostic_fixes).
        if current_version < 82:
            conn.execute("ALTER TABLE clients ADD COLUMN IF NOT EXISTS diagnostic_fixes BOOLEAN DEFAULT false")
            conn.execute(self.DIAGNOSTIC_RUNS_DDL)
            self._set_schema_version(conn, 82)
            logger.info("Migration 82: added clients.diagnostic_fixes (off) and the diagnostic_runs table.")

        # ── Migration 83: sync runs that outlive the process ─────────────
        # sync_history (migration 42) becomes the record of every rule and CTI sync, written when
        # one starts and when it ends (app.services.sync_runs): which client, what it covered
        # (scope_json: destination, connector, mapping re-check), manual or scheduled, who started
        # it, when it finished, and which run it retried. Live states: running, success, partial,
        # failed, interrupted (still running when TIDE restarted). Existing rows keep their values.
        if current_version < 83:
            conn.execute("CREATE TABLE IF NOT EXISTS sync_history (id VARCHAR PRIMARY KEY, sync_kind VARCHAR NOT NULL, "
                         "status VARCHAR NOT NULL, started_at TIMESTAMP NOT NULL DEFAULT now(), duration_ms INTEGER, "
                         "total_count INTEGER, detail_json VARCHAR, error VARCHAR)")
            for col, typ in (("client_id", "VARCHAR"), ("trigger", "VARCHAR"), ("actor", "VARCHAR"),
                             ("label", "VARCHAR"), ("scope_json", "VARCHAR"), ("finished_at", "TIMESTAMP"),
                             ("retry_of", "VARCHAR")):
                conn.execute(f"ALTER TABLE sync_history ADD COLUMN IF NOT EXISTS {col} {typ}")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sync_history_client_started ON sync_history (client_id, started_at)")
            self._set_schema_version(conn, 83)
            logger.info("Migration 83: sync_history records each sync's client, scope, trigger, finish and retry.")

        # ── Migration 84: ending a user's sessions ───────────────────────
        # Local sessions are signed, self-contained tokens (24 h). users.sessions_valid_after (UTC)
        # ends every one issued before it: set by signing out, changing or resetting the password,
        # and deactivation (DatabaseService.end_user_sessions, AuthService.get_user_from_session).
        if current_version < 84:
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS sessions_valid_after TIMESTAMP")
            self._set_schema_version(conn, 84)
            logger.info("Migration 84: added users.sessions_valid_after.")

        # ── Migration 85: drop sync_history's secondary indexes ──────────
        # Rows written under migration 42's (sync_kind, started_at DESC) index, before migration 83
        # added columns, could not be deleted afterwards: the 90-day prune in sync_runs.finish failed
        # with DuckDB's FATAL "Failed to delete all rows from index", which invalidates the whole
        # shared database (sessions included) at the end of every sync. The table holds 90 days of
        # syncs, so the indexes bought nothing; only the primary key stays.
        if current_version < 85:
            for name in ("idx_sync_history_kind_started", "idx_sync_history_client_started"):
                conn.execute(f"DROP INDEX IF EXISTS {name}")
            self._set_schema_version(conn, 85)
            logger.info("Migration 85: dropped sync_history's secondary indexes.")

        # ── Migration 86: profile name and picture; the Documentation page ──
        # display_name is the name a user chooses for themselves (full_name is refreshed from SSO at
        # each sign-in, so it can't hold a choice). avatar holds their picture (PNG, JPEG, WebP or
        # GIF, checked by its bytes); avatar_updated_at versions its URL. page:documentation guards
        # Settings & Administration -> Documentation: readable by every built-in role.
        if current_version < 86:
            for col, typ in (("display_name", "VARCHAR"), ("avatar", "BLOB"), ("avatar_type", "VARCHAR"),
                             ("avatar_updated_at", "TIMESTAMP")):
                conn.execute(f"ALTER TABLE users ADD COLUMN IF NOT EXISTS {col} {typ}")
            role_ids = [r[0] for r in conn.execute(
                "SELECT id FROM roles WHERE name IN ('ADMIN', 'ANALYST', 'ENGINEER')").fetchall()]
            for (cid,) in conn.execute("SELECT id FROM clients").fetchall():
                for rid in role_ids:
                    conn.execute(
                        "INSERT INTO role_permissions (role_id, client_id, resource, can_read, can_write) "
                        "VALUES (?, ?, 'page:documentation', true, false) ON CONFLICT DO NOTHING",
                        [rid, cid],
                    )
            self._set_schema_version(conn, 86)
            logger.info("Migration 86: added users.display_name and avatar; page:documentation readable by every role.")

        # ── Migration 87: the Elastic Rules page ──
        if current_version < 87:
            self.seed_elastic_page_permissions(conn)
            self._set_schema_version(conn, 87)
            logger.info("Migration 87: page:elastic seeded from page:sigma for every client.")

        # ── Migration 88: where each rule came from (rule_origins, app/services/rule_origins.py) ──
        # The table only; rules already synced are matched to their Elastic or Sigma rule at the
        # next sync or Rule Health load (that needs the reference DB, which a migration connection
        # does not attach). Additive only.
        if current_version < 88:
            from app.services import rule_origins
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 88: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            migrated = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 88: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        rule_origins.ensure(tconn)
                        migrated += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 88: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 88)
            logger.info("Migration 88: rule_origins ensured in %d tenant DB(s).", migrated)

        # ── Migration 89: the Hunting page ──
        if current_version < 89:
            self.seed_page_permissions(conn, "page:hunting", "page:elastic")
            self._set_schema_version(conn, 89)
            logger.info("Migration 89: page:hunting seeded from page:elastic for every client.")

        # ── Migration 90: coverage snapshots retired ──
        # Snapshots were totals captured by a button removed in 6.0.0; a technique's history
        # (technique_events, migration 70) is the record, and the Dashboard works past figures out
        # from it. Destructive: stored snapshots are deleted (no rollback other than a copy of data/).
        if current_version < 90:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 90: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            dropped = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 90: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        tconn.execute("DROP TABLE IF EXISTS system_baseline_snapshots")
                        dropped += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 90: failed on {fname} ({cname}): {exc}")
            conn.execute("DROP TABLE IF EXISTS system_baseline_snapshots")
            self._set_schema_version(conn, 90)
            logger.info("Migration 90: coverage snapshots removed from %d tenant DB(s).", dropped)

        # ── Migration 91: technique history keeps what was removed ──
        # From here removing a technique or a baseline keeps its history and records the removal,
        # and each event names the system baseline its technique belongs to, so a past figure can
        # count a technique for the days it existed (a deleted system's history still goes). Adds technique_events.baseline_id,
        # fills it for existing events from their technique's baseline, and reconstructs when each
        # system's current baselines were applied from system_baselines.applied_at. Additive only.
        if current_version < 91:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 91: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            applied_total = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 91: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        applied_total += self.add_event_baselines(tconn, cid)
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 91: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 91)
            logger.info("Migration 91: technique history keeps removals; %d applied baseline(s) dated "
                        "from their own records.", applied_total)

        # ── Migration 92: the CTI engine removed (6.3.0) ──
        # The CTI pages, the CTI database each client had (cti_<slug>_<id8>.duckdb, named as the
        # removed app.services.cti_database named it), the TAXII feeds and CTI egress are gone;
        # OpenCTI connectors stay as Threat Landscape's link. Destructive: each client's CTI database
        # is deleted, with the connectors of the removed vendors, the TAXII cursors and the CTI page
        # permissions (no rollback other than a backup made before upgrading). A file that is a
        # client's own database is never deleted, whatever its name.
        if current_version < 92:
            data_dir = os.path.dirname(self.db_path)
            clients = conn.execute("SELECT id, slug, db_filename FROM clients").fetchall()
            tenant_files = {fname for _cid, _slug, fname in clients if fname}
            deleted = 0
            for cid, slug, _fname in clients:
                safe = re.sub(r"[^a-z0-9_-]+", "_", (slug or "").lower()).strip("_-") or "client"
                name = f"cti_{safe}_{cid[:8]}.duckdb"
                if name in tenant_files:
                    continue
                for path in (os.path.join(data_dir, name), os.path.join(data_dir, name + ".wal")):
                    if not os.path.exists(path):
                        continue
                    try:
                        os.remove(path)
                        deleted += path.endswith(".duckdb")
                    except OSError as exc:
                        logger.error(f"Migration 92: could not delete {path}: {exc}")
            vendors = conn.execute(
                "SELECT COUNT(*) FROM cti_connectors WHERE vendor <> 'opencti_taxii'").fetchone()[0]
            conn.execute("DELETE FROM cti_connector_clients WHERE connector_id IN "
                         "(SELECT id FROM cti_connectors WHERE vendor <> 'opencti_taxii')")
            conn.execute("DELETE FROM cti_connectors WHERE vendor <> 'opencti_taxii'")
            conn.execute("DROP TABLE IF EXISTS cti_taxii_cursors")
            conn.execute("DELETE FROM role_permissions WHERE resource IN "
                         "('page:cti', 'page:cti_indicators', 'page:cti_actors', 'page:cti_reports')")
            self._set_schema_version(conn, 92)
            logger.info("Migration 92: CTI engine removed: %d CTI database(s) and %d connector(s) of "
                        "removed vendors deleted.", deleted, vendors)

        # ── Migration 93: the Keycloak integration is TIDE's sign-in (6.3.0) ──
        # What .env held for sign-in, so the Keycloak integration can replace it: the address TIDE
        # itself calls, the password-grant client, and which row sign-in uses (app.services.
        # keycloak_config; the first start with Keycloak in .env fills it from there). Additive only.
        if current_version < 93:
            for column, kind in (("internal_url", "VARCHAR"), ("pg_client_id", "VARCHAR"),
                                 ("pg_client_secret_enc", "VARCHAR"),
                                 ("used_for_signin", "BOOLEAN DEFAULT false")):
                conn.execute(f"ALTER TABLE keycloak_inventory ADD COLUMN IF NOT EXISTS {column} {kind}")
            self._set_schema_version(conn, 93)
            logger.info("Migration 93: keycloak_inventory can hold TIDE's sign-in Keycloak.")

        # ── Migration 94: a client's GitLab projects (6.3.1) ──
        # Each row is one project of one GitLab instance that a client uses: for rule backup (one per
        # client) or for issues (any number), with that project's own access token (sealed like every
        # credential) and what the last Test found (app.services.gitlab.check). client_gitlab_map
        # keeps saying which instances a client uses. Additive only.
        if current_version < 94:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_gitlab_projects (
                    id VARCHAR PRIMARY KEY DEFAULT (gen_random_uuid()::VARCHAR),
                    client_id VARCHAR NOT NULL,
                    gitlab_id VARCHAR NOT NULL,
                    purpose VARCHAR NOT NULL,
                    project VARCHAR NOT NULL,
                    name VARCHAR,
                    branch VARCHAR,
                    folder VARCHAR,
                    token_enc VARCHAR,
                    project_id BIGINT,
                    project_url VARCHAR,
                    token_expires_at DATE,
                    last_status VARCHAR,
                    last_message VARCHAR,
                    last_checked_at TIMESTAMP,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_client_gitlab_projects_client "
                         "ON client_gitlab_projects(client_id)")
            self._set_schema_version(conn, 94)
            logger.info("Migration 94: created client_gitlab_projects.")

        # ── Migration 95: a GitLab integration holds no token (6.3.1) ──
        # Its token was only ever used by its Test connection; every token TIDE uses now belongs to a
        # project a client links (migration 94). A token saved on an integration is removed rather
        # than kept unused. Nothing to roll back to: no feature read it.
        if current_version < 95:
            cleared = conn.execute("UPDATE gitlab_inventory SET token_enc = NULL "
                                   "WHERE COALESCE(token_enc, '') <> '' RETURNING id").fetchall()
            self._set_schema_version(conn, 95)
            logger.info("Migration 95: removed %d unused token(s) from GitLab integrations.", len(cleared))

        # ── Migration 96: one GitLab project for both uses; choosing what is backed up (6.3.1) ──
        # purpose may now hold both uses, comma-separated ("backup,issues": app.services.gitlab.uses).
        # backup_paused stops the backup project's backups without unlinking it; backup_skip lists the
        # destinations it doesn't back up (JSON [[siem_id, space], ...]), so a destination linked
        # later is backed up. Migration 94's index on client_id goes first: DuckDB can fail to delete
        # rows written under a secondary index before a column was added (migration 85), and a client
        # has a handful of projects. Additive only.
        if current_version < 96:
            conn.execute("DROP INDEX IF EXISTS idx_client_gitlab_projects_client")
            conn.execute("ALTER TABLE client_gitlab_projects ADD COLUMN IF NOT EXISTS backup_paused BOOLEAN DEFAULT false")
            conn.execute("ALTER TABLE client_gitlab_projects ADD COLUMN IF NOT EXISTS backup_skip VARCHAR")
            self._set_schema_version(conn, 96)
            logger.info("Migration 96: client_gitlab_projects can pause backups and skip destinations.")

        # ── Migration 97: a baseline technique remembers the library rule it was made from (6.3.4) ──
        # Create baseline on the Sigma and Elastic pages makes one technique per rule; source_library
        # ("sigma" / "elastic") and source_rule_id (that rule's upstream id) say which, so the rule
        # can be found again. Per tenant DB, as migration 76. Additive only: existing techniques
        # have none.
        if current_version < 97:
            try:
                rows = conn.execute(
                    "SELECT id, name, db_filename FROM clients WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.warning(f"Migration 97: could not list tenant DBs: {exc}")
                rows = []
            data_dir = os.path.dirname(self.db_path)
            migrated = 0
            for cid, cname, fname in rows:
                tdb_path = os.path.join(data_dir, fname)
                if not os.path.exists(tdb_path):
                    logger.warning(f"Migration 97: tenant DB missing for client {cname} ({cid[:8]}) — skipping")
                    continue
                try:
                    tconn = duckdb.connect(tdb_path)
                    try:
                        self.add_step_source_columns(tconn)
                        migrated += 1
                    finally:
                        tconn.close()
                except Exception as exc:
                    logger.error(f"Migration 97: failed on {fname} ({cname}): {exc}")
            self._set_schema_version(conn, 97)
            logger.info("Migration 97: baseline techniques can record their library rule in %d tenant DB(s).", migrated)

        # ── Migration 98: the newest event in each index pattern (6.4.0, #71) ──
        # Per SIEM, as siem_field_catalogue: the newest event of each index pattern by each timestamp
        # field rules search it by, read at each sync (app.services.data_freshness), so Rule Monitoring
        # can say a data source has gone quiet. clients.data_window_hours: how often the client expects
        # new data (NULL: every 24 hours). Additive only.
        if current_version < 98:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS siem_data_freshness (
                    siem_id VARCHAR NOT NULL,
                    pattern VARCHAR NOT NULL,
                    field VARCHAR NOT NULL,
                    status VARCHAR NOT NULL,
                    newest_at TIMESTAMP,
                    checked_at TIMESTAMP,
                    last_error VARCHAR,
                    PRIMARY KEY (siem_id, pattern, field)
                )
            """)
            conn.execute("ALTER TABLE clients ADD COLUMN IF NOT EXISTS data_window_hours INTEGER")
            self._set_schema_version(conn, 98)
            logger.info("Migration 98: added the newest event per index pattern and the client's data window.")

        # ── Migration 99: whether recent events fill the fields rules match on (6.4.0, #72) ──
        # Per SIEM, as siem_data_freshness: for each index pattern, timestamp field and field enabled
        # rules match on there, whether an event of the last 7 days has a value in it
        # (app.services.data_freshness.FieldData), so Rule Monitoring can say a mapped field is never
        # filled. Additive only.
        if current_version < 99:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS siem_field_data (
                    siem_id VARCHAR NOT NULL,
                    pattern VARCHAR NOT NULL,
                    ts_field VARCHAR NOT NULL,
                    field VARCHAR NOT NULL,
                    status VARCHAR NOT NULL,
                    checked_at TIMESTAMP,
                    last_error VARCHAR,
                    PRIMARY KEY (siem_id, pattern, ts_field, field)
                )
            """)
            self._set_schema_version(conn, 99)
            logger.info("Migration 99: added whether recent events fill the fields rules match on.")

        # ── Migration 100: how late events reach each index pattern (6.4.0, #73) ──
        # Per SIEM, as siem_data_freshness: the 95th percentile of event.ingested minus @timestamp over
        # the last hour's arrivals, and how many events it was measured on, for each index pattern
        # enabled rules search by @timestamp (app.services.data_freshness.IngestDelay), so Rule
        # Monitoring can say events arrive later than a rule looks back. Additive only.
        if current_version < 100:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS siem_ingest_delay (
                    siem_id VARCHAR NOT NULL,
                    pattern VARCHAR NOT NULL,
                    status VARCHAR NOT NULL,
                    p95_ms BIGINT,
                    sample INTEGER,
                    checked_at TIMESTAMP,
                    last_error VARCHAR,
                    PRIMARY KEY (siem_id, pattern)
                )
            """)
            self._set_schema_version(conn, 100)
            logger.info("Migration 100: added how late events reach each index pattern.")

        # ── Migration 101: the client's thresholds for noisy and silent rules (6.4.0, #68, #69) ──
        # NULL: TIDE's default (app.services.rule_alerts.DEFAULTS). Additive only.
        if current_version < 101:
            for column in ("noisy_per_day", "noisy_share_pct", "silent_enabled_days", "silent_days"):
                conn.execute(f"ALTER TABLE clients ADD COLUMN IF NOT EXISTS {column} INTEGER")
            self._set_schema_version(conn, 101)
            logger.info("Migration 101: clients can set when a rule is noisy or silent.")

        # ── Migration 102: upstream and validation drift settings (6.4.0, #77) ──
        # upstream_pending_days: NULL is TIDE's default (30). validation_stale: 1 lists rules whose
        # validation has expired or that changed since; NULL / 0 off (the default). Additive only.
        if current_version < 102:
            for column in ("upstream_pending_days", "validation_stale"):
                conn.execute(f"ALTER TABLE clients ADD COLUMN IF NOT EXISTS {column} INTEGER")
            self._set_schema_version(conn, 102)
            logger.info("Migration 102: clients can set upstream and validation drift.")

        # ── Migration 103: how many exception items are too many (6.4.0, #75) ──
        # NULL: TIDE's default (10). The items themselves live in each tenant DB
        # (rule_exceptions.ITEMS_DDL), made at the first sync that reads them. Additive only.
        if current_version < 103:
            conn.execute("ALTER TABLE clients ADD COLUMN IF NOT EXISTS exceptions_many INTEGER")
            self._set_schema_version(conn, 103)
            logger.info("Migration 103: clients can set when a rule has too many exceptions.")

        # ── Migration 104: what the Content-Security-Policy would block (6.5.0, #89 R3) ──
        # One row per distinct violation browsers report (app.services.csp). Additive only.
        if current_version < 104:
            from app.services.csp import DDL as _CSP_DDL
            conn.execute(_CSP_DDL)
            self._set_schema_version(conn, 104)
            logger.info("Migration 104: TIDE keeps what its Content-Security-Policy would block.")

        # ── Migration 105: Elastic's validator stops saves only when the client says so (6.5.0, #7) ──
        # elastic_blocks: 1 stops a save or deploy whose query Elastic's validator refuses; NULL / 0 only
        # warns (the default, the owner's choice). Additive only.
        if current_version < 105:
            conn.execute("ALTER TABLE clients ADD COLUMN IF NOT EXISTS elastic_blocks INTEGER")
            self._set_schema_version(conn, 105)
            logger.info("Migration 105: clients can stop saves Elastic's validator refuses.")

        # ── Migration 106: a Wazuh destination can hold every Wazuh rule ──
        # all_rules: true holds every rule of the destination's Wazuh manager; NULL / false only those
        # carrying an ATT&CK id and the custom ones (app.services.wazuh_sync). Additive only.
        if current_version < 106:
            conn.execute("ALTER TABLE client_siem_map ADD COLUMN IF NOT EXISTS all_rules BOOLEAN")
            self._set_schema_version(conn, 106)
            logger.info("Migration 106: a Wazuh destination can hold every Wazuh rule.")

        # ── Migration 107: Wazuh agents as devices, in every tenant DB ──
        # The agent, vulnerability and alert tables are created (app.services.wazuh_assets.DDL). New tenant DBs get them from _create_tenant_schema;
        # this gives them to the tenants that exist. Additive only.
        if current_version < 107:
            self._ensure_wazuh_tables_in_tenants(conn, 107)
            self._set_schema_version(conn, 107)

        # ── Migration 108: Wazuh agents' reads and SCA history, in every tenant DB ──
        # Each destination's agents and how its last read went (Rule Monitoring's Wazuh agents disconnected and
        # Wazuh read incomplete), and each policy's score history (the Dashboard's Hardening card). Additive only.
        if current_version < 108:
            self._ensure_wazuh_tables_in_tenants(conn, 108)
            self._set_schema_version(conn, 108)

        # ── Migration 109: a system's platforms, in every tenant DB ──
        # The ATT&CK platforms a person adds to a system in Edit system (SaaS, IaaS, an identity provider:
        # what no device shows), for How to detect and the system's Log sources. NULL: none added. Additive only.
        if current_version < 109:
            self._in_every_tenant(conn, 109, self.add_system_platforms_column, "systems can have platforms")
            self._set_schema_version(conn, 109)

        # ── Migration 110: the Detection Backlog page ──
        # It shows the systems' baseline techniques, so each role starts with what it has on Systems.
        if current_version < 110:
            self.seed_page_permissions(conn, "page:detection_backlog", "page:systems")
            self._set_schema_version(conn, 110)
            logger.info("Migration 110: page:detection_backlog seeded from page:systems for every client.")

        # ── Migration 111: Rule Tuning ──
        # Recording what a rule's alerts turned out to be and marking it for tuning. Every role that can
        # read Rule Health starts able to do both (decided 2026-11-17).
        if current_version < 111:
            self.seed_page_permissions(conn, "page:rule_tuning", "page:rules", all_write=True)
            self._set_schema_version(conn, 111)
            logger.info("Migration 111: page:rule_tuning seeded from page:rules, read and write, for every client.")

        # ── Migration 112: Alerts left open, a Rule Monitoring setting ──
        # NULL is TIDE's default (on); 0 turns it off for the client (rule_alerts.ON_BY_DEFAULT). Additive only.
        if current_version < 112:
            conn.execute("ALTER TABLE clients ADD COLUMN IF NOT EXISTS alerts_unreviewed INTEGER")
            self._set_schema_version(conn, 112)
            logger.info("Migration 112: clients can turn Alerts left open off.")

        # ── Migration 113: Outcomes from Kibana (rule tuning) ──
        # The outcome findings' window, judged alerts needed and shares (NULL: rule_alerts.DEFAULTS), and the
        # client's mappings of Kibana's values onto outcomes (JSON, rule_outcomes.parse). Additive only.
        if current_version < 113:
            for column in ("outcome_days", "outcome_min", "fp_share_pct", "bad_data_share_pct", "expected_share_pct",
                           "duplicate_share_pct"):
                conn.execute(f"ALTER TABLE clients ADD COLUMN IF NOT EXISTS {column} INTEGER")
            conn.execute("ALTER TABLE clients ADD COLUMN IF NOT EXISTS outcome_mapping VARCHAR")
            self._set_schema_version(conn, 113)
            logger.info("Migration 113: clients can set outcome thresholds and map Kibana's outcome values.")

        # ── Migration 114: Simulations (#118) ──
        # SIM_ADMIN, a fourth main role granted by super admins only (decided 2026-11-22), runs the
        # client's simulations: page:simulations, read and write. Elsewhere it starts able to read what
        # ENGINEER reads, and write nothing. On page:simulations ADMIN reads and writes too; ANALYST and
        # ENGINEER have no access. page:simulation, the players' page, is open to every role: a player
        # sees only the simulations a Sim Admin chose them for. Additive only.
        if current_version < 114:
            conn.execute(
                "INSERT INTO roles (name, description) VALUES (?, ?) ON CONFLICT DO NOTHING",
                [SIM_ADMIN_ROLE, "Runs the client's simulations. Granted by super admins."],
            )
            sim_admin = conn.execute("SELECT id FROM roles WHERE name = ?", [SIM_ADMIN_ROLE]).fetchone()[0]
            conn.execute(
                "INSERT INTO role_permissions (role_id, client_id, resource, can_read, can_write) "
                "SELECT ?, rp.client_id, rp.resource, rp.can_read, false FROM role_permissions rp "
                "JOIN roles r ON r.id = rp.role_id WHERE r.name = 'ENGINEER' AND rp.client_id IS NOT NULL "
                "ON CONFLICT DO NOTHING", [sim_admin])
            roles = dict(conn.execute(
                "SELECT name, id FROM roles WHERE name IN ('ADMIN', 'ANALYST', 'ENGINEER', ?)", [SIM_ADMIN_ROLE]).fetchall())
            access = {"page:simulations": {"ADMIN": True, "ANALYST": False, "ENGINEER": False, SIM_ADMIN_ROLE: True},
                      "page:simulation": {"ADMIN": True, "ANALYST": True, "ENGINEER": True, SIM_ADMIN_ROLE: True}}
            for (cid,) in conn.execute("SELECT id FROM clients").fetchall():
                for resource, by_role in access.items():
                    for name, allowed in by_role.items():
                        if name in roles:
                            conn.execute(
                                "INSERT INTO role_permissions (role_id, client_id, resource, can_read, can_write) "
                                "VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                                [roles[name], cid, resource, allowed, allowed])
            self._set_schema_version(conn, 114)
            logger.info("Migration 114: the SIM_ADMIN role, page:simulations and page:simulation for every client.")

        # ── Migration 115: error codes kept with sync results (7.1.1, #117) ──
        # sync_history.error_code: why a sync failed or missed a destination, as a code (S503, …), for
        # Diagnostics → Sync activity. siem_space_status.error_code, in every tenant DB: why a destination
        # wasn't reached at the last sync. NULL before this release, and for a run that didn't fail.
        # Additive only.
        if current_version < 115:
            conn.execute("ALTER TABLE sync_history ADD COLUMN IF NOT EXISTS error_code VARCHAR")
            self._in_every_tenant(conn, 115, self.ensure_siem_space_status, "siem_space_status.error_code ensured")
            self._set_schema_version(conn, 115)
            logger.info("Migration 115: sync results keep their error code.")

        # ── Migration 116: a hunt as coverage (7.1.3, #130) ──
        # step_coverage, in every tenant DB: a hunt beside the dashboards, reports and logs on a system's
        # technique, as the library hunt it is or the client's own ES|QL query, with its last run (when,
        # how many hits, where). Empty for every existing row. Additive only.
        if current_version < 116:
            self._in_every_tenant(conn, 116, self.add_step_hunt_columns, "step_coverage hunt columns ensured")
            self._set_schema_version(conn, 116)
            logger.info("Migration 116: a technique's coverage can be a hunt.")

        # ── Migration 117: a destination's colour from its Kibana space (7.1.5, #132) ──
        # client_siem_map (shared catalog; each client DB's copy follows by SELECT *): whether the
        # destination takes its colour from its space in Kibana, read when it is saved and at each
        # sync, rather than the one chosen in TIDE. Off for every existing row. Additive only.
        if current_version < 117:
            conn.execute("ALTER TABLE client_siem_map ADD COLUMN IF NOT EXISTS color_from_kibana BOOLEAN DEFAULT false")
            self._set_schema_version(conn, 117)
            logger.info("Migration 117: a destination can take its colour from Kibana.")

        # ── Migration 118: Role Templates by permission group (7.1.5, #133) ──
        # role_access replaces role_permissions' page-by-page Read and Write boxes: one access (none,
        # read, write) per client, role (ENGINEER, ANALYST, SIM_ADMIN) and group (permissions.GROUPS).
        # Each existing client keeps what it had: a group takes the lowest access its pages had, a page
        # with no row left out; where they differed, role_access_upgrade says so for Diagnostics.
        # role_access_defaults is what new clients start with. role_permissions is kept, renamed
        # role_permissions_legacy, and nothing reads it.
        if current_version < 118:
            self.migrate_role_access(conn)
            self._set_schema_version(conn, 118)
            logger.info("Migration 118: Role Templates by permission group.")

        # ── Migration 119: Keycloak's Role mapping (7.1.5, #133) ──
        # keycloak_role_mappings: a Keycloak group (or realm role) gives a starting role (ADMIN, ENGINEER
        # or ANALYST); keycloak_mapping_clients: the clients, if any, it puts a new account on with it.
        # keycloak_seen_names: the groups and realm roles sign-ins carried, offered when a mapping is
        # added. keycloak_user_defaults: the starting role each user's groups give, ticked when an admin
        # adds them to a client. All start empty, so nothing changes until a mapping is added.
        if current_version < 119:
            self.ensure_keycloak_mapping_tables(conn)
            self._set_schema_version(conn, 119)
            logger.info("Migration 119: Keycloak's Role mapping.")

        # ── Migration 120: a mapping's clients are optional (7.1.5, #133) ──
        # Before 7.1.5 shipped, a mapping was one row per client (keycloak_role_mappings.client_id) and set
        # roles at every sign-in. Such rows become one mapping per group and role, with its clients.
        if current_version < 120:
            self.reshape_keycloak_mappings(conn)
            self._set_schema_version(conn, 120)
            logger.info("Migration 120: Keycloak's Role mapping by group, its clients optional.")

        logger.info(f"Migrations complete. Schema v{SCHEMA_VERSION}")

    @staticmethod
    def ensure_keycloak_mapping_tables(conn) -> None:
        """Migrations 119 and 120 (shared DB). Idempotent."""
        conn.execute("""
            CREATE TABLE IF NOT EXISTS keycloak_role_mappings (
                id VARCHAR PRIMARY KEY DEFAULT (gen_random_uuid()::VARCHAR), kc_name VARCHAR NOT NULL,
                role_id VARCHAR NOT NULL, created_at TIMESTAMP DEFAULT now(), created_by VARCHAR)""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS keycloak_mapping_clients (
                mapping_id VARCHAR NOT NULL, client_id VARCHAR NOT NULL, PRIMARY KEY (mapping_id, client_id))""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS keycloak_seen_names (
                name VARCHAR NOT NULL, kind VARCHAR NOT NULL, last_seen TIMESTAMP DEFAULT now(),
                PRIMARY KEY (name, kind))""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS keycloak_user_defaults (
                user_id VARCHAR PRIMARY KEY, roles VARCHAR, updated_at TIMESTAMP DEFAULT now())""")

    @classmethod
    def reshape_keycloak_mappings(cls, conn) -> None:
        """Migration 120: mappings kept one row per client (before 7.1.5 shipped) become one per group and
        role, with its clients."""
        cols = {r[0] for r in conn.execute(
            "SELECT column_name FROM duckdb_columns() WHERE table_name = 'keycloak_role_mappings'").fetchall()}
        if "client_id" in cols:
            rows = conn.execute("SELECT kc_name, role_id, client_id, min(created_at), min(created_by) "
                                "FROM keycloak_role_mappings GROUP BY ALL ORDER BY 1").fetchall()
            conn.execute("DROP TABLE keycloak_role_mappings")
            cls.ensure_keycloak_mapping_tables(conn)
            ids = {}
            for kc_name, role_id, client_id, at, by in rows:
                key = (kc_name.lower(), role_id)
                if key not in ids:
                    ids[key] = conn.execute(
                        "INSERT INTO keycloak_role_mappings (kc_name, role_id, created_at, created_by) "
                        "VALUES (?, ?, ?, ?) RETURNING id", [kc_name, role_id, at, by]).fetchone()[0]
                conn.execute("INSERT INTO keycloak_mapping_clients VALUES (?, ?) ON CONFLICT DO NOTHING",
                             [ids[key], client_id])
        cls.ensure_keycloak_mapping_tables(conn)

    @staticmethod
    def migrate_role_access(conn) -> None:
        """Migration 118 (shared DB): role_permissions' per-page rows as role_access, by group."""
        from app.services import permissions
        conn.execute("""
            CREATE TABLE IF NOT EXISTS role_access (
                client_id VARCHAR NOT NULL, role_id VARCHAR NOT NULL, perm_group VARCHAR NOT NULL,
                access VARCHAR NOT NULL DEFAULT 'none', PRIMARY KEY (client_id, role_id, perm_group))""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS role_access_defaults (
                role_id VARCHAR NOT NULL, perm_group VARCHAR NOT NULL, access VARCHAR NOT NULL DEFAULT 'none',
                PRIMARY KEY (role_id, perm_group))""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS role_access_upgrade (
                client_id VARCHAR NOT NULL, role_id VARCHAR NOT NULL, perm_group VARCHAR NOT NULL,
                pages_before VARCHAR, access_after VARCHAR, created_at TIMESTAMP DEFAULT now(),
                PRIMARY KEY (client_id, role_id, perm_group))""")
        # The roles' hover tips in Users said ENGINEER was read-only, which no client's grid said.
        for name, about in (("ADMIN", "Full access on the client: its users, settings and every page."),
                            ("ENGINEER", "Detection engineering. What it can do on a client is in that client's Role Templates."),
                            ("ANALYST", "Analysis and rule tuning. What it can do on a client is in that client's Role Templates.")):
            conn.execute("UPDATE roles SET description = ? WHERE name = ?", [about, name])
        roles = {name: rid for name, rid in conn.execute("SELECT name, id FROM roles").fetchall()
                 if name in permissions.EDITABLE_ROLES}
        for name, rid in roles.items():
            for group, access in permissions.DEFAULTS[name].items():
                conn.execute("INSERT INTO role_access_defaults (role_id, perm_group, access) VALUES (?, ?, ?) "
                             "ON CONFLICT DO NOTHING", [rid, group, access])
        tables = {r[0] for r in conn.execute("SHOW TABLES").fetchall()}
        old = "role_permissions" in tables
        for (cid,) in conn.execute("SELECT id FROM clients").fetchall():
            for name, rid in roles.items():
                rows = conn.execute("SELECT resource, can_read, can_write FROM role_permissions "
                                    "WHERE client_id = ? AND role_id = ?", [cid, rid]).fetchall() if old else []
                had = permissions.from_pages(rows)
                for group in permissions.GROUP_BY_KEY:
                    access, differed, pages = had.get(group) or (permissions.DEFAULTS[name][group], False, "")
                    conn.execute("INSERT INTO role_access (client_id, role_id, perm_group, access) VALUES (?, ?, ?, ?) "
                                 "ON CONFLICT DO NOTHING", [cid, rid, group, access])
                    if differed:
                        conn.execute("INSERT INTO role_access_upgrade (client_id, role_id, perm_group, pages_before, access_after) "
                                     "VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", [cid, rid, group, pages, access])
        if old and "role_permissions_legacy" not in tables:
            conn.execute("ALTER TABLE role_permissions RENAME TO role_permissions_legacy")

    @staticmethod
    def seed_page_permissions(conn, resource: str, like: str, all_write: bool = False) -> None:
        """A new page's resource for every client (shared DB). Idempotent. Each role starts with what
        it has on ``like`` on that client; a built-in role with no entry there gets the defaults:
        read for all, write for ADMIN and ANALYST. With ``all_write``, every role that can read it may
        write it too, ENGINEER included."""
        conn.execute(
            "INSERT INTO role_permissions (role_id, client_id, resource, can_read, can_write) "
            f"SELECT role_id, client_id, ?, can_read, {'can_read' if all_write else 'can_write'} FROM role_permissions "
            "WHERE resource = ? AND client_id IS NOT NULL ON CONFLICT DO NOTHING", [resource, like]
        )
        writes = {"ADMIN": True, "ANALYST": True, "ENGINEER": all_write}
        roles = conn.execute(
            "SELECT id, name FROM roles WHERE name IN ('ADMIN', 'ANALYST', 'ENGINEER')").fetchall()
        for (cid,) in conn.execute("SELECT id FROM clients").fetchall():
            for rid, name in roles:
                conn.execute(
                    "INSERT INTO role_permissions (role_id, client_id, resource, can_read, can_write) "
                    "VALUES (?, ?, ?, true, ?) ON CONFLICT DO NOTHING",
                    [rid, cid, resource, writes[name]],
                )

    @classmethod
    def seed_elastic_page_permissions(cls, conn) -> None:
        """Migration 87: page:elastic as each role has page:sigma (the two rule libraries)."""
        cls.seed_page_permissions(conn, "page:elastic", "page:sigma")

    @staticmethod
    def relink_mappings_by_object_id(tconn) -> int:
        """Migration 77 for one tenant DB. Idempotent (a relinked mapping has a destination)."""
        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
        if not {"step_detections", "detection_rules"} <= tables:
            return 0
        from app.services.rule_facts import object_id_sql, ready
        ready(tconn)
        matches = tconn.execute(f"""
            SELECT sd.id, MIN(d.rule_id), MIN(d.siem_id), MIN(d.space)
            FROM step_detections sd
            JOIN detection_rules d ON {object_id_sql('d')} = sd.rule_ref
            WHERE sd.siem_id IS NULL AND COALESCE(sd.source, 'manual') = 'siem'
            GROUP BY sd.id HAVING COUNT(*) = 1
        """).fetchall()
        for det_id, rule_id, siem_id, space in matches:
            tconn.execute("UPDATE step_detections SET rule_ref = ?, siem_id = ?, space = ? WHERE id = ?",
                          [rule_id, siem_id, space, det_id])
        return len(matches)

    STEP_COVERAGE_DDL = """
        CREATE TABLE IF NOT EXISTS step_coverage (
            id         VARCHAR PRIMARY KEY DEFAULT (uuid()),
            step_id    VARCHAR NOT NULL,
            system_id  VARCHAR,
            kind       VARCHAR NOT NULL,
            title      VARCHAR NOT NULL,
            url        VARCHAR DEFAULT '',
            rationale  VARCHAR DEFAULT '',
            created_by VARCHAR,
            created_at TIMESTAMP DEFAULT now(),
            hunt_ref      VARCHAR DEFAULT '',
            hunt_query_no INTEGER DEFAULT 0,
            query         VARCHAR DEFAULT '',
            last_run_at   TIMESTAMP,
            last_run_hits INTEGER,
            last_run_on   VARCHAR DEFAULT ''
        )
    """
    # A hunt as coverage (#130, migration 116): the library hunt it is (``hunt_ref`` "elastic/<id>" or
    # "sigma/<id>", and which of its queries) or the client's own ES|QL ``query``, and its last run: when,
    # how many hits (NULL when there was nothing to search) and on which destination.
    STEP_HUNT_COLUMNS = (("hunt_ref", "VARCHAR DEFAULT ''"), ("hunt_query_no", "INTEGER DEFAULT 0"),
                         ("query", "VARCHAR DEFAULT ''"), ("last_run_at", "TIMESTAMP"), ("last_run_hits", "INTEGER"),
                         ("last_run_on", "VARCHAR DEFAULT ''"))

    @staticmethod
    def add_event_baselines(tconn, client_id: str = None) -> int:
        """Migration 91 for one tenant DB. Idempotent. Gives each technique event the system
        baseline its technique belongs to, and dates each system baseline's application from its
        own record (a reconstructed ``baseline_applied``). Returns how many baselines were dated."""
        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
        if "technique_events" not in tables:
            return 0
        tconn.execute("ALTER TABLE technique_events ADD COLUMN IF NOT EXISTS baseline_id VARCHAR")
        if "playbook_steps" in tables:
            tconn.execute(
                "UPDATE technique_events SET baseline_id = s.playbook_id FROM playbook_steps s "
                "WHERE s.id = technique_events.step_id AND technique_events.baseline_id IS NULL"
            )
        if not {"system_baselines", "playbooks"} <= tables:
            return 0
        return len(tconn.execute("""
            INSERT INTO technique_events (event, system_id, baseline_id, detail, client_id, source_ref, created_at)
            SELECT 'baseline_applied', sb.system_id, sb.playbook_id, p.name, ?, sb.id, sb.applied_at
            FROM system_baselines sb JOIN playbooks p ON p.id = sb.playbook_id
            WHERE sb.applied_at IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM technique_events e
                              WHERE e.source_ref = sb.id AND e.event = 'baseline_applied')
            RETURNING 1
        """, [client_id]).fetchall())

    @classmethod
    def add_step_risk_columns(cls, tconn) -> None:
        """Migration 76 for one tenant DB (and every new tenant). Idempotent."""
        for col in ("priority", "category"):
            tconn.execute(f"ALTER TABLE playbook_steps ADD COLUMN IF NOT EXISTS {col} VARCHAR DEFAULT ''")
        tconn.execute(cls.STEP_COVERAGE_DDL)

    @classmethod
    def add_step_hunt_columns(cls, tconn) -> None:
        """Migration 116 for one tenant DB (and every new tenant). Idempotent."""
        tconn.execute(cls.STEP_COVERAGE_DDL)
        for col, kind in cls.STEP_HUNT_COLUMNS:
            tconn.execute(f"ALTER TABLE step_coverage ADD COLUMN IF NOT EXISTS {col} {kind}")

    @staticmethod
    def add_step_source_columns(tconn) -> None:
        """Migration 97 for one tenant DB (and every new tenant). Idempotent."""
        for col in ("source_library", "source_rule_id"):
            tconn.execute(f"ALTER TABLE playbook_steps ADD COLUMN IF NOT EXISTS {col} VARCHAR DEFAULT ''")

    @staticmethod
    def detach_system_baselines(tconn) -> Tuple[int, int, int]:
        """Migration 75 for one tenant DB. Idempotent. Returns (baselines unlinked, Sigma
        suggestions removed, required rules cleared) -- all on systems' own baselines only."""
        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
        if "playbooks" not in tables:
            return 0, 0, 0
        cols = {r[1] for r in tconn.execute("PRAGMA table_info('playbooks')").fetchall()}
        if "system_id" not in cols:
            return 0, 0, 0
        unlinked = 0
        if "template_id" in cols:
            unlinked = tconn.execute(
                "UPDATE playbooks SET template_id = NULL WHERE system_id IS NOT NULL AND template_id IS NOT NULL"
            ).fetchone()[0]
        system_steps = ("SELECT s.id FROM playbook_steps s JOIN playbooks p ON p.id = s.playbook_id "
                        "WHERE p.system_id IS NOT NULL")
        sigma = 0
        if "step_detections" in tables:
            sigma = tconn.execute(
                f"DELETE FROM step_detections WHERE source = 'sigma' AND step_id IN ({system_steps})"
            ).fetchone()[0]
        required = tconn.execute(
            f"UPDATE playbook_steps SET required_rule = '' WHERE COALESCE(required_rule, '') <> '' "
            f"AND id IN ({system_steps})"
        ).fetchone()[0]
        return unlinked, sigma, required

    RULE_LINKS_DDL = """
        CREATE TABLE IF NOT EXISTS rule_links (
            id VARCHAR PRIMARY KEY DEFAULT (uuid()),
            rule_a_id VARCHAR NOT NULL,
            siem_a_id VARCHAR NOT NULL,
            space_a VARCHAR NOT NULL,
            rule_b_id VARCHAR NOT NULL,
            siem_b_id VARCHAR NOT NULL,
            space_b VARCHAR NOT NULL,
            created_by VARCHAR,
            created_at TIMESTAMP DEFAULT now()
        )
    """

    # Shared DB: one row per Diagnostics fix (migration 82). ``undo_data`` holds what the fix
    # changed, as JSON, so Undo can put exactly those rows back.
    DIAGNOSTIC_RUNS_DDL = """
        CREATE TABLE IF NOT EXISTS diagnostic_runs (
            id           VARCHAR PRIMARY KEY DEFAULT (uuid()),
            fix_id       VARCHAR NOT NULL,
            check_id     VARCHAR NOT NULL,
            client_id    VARCHAR NOT NULL,
            actor_id     VARCHAR,
            actor        VARCHAR,
            tide_version VARCHAR,
            rows_changed INTEGER,
            backup_path  VARCHAR,
            undo_data    VARCHAR,
            created_at   TIMESTAMP DEFAULT now(),
            undone_at    TIMESTAMP,
            undone_by    VARCHAR
        )
    """

    SIEM_SPACE_STATUS_DDL = """
        CREATE TABLE IF NOT EXISTS siem_space_status (
            siem_id    VARCHAR NOT NULL,
            space      VARCHAR NOT NULL,
            reachable  BOOLEAN NOT NULL,
            reason     VARCHAR,
            checked_at TIMESTAMP DEFAULT now(),
            error_code VARCHAR,
            PRIMARY KEY (siem_id, space)
        )
    """

    @classmethod
    def ensure_siem_space_status(cls, tconn) -> None:
        """siem_space_status in one tenant DB, with migration 115's error_code. Idempotent."""
        tconn.execute(cls.SIEM_SPACE_STATUS_DDL)
        tconn.execute("ALTER TABLE siem_space_status ADD COLUMN IF NOT EXISTS error_code VARCHAR")

    @classmethod
    def create_rule_link_tables(cls, tconn) -> int:
        """Migration 74 for one tenant DB (and every new tenant). Idempotent.

        Returns how many links were recovered from ``rule_migrations`` -- a promotion that kept
        its source is a link between the two copies. Only when rule_links is created here: a
        tenant that already had it may have removed some of those links on purpose. Only pairs
        where both rows still exist are recovered."""
        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
        tconn.execute(cls.RULE_LINKS_DDL)
        cls.ensure_siem_space_status(tconn)
        if "rule_links" in tables or "rule_migrations" not in tables or "detection_rules" not in tables:
            return 0
        tconn.execute("""
            INSERT INTO rule_links (rule_a_id, siem_a_id, space_a, rule_b_id, siem_b_id, space_b, created_by, created_at)
            SELECT m.source_rule_id, m.source_siem_id, m.source_space,
                   m.target_rule_id, m.target_siem_id, m.target_space, MIN(m.actor_name), MIN(m.created_at)
            FROM rule_migrations m
            WHERE NOT (m.source_rule_id = m.target_rule_id AND m.source_siem_id = m.target_siem_id
                       AND m.source_space = m.target_space)
              AND EXISTS (SELECT 1 FROM detection_rules d WHERE d.rule_id = m.source_rule_id
                          AND d.siem_id = m.source_siem_id AND d.space = m.source_space)
              AND EXISTS (SELECT 1 FROM detection_rules d WHERE d.rule_id = m.target_rule_id
                          AND d.siem_id = m.target_siem_id AND d.space = m.target_space)
            GROUP BY 1, 2, 3, 4, 5, 6
        """)
        return tconn.execute("SELECT COUNT(*) FROM rule_links").fetchone()[0]

    @staticmethod
    def repair_rule_link_siem_ids(tconn) -> int:
        """Repoint each side of a link whose stored siem_id no longer matches a rule to the one
        siem_id ``detection_rules`` has for that (rule_id, space) today (Migration 66)."""
        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
        if "rule_links" not in tables or "detection_rules" not in tables:
            return 0
        links = tconn.execute(
            "SELECT id, rule_a_id, siem_a_id, space_a, rule_b_id, siem_b_id, space_b FROM rule_links"
        ).fetchall()
        fixed = 0
        for link_id, ra, sa, spa, rb, sb, spb in links:
            for rid, sid, sp, a_side in ((ra, sa, spa, True), (rb, sb, spb, False)):
                exact = tconn.execute(
                    "SELECT 1 FROM detection_rules WHERE rule_id=? AND siem_id=? AND space=?",
                    [rid, sid, sp],
                ).fetchone()
                if exact:
                    continue
                candidates = tconn.execute(
                    "SELECT DISTINCT siem_id FROM detection_rules WHERE rule_id=? AND space=?",
                    [rid, sp],
                ).fetchall()
                if len(candidates) == 1 and candidates[0][0] != sid:
                    col = "siem_a_id" if a_side else "siem_b_id"
                    tconn.execute(f"UPDATE rule_links SET {col} = ? WHERE id = ?", [candidates[0][0], link_id])
                    fixed += 1
        return fixed

    SIGMA_DISMISSALS_DDL = """
        CREATE TABLE IF NOT EXISTS step_sigma_dismissals (
            step_id      VARCHAR NOT NULL,
            sigma_id     VARCHAR NOT NULL,
            system_id    VARCHAR,
            dismissed_by VARCHAR DEFAULT '',
            client_id    VARCHAR,
            dismissed_at TIMESTAMP DEFAULT now(),
            PRIMARY KEY (step_id, sigma_id)
        )
    """

    @classmethod
    def create_sigma_dismissals_table(cls, tconn) -> None:
        """Migration 73 for one tenant DB (and every new tenant). Idempotent."""
        tconn.execute(cls.SIGMA_DISMISSALS_DDL)

    @staticmethod
    def add_blind_spot_review_columns(tconn) -> bool:
        """Migration 72 for one tenant DB: review_by, updated_at, updated_by on blind_spots.
        Idempotent; returns False when the tenant has no blind_spots table yet."""
        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
        if "blind_spots" not in tables:
            return False
        cols = {r[1] for r in tconn.execute("PRAGMA table_info('blind_spots')").fetchall()}
        for col, ddl in (("review_by", "DATE"), ("updated_at", "TIMESTAMP"), ("updated_by", "VARCHAR")):
            if col not in cols:
                tconn.execute(f"ALTER TABLE blind_spots ADD COLUMN {col} {ddl}")
        return True

    @staticmethod
    def split_system_baselines(tconn) -> int:
        """Migration 71 for one tenant DB (and after a tenant import): turn every system's use of
        a shared baseline into its own copy, then strip templates back to techniques. Returns
        the number of copies made.

        Idempotent: only links still pointing at a template are copied, and a template stripped
        once has nothing left to strip."""
        tables = {r[0] for r in tconn.execute("SHOW TABLES").fetchall()}
        if "playbooks" not in tables:
            return 0
        pb_cols = {r[1] for r in tconn.execute("PRAGMA table_info('playbooks')").fetchall()}
        for col in ("system_id", "template_id"):
            if col not in pb_cols:
                tconn.execute(f"ALTER TABLE playbooks ADD COLUMN {col} VARCHAR")
        if not {"playbook_steps", "system_baselines"} <= tables:
            return 0

        columns: Dict[str, List[str]] = {}

        def clone(table: str, row_id: str, overrides: Dict[str, Any]) -> None:
            """Copy one row by id, replacing the given columns (whatever else the table has)."""
            cols = columns.setdefault(table, [r[1] for r in tconn.execute(f"PRAGMA table_info('{table}')").fetchall()])
            names = ", ".join(f'"{c}"' for c in cols)
            select = ", ".join("?" if c in overrides else f'"{c}"' for c in cols)
            tconn.execute(
                f"INSERT INTO {table} ({names}) SELECT {select} FROM {table} WHERE id = ?",
                [overrides[c] for c in cols if c in overrides] + [row_id],
            )

        has = tables.__contains__
        # A link left behind by a deleted system has nobody to copy for.
        links = tconn.execute(
            "SELECT sb.id, sb.system_id, sb.playbook_id FROM system_baselines sb "
            "JOIN playbooks p ON p.id = sb.playbook_id "
            + ("JOIN systems s ON s.id = sb.system_id " if has("systems") else "")
            + "WHERE p.system_id IS NULL"
        ).fetchall()
        for link_id, system_id, template_id in links:
            copy_id = str(uuid.uuid4())
            clone("playbooks", template_id, {"id": copy_id, "system_id": system_id, "template_id": template_id})

            host_ids = [r[0] for r in tconn.execute("SELECT id FROM hosts WHERE system_id = ?", [system_id]).fetchall()] if has("hosts") else []
            host_in = ",".join("?" for _ in host_ids)
            applied_where = "system_id = ?" + (f" OR host_id IN ({host_in})" if host_ids else "")
            applied_params = [system_id] + host_ids
            applied = set()
            if has("applied_detections"):
                applied = {r[0] for r in tconn.execute(
                    f"SELECT DISTINCT detection_id FROM applied_detections WHERE {applied_where}", applied_params,
                ).fetchall()}

            step_map: Dict[str, str] = {}
            for (old_step,) in tconn.execute("SELECT id FROM playbook_steps WHERE playbook_id = ?", [template_id]).fetchall():
                step_map[old_step] = str(uuid.uuid4())
                clone("playbook_steps", old_step, {"id": step_map[old_step], "playbook_id": copy_id})
            det_map: Dict[str, str] = {}
            for old_step, new_step in step_map.items():
                if has("step_techniques"):
                    for (tid,) in tconn.execute("SELECT id FROM step_techniques WHERE step_id = ?", [old_step]).fetchall():
                        clone("step_techniques", tid, {"id": str(uuid.uuid4()), "step_id": new_step})
                if has("step_detections"):
                    # Sigma suggestions are part of the technique; a SIEM/manual mapping comes along
                    # only if it was applied to this system, which is what made it count here.
                    for did, source in tconn.execute(
                        "SELECT id, COALESCE(source, 'manual') FROM step_detections WHERE step_id = ?", [old_step],
                    ).fetchall():
                        if source != "sigma" and did not in applied:
                            continue
                        det_map[did] = str(uuid.uuid4())
                        clone("step_detections", did, {"id": det_map[did], "step_id": new_step})
                if has("blind_spots"):
                    tconn.execute(
                        "UPDATE blind_spots SET entity_id = ? WHERE entity_type = 'tactic' AND entity_id = ? AND system_id = ?",
                        [new_step, old_step, system_id],
                    )
                if has("technique_events"):
                    tconn.execute(
                        "UPDATE technique_events SET step_id = ? WHERE step_id = ? AND system_id = ?",
                        [new_step, old_step, system_id],
                    )
                    # Baseline-wide events were shown on every system; each copy keeps them, bar
                    # those about a mapping that still exists but was not carried to this system.
                    for eid, det_id in tconn.execute(
                        "SELECT id, detection_id FROM technique_events WHERE step_id = ? AND system_id IS NULL", [old_step],
                    ).fetchall():
                        if det_id and det_id not in det_map and tconn.execute(
                            "SELECT 1 FROM step_detections WHERE id = ?", [det_id]
                        ).fetchone():
                            continue
                        clone("technique_events", eid, {
                            "id": str(uuid.uuid4()), "step_id": new_step, "system_id": system_id,
                            "detection_id": det_map.get(det_id, det_id),
                        })
            if has("applied_detections"):
                for old_det, new_det in det_map.items():
                    tconn.execute(
                        f"UPDATE applied_detections SET detection_id = ? WHERE detection_id = ? AND ({applied_where})",
                        [new_det, old_det] + applied_params,
                    )
            tconn.execute("UPDATE system_baselines SET playbook_id = ? WHERE id = ?", [copy_id, link_id])

        # Templates keep their techniques and Sigma suggestions; everything about coverage has
        # moved to the copies above.
        tpl_steps = "SELECT s.id FROM playbook_steps s JOIN playbooks p ON p.id = s.playbook_id WHERE p.system_id IS NULL"
        if has("step_detections"):
            mappings = f"SELECT id FROM step_detections WHERE step_id IN ({tpl_steps}) AND COALESCE(source, 'manual') <> 'sigma'"
            if has("applied_detections"):
                tconn.execute(f"DELETE FROM applied_detections WHERE detection_id IN ({mappings})")
            tconn.execute(f"DELETE FROM step_detections WHERE id IN ({mappings})")
        if has("blind_spots"):
            tconn.execute(f"DELETE FROM blind_spots WHERE entity_type = 'tactic' AND entity_id IN ({tpl_steps})")
        if has("technique_events"):
            tconn.execute(f"DELETE FROM technique_events WHERE step_id IN ({tpl_steps})")
        return len(links)

    # Tables that belong to one tenant. Since 4.1.2 they are read and written in
    # the tenant's own DB; the shared copies are stale leftovers (children first).
    _SHARED_TENANT_TABLES = (
        "step_techniques", "step_detections", "playbook_steps",
        "system_baseline_snapshots", "system_baselines", "applied_detections",
        "vuln_detections", "blind_spots", "software_inventory",
        "cve_technique_overrides", "hosts", "playbooks", "systems", "classifications",
    )

    def _retire_shared_tenant_tables(self, conn):
        """Drop the stale per-tenant tables from the shared DB.

        Custom classifications that exist only here are copied into their
        tenant first. Operators should keep a copy of ``data/`` from before the
        upgrade; the dropped rows are not recoverable from the app.
        """
        import duckdb as _duckdb

        try:
            rows = conn.execute(
                "SELECT c.client_id, cl.db_filename, c.name, c.color "
                "FROM classifications c JOIN clients cl ON cl.id = c.client_id "
                "WHERE c.client_id IS NOT NULL AND cl.db_filename IS NOT NULL"
            ).fetchall()
        except Exception:
            rows = []
        data_dir = os.path.dirname(self.db_path)
        for client_id, fname, name, color in rows:
            path = os.path.join(data_dir, fname)
            if not os.path.exists(path):
                continue
            try:
                tconn = _duckdb.connect(path)
                try:
                    tconn.execute(
                        "INSERT INTO classifications (name, color) "
                        "SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM classifications WHERE name = ?)",
                        [name, color, name],
                    )
                finally:
                    tconn.close()
            except Exception as exc:
                logger.warning(f"Migration 64: could not keep classification '{name}' for {client_id[:8]}: {exc}")

        for table in self._SHARED_TENANT_TABLES:
            try:
                conn.execute(f'DROP TABLE IF EXISTS "{table}"')
            except Exception as exc:
                logger.warning(f"Migration 64: could not drop {table}: {exc}")

    def _init_db(self):
        """Initialize database and run migrations.  Always uses the shared DB
        regardless of any active tenant context."""
        from app.services.log_context import error_code
        with self.get_shared_connection() as conn:
            try:
                with error_code(errors.D563):       # whatever fails in an upgrade, the upgrade failed
                    self._run_migrations(conn)
            except Exception:
                logger.error("Database upgrade failed: TIDE can't start until it succeeds", exc_info=True,
                             extra={"code": errors.D563})
                raise
            from app.services.reference_db import drop_legacy_copies
            drop_legacy_copies(conn)
            self._ensure_users_table(conn)
    
    def _ensure_users_table(self, conn):
        """Bootstrap default admin user if no users exist."""
        try:
            row = conn.execute("SELECT count(*) FROM users").fetchone()
            if row and row[0] == 0:
                import bcrypt
                from app.config import get_settings
                settings = get_settings()
                bootstrap_username = settings.bootstrap_admin_username or "admin"
                bootstrap_password = (settings.bootstrap_admin_password or "admin").encode()
                default_pw = bcrypt.hashpw(bootstrap_password, bcrypt.gensalt()).decode()
                conn.execute(
                    "INSERT INTO users (username, email, full_name, password_hash, auth_provider, is_active, is_superadmin) "
                    "VALUES (?, 'admin@localhost', 'Default Admin', ?, 'local', true, true)",
                    [bootstrap_username, default_pw],
                )
                # Assign ADMIN role to the bootstrap user (in the default client only —
                # superadmin flag grants implicit access to every other tenant).
                admin_user_id = conn.execute(
                    "SELECT id FROM users WHERE username = ?", [bootstrap_username]
                ).fetchone()[0]
                admin_role_id = conn.execute(
                    "SELECT id FROM roles WHERE name = 'ADMIN'"
                ).fetchone()[0]
                default_client = conn.execute(
                    "SELECT id FROM clients WHERE is_default = true LIMIT 1"
                ).fetchone()
                if default_client:
                    conn.execute(
                        "INSERT INTO user_roles (user_id, client_id, role_id) "
                        "VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                        [admin_user_id, default_client[0], admin_role_id],
                    )
                    conn.execute(
                        "INSERT INTO user_clients (user_id, client_id, is_default) "
                        "VALUES (?, ?, true) ON CONFLICT DO NOTHING",
                        [admin_user_id, default_client[0]],
                    )
                logger.info(f"Bootstrap admin user created (username: {bootstrap_username})")
            else:
                logger.info(f"Users table has {row[0]} user(s), skipping bootstrap")
        except Exception as e:
            logger.warning(f"Could not bootstrap admin user: {e}")
    
    # --- USER / RBAC DATA ---

    _USER_COLS = [
        "id", "username", "email", "full_name", "password_hash", "keycloak_id",
        "auth_provider", "is_active", "is_superadmin", "change_on_next_login",
        "created_at", "updated_at", "last_login", "sessions_valid_after",
        "display_name", "avatar_updated_at",
    ]
    _USER_SELECT = (
        "SELECT id, username, email, full_name, password_hash, keycloak_id, "
        "auth_provider, is_active, is_superadmin, change_on_next_login, "
        "created_at, updated_at, last_login, sessions_valid_after, "
        "display_name, avatar_updated_at FROM users"
    )

    def get_user_by_username(self, username: str) -> Optional[Dict]:
        with self.get_shared_connection() as conn:
            row = conn.execute(
                self._USER_SELECT + " WHERE LOWER(username) = LOWER(?)", [username]
            ).fetchone()
            if not row:
                return None
            return dict(zip(self._USER_COLS, row))

    def get_user_by_email(self, email: str) -> Optional[Dict]:
        with self.get_shared_connection() as conn:
            row = conn.execute(
                self._USER_SELECT + " WHERE LOWER(email) = LOWER(?)", [email]
            ).fetchone()
            if not row:
                return None
            return dict(zip(self._USER_COLS, row))

    def get_user_by_id(self, user_id: str) -> Optional[Dict]:
        with self.get_shared_connection() as conn:
            row = conn.execute(
                self._USER_SELECT + " WHERE id = ?", [user_id]
            ).fetchone()
            if not row:
                return None
            return dict(zip(self._USER_COLS, row))

    def get_user_by_keycloak_id(self, keycloak_id: str) -> Optional[Dict]:
        with self.get_shared_connection() as conn:
            row = conn.execute(
                self._USER_SELECT + " WHERE keycloak_id = ?", [keycloak_id]
            ).fetchone()
            if not row:
                return None
            return dict(zip(self._USER_COLS, row))

    def get_all_users(self) -> List[Dict]:
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT id, username, email, full_name, keycloak_id, "
                "auth_provider, is_active, is_superadmin, created_at, last_login "
                "FROM users ORDER BY username"
            ).fetchall()
            cols = ["id", "username", "email", "full_name", "keycloak_id",
                    "auth_provider", "is_active", "is_superadmin", "created_at", "last_login"]
            return [dict(zip(cols, r)) for r in rows]

    def get_actor_aliases(self) -> Dict[str, str]:
        """Every name a user has been recorded under in a history (username, email, full name),
        lower-cased, to their username, so one person reads as one person whichever was stored."""
        with self.get_shared_connection() as conn:
            rows = conn.execute("SELECT username, email, full_name FROM users").fetchall()
        aliases: Dict[str, str] = {}
        for username, email, full_name in rows:
            for alias in (full_name, email, username):   # a username wins over another's full name
                if alias and alias.strip():
                    aliases[" ".join(alias.lower().split())] = username
        return aliases

    def create_user(self, username: str, email: str = None, full_name: str = None,
                    password_hash: str = None, keycloak_id: str = None,
                    auth_provider: str = "local") -> str:
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO users (username, email, full_name, password_hash, keycloak_id, auth_provider) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [username, email, full_name, password_hash, keycloak_id, auth_provider],
            )
            row = conn.execute("SELECT id FROM users WHERE username = ?", [username]).fetchone()
            return row[0]

    def end_user_sessions(self, user_id: str) -> None:
        """End every local session this user has: any session issued before now is refused (#30).
        Sessions carry their issue time to the microsecond, so one issued straight after still works."""
        self.update_user(user_id, sessions_valid_after=datetime.utcnow())

    def update_user(self, user_id: str, **fields) -> bool:
        allowed = {
            "username", "email", "full_name", "password_hash", "is_active",
            "keycloak_id", "auth_provider", "change_on_next_login", "last_login",
            "is_superadmin", "sessions_valid_after", "display_name",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return False
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [user_id]
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE users SET {set_clause}, updated_at = now() WHERE id = ?", values
            )
        return True

    def get_user_avatar(self, user_id: str) -> Optional[Tuple[bytes, str]]:
        """The user's picture and its media type, or None."""
        with self.get_shared_connection() as conn:
            row = conn.execute("SELECT avatar, avatar_type FROM users WHERE id = ?", [user_id]).fetchone()
        return (bytes(row[0]), row[1]) if row and row[0] else None

    def set_user_avatar(self, user_id: str, data: Optional[bytes], media_type: Optional[str]) -> None:
        """Store the user's picture, or remove it with ``data=None``."""
        with self.get_shared_connection() as conn:
            conn.execute(
                "UPDATE users SET avatar = ?, avatar_type = ?, avatar_updated_at = "
                "CASE WHEN ? IS NULL THEN NULL ELSE now() END, updated_at = now() WHERE id = ?",
                [data, media_type, data, user_id],
            )

    def delete_user(self, user_id: str):
        with self.get_shared_connection() as conn:
            conn.execute("UPDATE api_keys SET created_by_user_id = NULL WHERE created_by_user_id = ?", [user_id])
            conn.execute("DELETE FROM user_clients WHERE user_id = ?", [user_id])
            conn.execute("DELETE FROM user_roles WHERE user_id = ?", [user_id])
            if conn.execute("SELECT 1 FROM duckdb_tables() WHERE table_name = 'keycloak_user_defaults'").fetchone():
                conn.execute("DELETE FROM keycloak_user_defaults WHERE user_id = ?", [user_id])
            conn.execute("DELETE FROM users WHERE id = ?", [user_id])

    def get_user_roles(self, user_id: str, client_id: Optional[str] = None) -> List[str]:
        """Return role names for a user.

        - When `client_id` is provided, return roles assigned in that tenant only.
        - When `client_id` is None, return the DISTINCT union across all tenants
          (compatible with legacy callers that treated roles as global).
        - Only clients the user belongs to count (_MEMBER_ROLE): a role left on a client the
          user was removed from grants nothing.
        """
        with self.get_shared_connection() as conn:
            if client_id is None:
                rows = conn.execute(
                    "SELECT DISTINCT r.name FROM roles r JOIN user_roles ur ON r.id = ur.role_id "
                    f"WHERE ur.user_id = ? AND {self._MEMBER_ROLE}", [user_id]
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT r.name FROM roles r JOIN user_roles ur ON r.id = ur.role_id "
                    f"WHERE ur.user_id = ? AND ur.client_id = ? AND {self._MEMBER_ROLE}", [user_id, client_id]
                ).fetchall()
            return [r[0] for r in rows]

    # A user_roles row (alias ur) on a client the user still belongs to.
    _MEMBER_ROLE = ("EXISTS (SELECT 1 FROM user_clients uc "
                    "WHERE uc.user_id = ur.user_id AND uc.client_id = ur.client_id)")

    def get_user_role_map(self, user_id: str) -> Dict[str, List[str]]:
        """Return {client_id: [role_name, ...]} for the user across the clients they belong to."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT ur.client_id, r.name FROM user_roles ur "
                f"JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ? AND {self._MEMBER_ROLE}",
                [user_id],
            ).fetchall()
        out: Dict[str, List[str]] = {}
        for cid, name in rows:
            out.setdefault(cid, []).append(name)
        return out

    def get_all_roles(self) -> List[Dict]:
        with self.get_shared_connection() as conn:
            rows = conn.execute("SELECT id, name, description FROM roles ORDER BY name").fetchall()
            return [dict(zip(["id", "name", "description"], r)) for r in rows]

    def set_user_roles(
        self,
        user_id: str,
        role_names: List[str],
        client_id: Optional[str] = None,
        grant_support: bool = False,
    ):
        """Set a user's roles.

        - With `client_id`: replaces only that tenant's roles.
        - Without `client_id` (legacy): replaces roles across every client the
          user is currently assigned to (or the default client when the user has
          no assignments). Falls back to the system default when neither exists.
        - The SUPPORT and SIM_ADMIN roles (SUPER_ADMIN_ROLES) can only be granted or revoked by
          a super admin: unless `grant_support` is set, the user keeps exactly those roles they
          had and a requested one is ignored. Callers pass `user.is_superadmin`.
        """
        role_names = list(role_names)
        with self.get_shared_connection() as conn:
            if not grant_support:
                role_names = [r for r in role_names if r not in SUPER_ADMIN_ROLES]
                kept_support = conn.execute(
                    "SELECT ur.client_id, r.id FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
                    f"WHERE ur.user_id = ? AND r.name IN ({', '.join('?' for _ in SUPER_ADMIN_ROLES)})"
                    + (" AND ur.client_id = ?" if client_id is not None else ""),
                    [user_id, *SUPER_ADMIN_ROLES] + ([client_id] if client_id is not None else []),
                ).fetchall()
            else:
                kept_support = []
            if client_id is not None:
                conn.execute(
                    "DELETE FROM user_roles WHERE user_id = ? AND client_id = ?",
                    [user_id, client_id],
                )
                target_clients = [client_id]
            else:
                conn.execute("DELETE FROM user_roles WHERE user_id = ?", [user_id])
                target_clients = [
                    r[0]
                    for r in conn.execute(
                        "SELECT client_id FROM user_clients WHERE user_id = ?",
                        [user_id],
                    ).fetchall()
                ]
                if not target_clients:
                    default_cid = self._get_default_client_id(conn)
                    if default_cid:
                        target_clients = [default_cid]
            for rn in role_names:
                role_row = conn.execute(
                    "SELECT id FROM roles WHERE name = ?", [rn]
                ).fetchone()
                if not role_row:
                    continue
                for cid in target_clients:
                    conn.execute(
                        "INSERT INTO user_roles (user_id, client_id, role_id) "
                        "VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                        [user_id, cid, role_row[0]],
                    )
            for cid, rid in kept_support:
                conn.execute(
                    "INSERT INTO user_roles (user_id, client_id, role_id) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                    [user_id, cid, rid],
                )

    def set_user_superadmin(self, user_id: str, value: bool) -> None:
        """Toggle the superadmin flag — bypasses tenant role checks everywhere."""
        with self.get_shared_connection() as conn:
            conn.execute(
                "UPDATE users SET is_superadmin = ?, updated_at = now() WHERE id = ?",
                [bool(value), user_id],
            )

    def jit_provision_keycloak_user(self, keycloak_id: str, username: str,
                                     email: str = None, full_name: str = None,
                                     login: bool = False) -> Dict:
        """Provision/refresh a Keycloak-backed user record.

        - A new account is made with no client, no role and not a super admin: Keycloak's Role mapping
          gives it its start (start_keycloak_user), and from then on an admin in TIDE; Platform Admin is
          granted in TIDE only (#133). The row says ``_new`` then.
        - `login` marks an actual sign-in, the only time `last_login` is written. A refresh on
          an ordinary request writes nothing unless the user's email or name changed.
        """
        existing = self.get_user_by_keycloak_id(keycloak_id)
        if existing:
            changed = {k: v for k, v in (("email", email), ("full_name", full_name))
                       if v and v != existing.get(k)}
            if login:
                changed["last_login"] = datetime.now()
            if changed:
                self.update_user(existing["id"], **changed)
                return self.get_user_by_keycloak_id(keycloak_id)
            return existing
        # Link existing account by username only if it is already SSO-capable.
        # Local-only accounts must never be auto-upgraded by SSO login.
        by_name = self.get_user_by_username(username)
        if by_name:
            provider = (by_name.get("auth_provider") or "local").lower()
            if provider in SSO_PROVIDERS:
                self.update_user(
                    by_name["id"],
                    keycloak_id=keycloak_id,
                    email=email,
                    full_name=full_name,
                    last_login=datetime.now(),
                )
                return self.get_user_by_id(by_name["id"])

        # Avoid attaching SSO identities to local-only users by email match.
        by_email = self.get_user_by_email(email) if email else None
        if by_email:
            provider = (by_email.get("auth_provider") or "local").lower()
            if provider in SSO_PROVIDERS:
                self.update_user(
                    by_email["id"],
                    keycloak_id=keycloak_id,
                    email=email,
                    full_name=full_name,
                    last_login=datetime.now(),
                )
                return self.get_user_by_id(by_email["id"])

        # Build a unique username for new SSO identities when conflicts exist.
        final_username = username
        if by_name and (by_name.get("auth_provider") or "local").lower() == "local":
            suffix = 1
            while self.get_user_by_username(f"{username}__sso{suffix}"):
                suffix += 1
            final_username = f"{username}__sso{suffix}"

        email_for_new = email
        if by_email and (by_email.get("auth_provider") or "local").lower() == "local":
            email_for_new = None

        uid = self.create_user(
            username=final_username, email=email_for_new, full_name=full_name,
            keycloak_id=keycloak_id, auth_provider="keycloak",
        )
        if login:
            self.update_user(uid, last_login=datetime.now())
        return {**self.get_user_by_id(uid), "_new": True}

    # --- KEYCLOAK'S ROLE MAPPING (app.services.keycloak_roles) ---

    def list_keycloak_mappings(self) -> List[Dict]:
        """Every mapping, by Keycloak name then role: {id, kc_name, role, clients: [{id, name}], created_at,
        created_by}."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT m.id, m.kc_name, r.name, m.created_at, m.created_by FROM keycloak_role_mappings m "
                "JOIN roles r ON r.id = m.role_id ORDER BY lower(m.kc_name), r.name").fetchall()
            named = conn.execute(
                "SELECT mc.mapping_id, c.id, c.name FROM keycloak_mapping_clients mc JOIN clients c ON c.id = mc.client_id "
                "ORDER BY lower(c.name)").fetchall()
        clients: Dict[str, List[Dict]] = {}
        for mid, cid, name in named:
            clients.setdefault(mid, []).append({"id": cid, "name": name})
        return [{"id": mid, "kc_name": kc, "role": role, "created_at": at, "created_by": by, "clients": clients.get(mid, [])}
                for mid, kc, role, at, by in rows]

    def add_keycloak_mapping(self, kc_name: str, client_ids: Iterable[str], role: str, by: str = "") -> str:
        """Map a Keycloak group or realm role to a starting role (one of KEYCLOAK_ROLES), and the clients, if
        any, it puts a new account on. Returns "added" (a new mapping), "clients" (new clients on the one
        there was), "exists" (nothing new) or "invalid"."""
        kc_name = (kc_name or "").strip().strip("/")
        if not kc_name or role not in KEYCLOAK_ROLES:
            return "invalid"
        with self.get_shared_connection() as conn:
            rid = conn.execute("SELECT id FROM roles WHERE name = ?", [role]).fetchone()
            if not rid:
                return "invalid"
            known = {r[0] for r in conn.execute("SELECT id FROM clients").fetchall()}
            row = conn.execute("SELECT id FROM keycloak_role_mappings WHERE lower(kc_name) = lower(?) AND role_id = ?",
                               [kc_name, rid[0]]).fetchone()
            new = row is None
            mid = row[0] if row else conn.execute(
                "INSERT INTO keycloak_role_mappings (kc_name, role_id, created_by) VALUES (?, ?, ?) RETURNING id",
                [kc_name, rid[0], by]).fetchone()[0]
            added = 0
            for cid in dict.fromkeys(client_ids):
                if cid in known and not conn.execute(
                        "SELECT 1 FROM keycloak_mapping_clients WHERE mapping_id = ? AND client_id = ?", [mid, cid]).fetchone():
                    conn.execute("INSERT INTO keycloak_mapping_clients VALUES (?, ?)", [mid, cid])
                    added += 1
        return "added" if new else "clients" if added else "exists"

    def delete_keycloak_mapping(self, mapping_id: str) -> Optional[Dict]:
        """Delete one mapping, with its clients; returns what it was, or None when there is no such mapping."""
        gone = next((m for m in self.list_keycloak_mappings() if m["id"] == mapping_id), None)
        if gone:
            with self.get_shared_connection() as conn:
                conn.execute("DELETE FROM keycloak_mapping_clients WHERE mapping_id = ?", [mapping_id])
                conn.execute("DELETE FROM keycloak_role_mappings WHERE id = ?", [mapping_id])
        return gone

    def note_keycloak_names(self, names: Dict[str, str]) -> None:
        """Remember the groups and realm roles a sign-in carried ({name: "group" | "role"}), with when."""
        if not names:
            return
        with self.get_shared_connection() as conn:
            for name, kind in names.items():
                if conn.execute("SELECT 1 FROM keycloak_seen_names WHERE name = ? AND kind = ?", [name, kind]).fetchone():
                    conn.execute("UPDATE keycloak_seen_names SET last_seen = now() WHERE name = ? AND kind = ?", [name, kind])
                else:
                    conn.execute("INSERT INTO keycloak_seen_names (name, kind) VALUES (?, ?)", [name, kind])

    def seen_keycloak_names(self, limit: int = 50) -> List[Dict]:
        """The groups and realm roles sign-ins carried, the most recent first: {name, kind, last_seen}."""
        with self.get_shared_connection() as conn:
            rows = conn.execute("SELECT name, kind, last_seen FROM keycloak_seen_names ORDER BY last_seen DESC, name "
                                "LIMIT ?", [limit]).fetchall()
        return [dict(zip(["name", "kind", "last_seen"], r)) for r in rows]

    def keycloak_start(self, names: Iterable[str]) -> Tuple[List[str], Dict[str, Set[str]]]:
        """What the mappings matching ``names`` (a sign-in's groups and realm roles, compared without case)
        give: (the starting roles, {client_id: roles} for the clients they name)."""
        lower = {n.lower() for n in names}
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT m.kc_name, r.name, mc.client_id FROM keycloak_role_mappings m JOIN roles r ON r.id = m.role_id "
                "LEFT JOIN keycloak_mapping_clients mc ON mc.mapping_id = m.id "
                "LEFT JOIN clients c ON c.id = mc.client_id").fetchall()
        roles: Set[str] = set()
        clients: Dict[str, Set[str]] = {}
        for kc_name, role, cid in rows:
            if kc_name.lower() in lower and role in KEYCLOAK_ROLES:
                roles.add(role)
                if cid:
                    clients.setdefault(cid, set()).add(role)
        return sorted(roles), clients

    def start_keycloak_user(self, user_id: str, clients: Dict[str, Set[str]]) -> List[Tuple[str, List[str]]]:
        """Put an account its first sign-in made on the clients its mappings name, with their roles; the
        first is its default client. From then on its clients and roles are TIDE's. Returns what it got."""
        done: List[Tuple[str, List[str]]] = []
        with self.get_shared_connection() as conn:
            role_ids = dict(conn.execute("SELECT name, id FROM roles").fetchall())
            has_default = bool(conn.execute(
                "SELECT 1 FROM user_clients WHERE user_id = ? AND is_default", [user_id]).fetchone())
            for cid in sorted(clients):
                conn.execute("INSERT INTO user_clients (user_id, client_id, is_default) VALUES (?, ?, ?) "
                             "ON CONFLICT DO NOTHING", [user_id, cid, not has_default])
                has_default = True
                for role in sorted(clients[cid]):
                    conn.execute("INSERT INTO user_roles (user_id, client_id, role_id) VALUES (?, ?, ?) "
                                 "ON CONFLICT DO NOTHING", [user_id, cid, role_ids[role]])
                done.append((cid, sorted(clients[cid])))
        return done

    def note_keycloak_defaults(self, user_id: str, roles: Iterable[str]) -> None:
        """Remember the starting role a user's Keycloak groups give, as of their last sign-in."""
        value = ",".join(sorted(roles))
        with self.get_shared_connection() as conn:
            if conn.execute("SELECT 1 FROM keycloak_user_defaults WHERE user_id = ?", [user_id]).fetchone():
                conn.execute("UPDATE keycloak_user_defaults SET roles = ?, updated_at = now() WHERE user_id = ? "
                             "AND roles IS DISTINCT FROM ?", [value, user_id, value])
            else:
                conn.execute("INSERT INTO keycloak_user_defaults (user_id, roles) VALUES (?, ?)", [user_id, value])

    def keycloak_defaults(self) -> Dict[str, List[str]]:
        """{user_id: the starting roles their Keycloak groups gave at their last sign-in}."""
        with self.get_shared_connection() as conn:
            if not conn.execute("SELECT 1 FROM duckdb_tables() WHERE table_name = 'keycloak_user_defaults'").fetchone():
                return {}
            return {uid: [r for r in (roles or "").split(",") if r]
                    for uid, roles in conn.execute("SELECT user_id, roles FROM keycloak_user_defaults").fetchall()}

    # --- ROLE TEMPLATES (app.services.permissions) ---

    def _role_ids(self, conn) -> Dict[str, str]:
        return dict(conn.execute("SELECT name, id FROM roles").fetchall())

    def get_role_access(self, client_id: str) -> Dict[Tuple[str, str], str]:
        """A client's Role Templates: {(role name, group): access}. A group with no row is none."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT r.name, ra.perm_group, ra.access FROM role_access ra JOIN roles r ON r.id = ra.role_id "
                "WHERE ra.client_id = ?", [client_id]).fetchall()
        return {(name, group): access for name, group, access in rows}

    def get_role_defaults(self) -> Dict[Tuple[str, str], str]:
        """The install-wide defaults new clients start with: {(role name, group): access}."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT r.name, d.perm_group, d.access FROM role_access_defaults d "
                "JOIN roles r ON r.id = d.role_id").fetchall()
        return {(name, group): access for name, group, access in rows}

    def _editable_role(self, conn, role_id: str) -> Optional[str]:
        """The role's name when Role Templates set it (ENGINEER, ANALYST, SIM_ADMIN), else None."""
        from app.services.permissions import EDITABLE_ROLES
        row = conn.execute("SELECT name FROM roles WHERE id = ?", [role_id]).fetchone()
        return row[0] if row and row[0] in EDITABLE_ROLES else None

    def set_role_access(self, client_id: str, role_id: str, group: str, access: str) -> Optional[str]:
        """Set one role's access to one group on a client. Returns the role's name, or None when it
        can't be set there (ADMIN and SUPPORT are TIDE's, or no such group or access). Clears what
        Diagnostics listed about that group from the upgrade to permission groups."""
        from app.services import permissions
        if not permissions.clean(group, access):
            return None
        with self.get_shared_connection() as conn:
            role = self._editable_role(conn, role_id)
            if not role:
                return None
            key = [client_id, role_id, group]
            if conn.execute("SELECT 1 FROM role_access WHERE client_id = ? AND role_id = ? AND perm_group = ?", key).fetchone():
                conn.execute("UPDATE role_access SET access = ? WHERE client_id = ? AND role_id = ? AND perm_group = ?",
                             [access, *key])
            else:
                conn.execute("INSERT INTO role_access (client_id, role_id, perm_group, access) VALUES (?, ?, ?, ?)",
                             [*key, access])
            conn.execute("DELETE FROM role_access_upgrade WHERE client_id = ? AND role_id = ? AND perm_group = ?", key)
        return role

    def set_role_default(self, role_id: str, group: str, access: str) -> Optional[str]:
        """Set one role's default access to one group, for clients made from now on. Returns the role's
        name, or None when it can't be set (as set_role_access)."""
        from app.services import permissions
        if not permissions.clean(group, access):
            return None
        with self.get_shared_connection() as conn:
            role = self._editable_role(conn, role_id)
            if not role:
                return None
            if conn.execute("SELECT 1 FROM role_access_defaults WHERE role_id = ? AND perm_group = ?", [role_id, group]).fetchone():
                conn.execute("UPDATE role_access_defaults SET access = ? WHERE role_id = ? AND perm_group = ?",
                             [access, role_id, group])
            else:
                conn.execute("INSERT INTO role_access_defaults (role_id, perm_group, access) VALUES (?, ?, ?)",
                             [role_id, group, access])
        return role

    @staticmethod
    def seed_role_access(conn, client_id: str) -> None:
        """A client's Role Templates as the defaults (a new client, or Reset to defaults). Replaces any it had."""
        conn.execute("DELETE FROM role_access WHERE client_id = ?", [client_id])
        conn.execute("INSERT INTO role_access (client_id, role_id, perm_group, access) "
                     "SELECT ?, role_id, perm_group, access FROM role_access_defaults", [client_id])
        conn.execute("DELETE FROM role_access_upgrade WHERE client_id = ?", [client_id])

    def reset_role_access(self, client_id: str) -> None:
        with self.get_shared_connection() as conn:
            self.seed_role_access(conn, client_id)

    def get_user_permissions(self, user_id: str, client_id: str) -> Dict[str, Dict[str, bool]]:
        """What the user's roles on this client allow, group by group: {group: {can_read, can_write}},
        the most any of their roles has. ADMIN's full access isn't here (User.can_read and can_write
        give it); SUPPORT has no group."""
        from app.services import permissions
        roles = self.get_user_roles(user_id, client_id=client_id)
        if not roles or not client_id:
            return {}
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT ra.perm_group, ra.access FROM role_access ra JOIN roles r ON r.id = ra.role_id "
                f"WHERE ra.client_id = ? AND r.name IN ({', '.join('?' for _ in roles)})",
                [client_id, *roles]).fetchall()
        held: Dict[str, List[str]] = {}
        for group, access in rows:
            held.setdefault(group, []).append(access)
        return {group: permissions.flags(permissions.strongest(accesses)) for group, accesses in held.items()}

    # --- VALIDATION DATA ---
    # One row per rule id in the tenant's ``checkedRule`` table; ``rule_name`` is kept for
    # readability. Rows written before ids were recorded have a NULL ``rule_id`` and match
    # by name until a rule with that name shows up and they are bound to its id.

    _checked_rule_ready: set = set()
    _rule_keys_ready: set = set()
    _origins_ready: set = set()

    def upstream_statuses(self, keys=None) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
        """Each rule's upstream status (``rule_origins.statuses``) in the active tenant, of ``keys``
        or all. Once per tenant DB per process (a sync does both again), rules synced before origins
        were tracked are matched, and Elastic updates that change nothing are settled, as after an
        upgrade of TIDE brings newer Elastic rules."""
        from app.services import rule_origins, rule_updates
        from app.services.tenant_manager import get_tenant_db_path
        with self.get_connection() as conn:
            tenant = get_tenant_db_path()
            if tenant not in self._origins_ready:
                try:
                    rule_origins.backfill(conn)
                    rule_updates.settle_unchanged(conn)
                except Exception:
                    logger.warning("Rule origin backfill failed", exc_info=True)
                self._origins_ready.add(tenant)
            return rule_origins.statuses(conn, keys)

    def _ensure_rule_key_columns(self, conn) -> None:
        """Add detection_rules.kibana_rule_id / rule_language / rule_type / rule_updated_at and fill
        them for rows written before they existed, once per tenant DB per process. A row whose JSON
        has no rule_id or type gets '', so the backfill never runs over the same rows twice; one with
        no updated_at keeps NULL, and only rows that have one are written."""
        from app.services.tenant_manager import get_tenant_db_path
        key = get_tenant_db_path()
        if key in self._rule_keys_ready:
            return
        from app.services import rule_facts
        try:
            conn.execute("ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS kibana_rule_id VARCHAR")
            conn.execute("ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS rule_language VARCHAR")
            conn.execute("ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS rule_type VARCHAR")
            conn.execute("ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS rule_updated_at TIMESTAMP")
            rule_facts.ensure_columns(conn)
            conn.execute(RULE_KEY_BACKFILL_SQL)
            conn.execute(RULE_TYPE_BACKFILL_SQL)
            conn.execute(RULE_UPDATED_BACKFILL_SQL)
        except duckdb.CatalogException:
            return   # no detection_rules here yet: the first sync creates it with the columns
        # The facts of rules stored before them (or by an older TIDE): start-up has usually done this.
        try:
            filled = rule_facts.fill(conn)
            if filled:
                logger.info("Rule facts worked out for %d stored rule(s)", filled)
        except Exception:  # noqa: BLE001 - tried again at the next start-up; readers have the JSON meanwhile
            logger.warning("Could not work out the facts of stored rules", exc_info=True)
        self._rule_keys_ready.add(key)

    def _ensure_checked_rule(self, conn) -> None:
        """Add ``checkedRule.rule_id`` and bind name-only rows to rule ids, once per tenant DB per process."""
        from app.services.tenant_manager import get_tenant_db_path
        key = get_tenant_db_path()
        if key in self._checked_rule_ready:
            return
        conn.execute("ALTER TABLE checkedRule ADD COLUMN IF NOT EXISTS rule_id VARCHAR")
        self._bind_checked_rule_ids(conn)
        self._checked_rule_ready.add(key)

    def _bind_checked_rule_ids(self, conn) -> None:
        """Key validation rows by :func:`validation_key`.

        Rows keyed by a TIDE (saved-object) id move to the rule's Kibana ``rule_id``; when several
        rows collapse onto one key the newest is kept. Name-only rows get the key of every rule with
        that name. Rows with no matching rule stay as they are.
        """
        try:
            conn.execute(
                f"UPDATE checkedRule SET rule_id = m.k FROM "
                f"(SELECT DISTINCT rule_id AS tide_id, {VALIDATION_KEY_SQL} AS k FROM detection_rules) m "
                f"WHERE checkedRule.rule_id = m.tide_id AND m.k <> m.tide_id"
            )
            conn.execute(
                "DELETE FROM checkedRule WHERE rule_id IS NOT NULL AND rowid NOT IN "
                "(SELECT arg_max(rowid, last_checked_on) FROM checkedRule WHERE rule_id IS NOT NULL GROUP BY rule_id)"
            )
        except Exception:
            return  # no rules table yet (never synced)
        rows = conn.execute(
            "SELECT rule_name, last_checked_on, checked_by FROM checkedRule WHERE rule_id IS NULL"
        ).fetchall()
        if not rows:
            return
        ids_by_name: Dict[str, List[str]] = {}
        for key, name in conn.execute(
            f"SELECT DISTINCT {VALIDATION_KEY_SQL}, name FROM detection_rules"
        ).fetchall():
            ids_by_name.setdefault(name, []).append(key)
        have = {r[0] for r in conn.execute("SELECT rule_id FROM checkedRule WHERE rule_id IS NOT NULL").fetchall()}
        for name, checked_on, checked_by in rows:
            keys = ids_by_name.get(name)
            if not keys:
                continue
            conn.execute("DELETE FROM checkedRule WHERE rule_id IS NULL AND rule_name = ?", [name])
            for key in keys:
                if key in have:
                    continue
                conn.execute(
                    "INSERT INTO checkedRule (rule_id, rule_name, last_checked_on, checked_by) VALUES (?, ?, ?, ?)",
                    [key, name, checked_on, checked_by],
                )
                have.add(key)

    def _load_validation_data(self) -> Dict[str, Dict[str, str]]:
        """Return validation records for the active tenant, keyed by rule id (or by name for
        rows not yet bound to an id). Look records up with :func:`validation_for`."""
        try:
            with self.get_connection() as conn:
                self._ensure_checked_rule(conn)
                rows = conn.execute(
                    "SELECT rule_id, rule_name, strftime(last_checked_on, '%Y-%m-%dT%H:%M:%SZ'), checked_by "
                    "FROM checkedRule"
                ).fetchall()
        except Exception as exc:
            logger.error(f"Failed to load validation data: {exc}")
            return {}
        return {
            str(rule_id or name): {"last_checked_on": checked_on or "", "checked_by": checked_by or ""}
            for rule_id, name, checked_on, checked_by in rows
        }

    def save_validation(self, rule_id: str, rule_name: str, user_name: str):
        """Record that a rule was validated by *user_name* in the active tenant DB."""
        with self.get_connection() as conn:
            self._ensure_checked_rule(conn)
            conn.execute(
                "DELETE FROM checkedRule WHERE rule_id = ? OR (rule_id IS NULL AND rule_name = ?)",
                [str(rule_id), str(rule_name)],
            )
            conn.execute(
                "INSERT INTO checkedRule (rule_id, rule_name, last_checked_on, checked_by) VALUES (?, ?, ?, ?)",
                [str(rule_id), str(rule_name), datetime.utcnow(), user_name],
            )

    def import_validation_entries(
        self,
        entries: Dict[str, Any],
        overwrite: bool = False,
        checked_by_override: Optional[str] = None,
    ) -> Dict[str, int]:
        """Import ``{rule name: {last_checked_on, checked_by}}`` (the ``checkedRule.json`` shape)
        into the active tenant's ``checkedRule`` table. Manual, on-demand twin of
        :func:`app.services.tenant_manager.import_legacy_validation_file`, which only ever runs
        once automatically at startup; this can be re-run any time from Rule Health.

        Matches by rule name against every SIEM/space copy the active tenant currently has (a name
        can map to several rules). ``overwrite=False`` (the default, matching the startup import)
        only fills rules that have no validation yet. ``overwrite=True`` also replaces existing
        entries with the file's date. ``checked_by_override``, when given, is recorded instead of
        the file's own ``checked_by`` for every row this call writes — use it to attribute the
        import to whoever is running it rather than whatever name was in the file.

        A name with no matching rule in this tenant yet is kept as a name-only row (as the startup
        import does), so it binds automatically once such a rule appears.

        Returns ``{"added", "overwritten", "skipped", "unmatched", "invalid"}``.
        """
        added = overwritten = skipped = unmatched = invalid = 0
        with self.get_connection() as conn:
            self._ensure_checked_rule(conn)
            ids_by_name: Dict[str, List[str]] = {}
            for key, name in conn.execute(
                f"SELECT DISTINCT {VALIDATION_KEY_SQL}, name FROM detection_rules"
            ).fetchall():
                ids_by_name.setdefault(name, []).append(key)
            have_ids = {
                r[0] for r in conn.execute(
                    "SELECT rule_id FROM checkedRule WHERE rule_id IS NOT NULL"
                ).fetchall()
            }
            have_names = {
                r[0] for r in conn.execute(
                    "SELECT rule_name FROM checkedRule WHERE rule_id IS NULL"
                ).fetchall()
            }

            for name, rec in (entries or {}).items():
                if not isinstance(rec, dict):
                    invalid += 1
                    continue
                try:
                    checked_on = datetime.strptime(str(rec.get("last_checked_on", ""))[:19], "%Y-%m-%dT%H:%M:%S")
                except ValueError:
                    checked_on = None
                checked_by = checked_by_override or rec.get("checked_by") or "unknown"

                keys = ids_by_name.get(name)
                if not keys:
                    unmatched += 1
                    exists = name in have_names
                    if exists and not overwrite:
                        skipped += 1
                        continue
                    if exists:
                        conn.execute("DELETE FROM checkedRule WHERE rule_id IS NULL AND rule_name = ?", [name])
                        overwritten += 1
                    else:
                        added += 1
                    conn.execute(
                        "INSERT INTO checkedRule (rule_name, last_checked_on, checked_by) VALUES (?, ?, ?)",
                        [name, checked_on, checked_by],
                    )
                    have_names.add(name)
                    continue
                for key in keys:
                    exists = key in have_ids
                    if exists and not overwrite:
                        skipped += 1
                        continue
                    conn.execute("DELETE FROM checkedRule WHERE rule_id = ?", [key])
                    conn.execute(
                        "INSERT INTO checkedRule (rule_id, rule_name, last_checked_on, checked_by) VALUES (?, ?, ?, ?)",
                        [key, name, checked_on, checked_by],
                    )
                    have_ids.add(key)
                    if exists:
                        overwritten += 1
                    else:
                        added += 1
        return {"added": added, "overwritten": overwritten, "skipped": skipped,
                "unmatched": unmatched, "invalid": invalid}

    # --- RULE OPERATIONS ---
    
    def get_rules(
        self,
        filters: RuleFilters,
        thresholds: Optional[Tuple[int, int]] = None,
        client_id: Optional[str] = None,
        slim: bool = False,
    ) -> Tuple[List[DetectionRule], int, str]:
        """
        Get paginated list of detection rules with filters.
        Returns (rules, total_count, last_sync).

        ``slim``: leave out each rule's Kibana JSON; ``raw_data`` then holds only its ``rule_id`` and
        ``language`` (from the kibana_rule_id / rule_language columns). For lists of rules (the grid,
        the metrics); anything showing or editing one rule's query, fields or JSON must not use it.

        ``thresholds`` carries an optional ``(amber_weeks, expired_weeks)``
        tuple resolved by :meth:`get_client_validation_thresholds`. When
        omitted each rule's validation status uses the global defaults.
        """
        with self.get_connection() as conn:
            self._ensure_rule_key_columns(conn)
            # Base query
            query = "SELECT * FROM detection_rules WHERE 1=1"
            params = []

            # Tenant isolation: restrict to the client's mapped
            # (siem_id, space) pairs. Composite predicate is mandatory —
            # filtering by space alone leaks rules across SIEMs that share a
            # Kibana space name (CLAUDE.md \u00a78.2 g4 / \u00a78.3).
            if filters.allowed_scopes is not None:
                if not filters.allowed_scopes:
                    query += " AND COALESCE(deprecated, false) = true"
                else:
                    frag, scope_params = _scope_predicate(filters.allowed_scopes)
                    query += f" AND ({frag} OR COALESCE(deprecated, false) = true)"
                    params.extend(scope_params)
            
            # Apply filters. The SIEM filter is one destination: siem_id AND space, never the
            # space name alone (CLAUDE.md §6). A value without a siem_id matches nothing.
            if filters.space:
                query += " AND siem_id = ? AND LOWER(space) = LOWER(?)"
                params.extend([filters.siem_id or "", filters.space])
                if not filters.state:
                    # With no State chosen, a SIEM means "what is actually there now": a
                    # deprecated leftover is only a record that the rule USED to be here. Picking
                    # Deprecated (or SIEM offline) in State asks for those rows explicitly.
                    query += " AND COALESCE(deprecated, false) = false"
            
            if filters.enabled is not None:
                query += " AND enabled = ?"
                params.append(1 if filters.enabled else 0)
            
            if filters.severity:
                query += " AND severity = ?"
                params.append(filters.severity.value)
            
            if filters.min_score is not None:
                query += " AND score >= ?"
                params.append(filters.min_score)
            
            if filters.max_score is not None:
                query += " AND score <= ?"
                params.append(filters.max_score)

            # Type and Language, from their columns (rule_json_keys) so the JSON isn't read. A rule
            # with no type is a custom query, as DetectionRule.rule_type has it; "kql" is KQL.
            if filters.rule_type:
                query += f" AND COALESCE(NULLIF(rule_type, ''), 'query') IN ({', '.join('?' for _ in filters.rule_type)})"
                params.extend(filters.rule_type)
            if filters.language:
                languages = list(filters.language) + (["kql"] if "kuery" in filters.language else [])
                query += f" AND LOWER(COALESCE(rule_language, '')) IN ({', '.join('?' for _ in languages)})"
                params.extend(languages)

            # Last updated: when Kibana last changed the rule, from its column (rule_json_keys). A rule
            # with no date fails either end, so a range leaves it out.
            if filters.updated_from is not None:
                query += " AND rule_updated_at >= ?"
                params.append(filters.updated_from)
            if filters.updated_to is not None:
                query += " AND rule_updated_at <= ?"
                params.append(filters.updated_to)

            # Apply search filter IN SQL (not post-fetch) so pagination works correctly
            if filters.search:
                cond, search_params = SearchQuery(filters.search).sql(*RULE_SEARCH_COLUMNS)
                query += f" AND {cond}"
                params.extend(search_params)
            
            # Get total count before pagination
            count_query = query.replace("SELECT *", "SELECT COUNT(*)")
            total = conn.execute(count_query, params).fetchone()[0]

            # Build effective sort specification from independent sort selectors
            # and fall back to legacy sort_by when no independent sort is set.
            # Only ONE selector should ever be non-empty at a time — the UI
            # clears sibling sort selects whenever the operator picks a new
            # one, so "last selected wins" instead of the old behaviour where
            # every active selector stacked together in a fixed field order.
            sort_spec = []
            if (filters.sort_score or "") in ("asc", "desc"):
                sort_spec.append(("score", filters.sort_score))
            if (filters.sort_validated or "") in ("asc", "desc"):
                sort_spec.append(("validated", filters.sort_validated))
            if (filters.sort_name or "") in ("asc", "desc"):
                sort_spec.append(("name", filters.sort_name))
            if (filters.sort_updated or "") in ("asc", "desc"):
                sort_spec.append(("updated", filters.sort_updated))

            if not sort_spec:
                legacy_map = {
                    "score_asc": [("score", "asc")],
                    "score_desc": [("score", "desc")],
                    "validated_desc": [("validated", "desc")],
                    "validated_asc": [("validated", "asc")],
                    "name_asc": [("name", "asc")],
                    "name_desc": [("name", "desc")],
                }
                sort_spec = legacy_map.get(filters.sort_by, [("score", "desc")])
            
            # Check if sorting by validation date (Python-side sort needed)
            is_validation_sort = any(field == "validated" for field, _ in sort_spec)

            # ``state`` (live/offline/deprecated) and the validated-timestamp
            # range are not plain DB columns — offline comes from
            # siem_space_status and the validated date from the JSON
            # validation file — so both
            # require a Python-side pass after row hydration, same as the
            # validation-date sort above.
            needs_state_filter = bool(filters.state)
            needs_validated_range = (filters.validated_from is not None or filters.validated_to is not None
                                     or bool(filters.validation))
            needs_upstream_filter = bool(filters.upstream)
            needs_tuning_filter = bool(filters.tuning)
            needs_post_filter = needs_state_filter or needs_validated_range or needs_upstream_filter or needs_tuning_filter
            fetch_all = is_validation_sort or needs_post_filter
            
            # Apply sorting (DB-side for DB columns)
            # Use COALESCE to eliminate NULL-handling edge cases across DuckDB versions
            if not is_validation_sort:
                order_parts = []
                for field, direction in sort_spec:
                    dir_sql = "DESC" if direction == "desc" else "ASC"
                    if field == "score":
                        order_parts.append(f"COALESCE(score, 0) {dir_sql}")
                    elif field == "name":
                        order_parts.append(f"COALESCE(name, '') {dir_sql}")
                    elif field == "updated":   # rules with no date after the dated ones, either way
                        order_parts.append(f"rule_updated_at {dir_sql} NULLS LAST")
                if not any(field == "name" for field, _ in sort_spec):
                    order_parts.append("COALESCE(name, '') ASC")
                query += f" ORDER BY {', '.join(order_parts)}"
            
            if slim:   # after the count, which is derived from "SELECT *"
                from app.services import rule_facts
                query = query.replace("SELECT * FROM detection_rules",
                                      f"SELECT * EXCLUDE (raw_data, {', '.join(rule_facts.KEPT_NAMES)}) "
                                      "FROM detection_rules", 1)
            if not fetch_all:
                # Pagination (DB-side); otherwise fetch ALL matching rows for Python-side sort/filter
                offset = (filters.page - 1) * filters.page_size
                query += f" LIMIT {filters.page_size} OFFSET {offset}"
            # Plain rows, not a DataFrame: building one and walking it with iterrows() cost more
            # than the query for a large client.
            cur = conn.execute(query, params)
            columns = [d[0] for d in cur.description]
            rows = [dict(zip(columns, values)) for values in cur.fetchall()]

            # Get last sync time
            stamps = [r["last_updated"] for r in rows if isinstance(r.get("last_updated"), datetime)]
            last_sync = max(stamps).strftime("%Y-%m-%d %H:%M") if stamps else "Never"
        
        # Convert to models (search already applied in SQL)
        validation_data = self._load_validation_data()
        rules = []
        threshold_cache: Dict[Tuple[str, str], Tuple[int, int]] = {}

        for row in rows:
            try:
                rule = self._row_to_rule(
                    row,
                    validation_data,
                    thresholds,
                    client_id=client_id,
                    threshold_cache=threshold_cache,
                )
                rules.append(rule)
            except Exception as e:
                space = row.get('space', '?')
                logger.warning(f"Skipping rule {rule_label(row.get('name'), row.get('rule_id'))} (space={space}): {e}")

        # Post-filter by state and/or validated-date range (see fetch_all above).
        if needs_post_filter:
            if needs_validated_range:
                wanted_validation = set(filters.validation)
                rules = [
                    r for r in rules
                    if (not wanted_validation or r.validation_status in wanted_validation)
                    and in_validated_range(r, filters.validated_from, filters.validated_to, wanted_validation)
                ]
            if needs_state_filter:
                # Deprecated (not found at the last good sync), else offline (its SIEM failed the
                # reachability check before the last sync, so the row is kept from cache), else live.
                # A live rule is "linked" when it has a copy linked in rule_links, else "unlinked":
                # the four match the card's badge, so each rule is in exactly one. Linked to narrows Linked.
                wanted_states = set(normalize_rule_states(filters.state))
                offline = self.get_offline_scopes()
                links = self.rule_link_destinations() if wanted_states & {"linked", "unlinked"} else {}
                linked_to = filters.linked_to if "linked" in wanted_states else None
                rules = [r for r in rules if rule_badge(r, offline, links, linked_to) in wanted_states]
            if needs_upstream_filter:
                # Against the Elastic or Sigma rule each came from (rule_origins); "own" = neither.
                from app.services.rule_origins import filter_value, filter_values
                wanted_upstream = set(filter_values(filters.upstream))
                upstream = self.upstream_statuses()
                rules = [r for r in rules
                         if filter_value(upstream.get((r.rule_id, r.siem_id, r.space))) in wanted_upstream]
            if needs_tuning_filter:
                # Marked for tuning, or tuned lately (rule_tuning): any of those picked.
                tuning = self.tuning_states(client_id)
                wanted_tuning = [tuning.get(t, set()) for t in filters.tuning]
                rules = [r for r in rules if any((r.rule_id, r.siem_id, r.space) in keys for keys in wanted_tuning)]
            total = len(rules)
        
        # Python-side sort for any order involving validation date.
        if fetch_all:
            # Name is the tie-break, so it goes first; later (stable) sorts keep it within ties.
            if not any(field == "name" for field, _ in sort_spec):
                rules.sort(key=lambda r: str(getattr(r, "name", "") or "").lower())
            for field, direction in reversed(sort_spec):
                reverse = direction == "desc"
                if field == "validated":
                    rules.sort(key=lambda r: r.validation_date or datetime.min, reverse=reverse)
                    # Never-validated rules have no date: keep them last in both directions.
                    rules[:] = [r for r in rules if r.validation_date] + [r for r in rules if not r.validation_date]
                elif field == "score":
                    rules.sort(key=lambda r: int(getattr(r, "score", 0) or 0), reverse=reverse)
                elif field == "name":
                    rules.sort(key=lambda r: str(getattr(r, "name", "") or "").lower(), reverse=reverse)

            # Manual pagination
            offset = (filters.page - 1) * filters.page_size
            rules = rules[offset:offset + filters.page_size]
        
        return rules, total, last_sync
    
    def get_existing_rule_keys(self) -> set:
        """Get set of (rule_id, siem_id, space) tuples for all rules in the database.
        Used for lazy mapping: skip Elasticsearch mapping checks for known rules.
        Keyed by ``(siem_id, space)`` since 4.1.12 (Migration 44) — the same Elastic
        prebuilt rule_id can legitimately exist in multiple spaces of the SAME
        SIEM (e.g. a base rule cloned to ``one`` and ``two`` for different
        promotion routes), and these now have distinct rows under the
        ``(rule_id, siem_id, space)`` PK."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT rule_id, siem_id, space FROM detection_rules"
            ).fetchall()
            return {(r[0], r[1], r[2]) for r in rows}

    def get_rule_by_id(self, rule_id: str, space: str = "default",
                       siem_id: Optional[str] = None,
                       thresholds: Optional[Tuple[int, int]] = None,
                       client_id: Optional[str] = None) -> Optional[DetectionRule]:
        """Get a single rule by ID and space.

        Since 4.0.13, ``siem_id`` may be supplied to scope the lookup to a
        specific SIEM. When omitted, the lookup falls back to (rule_id, space)
        and emits a debug log noting the result may be ambiguous if multiple
        SIEMs share the space name. If multiple rows match in fallback mode the
        first row is returned (matches pre-4.0.13 behaviour).
        """
        with self.get_connection() as conn:
            if siem_id is not None:
                result = conn.execute(
                    "SELECT * FROM detection_rules "
                    "WHERE rule_id = ? AND space = ? AND siem_id = ?",
                    [rule_id, space, siem_id]
                ).fetchone()
            else:
                result = conn.execute(
                    "SELECT * FROM detection_rules WHERE rule_id = ? AND space = ? "
                    "LIMIT 1",
                    [rule_id, space]
                ).fetchone()

            if result:
                columns = [desc[0] for desc in conn.description]
                row = dict(zip(columns, result))
                validation_data = self._load_validation_data()
                return self._row_to_rule(
                    row,
                    validation_data,
                    thresholds,
                    client_id=client_id,
                )

        return None

    def set_rule_deprecated(
        self,
        rule_id: str,
        siem_id: str,
        space: str,
        deprecated: bool,
    ) -> bool:
        """Archive or restore one tenant rule without touching Elastic."""
        with self.get_connection() as conn:
            updated = conn.execute(
                "UPDATE detection_rules SET deprecated = ? "
                "WHERE rule_id = ? AND siem_id = ? AND space = ? RETURNING rule_id",
                [deprecated, rule_id, siem_id, space],
            ).fetchone()
        return updated is not None

    def update_cached_rule(
        self,
        rule_id: str,
        siem_id: str,
        space: str,
        payload: Dict[str, Any],
    ) -> bool:
        """Update a TIDE-only rule cache row without contacting Elastic."""
        raw_json = json.dumps(payload, default=str)
        name = payload.get("name")
        severity = payload.get("severity")
        enabled = payload.get("enabled")
        mitre_ids = payload.get("mitre_ids") or []
        kibana_rule_id, rule_language, rule_type, rule_updated_at = rule_json_keys(payload)
        with self.get_connection() as conn:
            self._ensure_rule_key_columns(conn)
            row = conn.execute(
                "UPDATE detection_rules SET name = COALESCE(?, name), "
                "severity = COALESCE(?, severity), enabled = COALESCE(?, enabled), "
                "mitre_ids = ?, raw_data = ?, kibana_rule_id = ?, rule_language = ?, rule_type = ?, "
                "rule_updated_at = ?, last_updated = now() "
                "WHERE rule_id = ? AND siem_id = ? AND space = ? RETURNING rule_id",
                [name, severity, enabled, mitre_ids, raw_json, kibana_rule_id, rule_language, rule_type,
                 rule_updated_at, rule_id, siem_id, space],
            ).fetchall()
            if row:
                from app.services import rule_facts
                rule_facts.refresh(conn, [(rule_id, siem_id, space)])
        return bool(row)

    @staticmethod
    def record_rule_removals(conn, where: str, params: list, message: str, client_id: str = None,
                             actor: str = None) -> None:
        """Record, in each rule's history, that the rules ``DELETE FROM detection_rules WHERE
        <where>`` is about to remove are going, and whether each was enabled, so figures for an
        earlier day still count a rule while it existed. Call it just before that delete, on its
        connection. Never raises: the history is a record of the removal, not a condition of it."""
        try:
            conn.execute(
                "INSERT INTO rule_lifecycle_history (rule_id, siem_id, space, client_id, action, actor_name, detail) "
                "SELECT rule_id, siem_id, space, COALESCE(client_id, ?), 'deleted', ?, "
                "       json_object('message', ?, 'enabled', COALESCE(CAST(enabled AS BOOLEAN), false)) "
                f"FROM detection_rules WHERE {where}",
                [client_id or "", actor, message] + list(params),
            )
        except Exception:
            logger.warning("Could not record removed rules in their history (%s)", message, exc_info=True)

    def delete_rule(self, rule_id: str, siem_id: str, space: str, remove_links: bool = False) -> bool:
        """Permanently delete one rule from TIDE only. ``remove_links=True`` also deletes any
        rule_links row this rule was part of (on either side) -- otherwise the other side of any
        link is left pointing at a rule that no longer exists (shown as "Deleted rule" there).
        Its Rule Monitoring findings are resolved with it, as a sync resolves those of a rule gone
        from Kibana, so it leaves Rule Monitoring's list at once."""
        with self.get_connection() as conn:
            if remove_links:
                conn.execute(
                    "DELETE FROM rule_links WHERE "
                    "(rule_a_id = ? AND siem_a_id = ? AND space_a = ?) OR "
                    "(rule_b_id = ? AND siem_b_id = ? AND space_b = ?)",
                    [rule_id, siem_id, space, rule_id, siem_id, space],
                )
            deleted = conn.execute(
                "DELETE FROM detection_rules "
                "WHERE rule_id = ? AND siem_id = ? AND space = ? RETURNING name",
                [rule_id, siem_id, space],
            ).fetchone()
            from app.services import rule_issues, rule_origins
            rule_origins.ensure(conn)
            conn.execute("DELETE FROM rule_origins WHERE rule_id = ? AND siem_id = ? AND space = ?",
                         [rule_id, siem_id, space])
            try:
                rule_issues.refresh(self, conn, rule_keys={(rule_id, siem_id, space)})
            except Exception:  # noqa: BLE001 - the delete stands; the next sync resolves them
                logger.exception("Rule Monitoring not updated for deleted rule %s in %s/%s",
                                 rule_label(deleted[0] if deleted else "", rule_id), siem_label(siem_id), space)
        return deleted is not None

    def replace_rule_id(
        self,
        old_rule_id: str,
        new_rule_id: str,
        siem_id: str,
        space: str,
    ) -> bool:
        """Replace a cached rule ID while retaining the original source ID."""
        if not old_rule_id or not new_rule_id or old_rule_id == new_rule_id:
            return True
        with self.get_connection() as conn:
            existing = conn.execute(
                "SELECT 1 FROM detection_rules WHERE rule_id = ? "
                "AND siem_id = ? AND space = ? LIMIT 1",
                [new_rule_id, siem_id, space],
            ).fetchone()
            if existing:
                conn.execute(
                    "DELETE FROM detection_rules WHERE rule_id = ? "
                    "AND siem_id = ? AND space = ?",
                    [old_rule_id, siem_id, space],
                )
                return True
            updated = conn.execute(
                "UPDATE detection_rules SET rule_id = ?, "
                "source_rule_id = COALESCE(source_rule_id, ?) "
                "WHERE rule_id = ? AND siem_id = ? AND space = ? RETURNING rule_id",
                [new_rule_id, old_rule_id, old_rule_id, siem_id, space],
            ).fetchone()
        return updated is not None

    def remap_rule_references(
        self,
        old_rule_id: str,
        new_rule_id: str,
        client_id: str,
        old_siem_id: str,
        old_space: str,
        new_siem_id: str,
        new_space: str,
        actor: Optional[str] = None,
    ) -> int:
        """A true Move's remap (CLAUDE.md §6): the baseline mappings that name the old rule *at its old
        destination* now name the new rule at its new one, and the old row is kept, deprecated. Each
        mapping keeps its id, where it is applied and its history, and the move is added to that
        technique's history. Mappings at any other destination (a live copy of the same rule_id) and
        those with no destination recorded are left alone. Runs when only the destination changes too:
        Kibana keeps a rule's rule_id when it is moved. Returns how many mappings moved."""
        from app.inventory_engine import relink_step_detection
        old_space, new_space = old_space or "default", new_space or "default"
        if not old_rule_id or not new_rule_id or not old_siem_id or not new_siem_id:
            return 0
        if (old_rule_id, old_siem_id, old_space) == (new_rule_id, new_siem_id, new_space):
            return 0
        with self.get_connection() as conn:
            conn.execute("BEGIN TRANSACTION")
            try:
                old_exists = conn.execute(
                    "SELECT 1 FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                    [old_rule_id, old_siem_id, old_space],
                ).fetchone()
                if not old_exists:
                    conn.execute("ROLLBACK")
                    return 0
                mappings = [r[0] for r in conn.execute(
                    "SELECT id FROM step_detections WHERE rule_ref = ? AND siem_id = ? "
                    "AND COALESCE(space, 'default') = ?",
                    [old_rule_id, old_siem_id, old_space],
                ).fetchall()]
                for detection_id in mappings:
                    relink_step_detection(detection_id, rule_ref=new_rule_id, siem_id=new_siem_id, space=new_space,
                                          actor=actor, client_id=client_id, conn=conn)
                # What people recorded on the rule, and its marks for tuning, go with it as its mappings do
                # (rule_tuning); a copy leaves them with the source.
                tables = {r[0] for r in conn.execute("SELECT table_name FROM duckdb_tables() "
                                                     "WHERE database_name = current_database()").fetchall()}
                for table in ("rule_tuning_marks", "rule_tuning_effects"):
                    if table in tables:
                        conn.execute(f"UPDATE {table} SET rule_id = ?, siem_id = ?, space = ? "
                                     "WHERE rule_id = ? AND siem_id = ? AND space = ?",
                                     [new_rule_id, new_siem_id, new_space, old_rule_id, old_siem_id, old_space])
                conn.execute(
                    "UPDATE detection_rules SET deprecated = true "
                    "WHERE rule_id = ? AND siem_id = ? AND space = ?",
                    [old_rule_id, old_siem_id, old_space],
                )
                conn.execute("COMMIT")
                return len(mappings)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    # Tables keyed by a rule's (rule_id, siem_id, space): (table, id column, siem column, space column).
    _RULE_KEY_COLUMNS = (
        ("detection_rules", "rule_id", "siem_id", "space"),
        ("rule_lifecycle_history", "rule_id", "siem_id", "space"),
        ("rule_score_history", "rule_id", "siem_id", "space"),
        ("rule_search_time_samples", "rule_id", "siem_id", "space"),
        ("rule_origins", "rule_id", "siem_id", "space"),
        ("logical_rule_members", "rule_id", "siem_id", "space"),
        ("rule_links", "rule_a_id", "siem_a_id", "space_a"),
        ("rule_links", "rule_b_id", "siem_b_id", "space_b"),
        ("rule_migrations", "source_rule_id", "source_siem_id", "source_space"),
        ("rule_migrations", "target_rule_id", "target_siem_id", "target_space"),
        ("rule_migrations", "master_rule_id", "master_siem_id", "master_space"),
        ("step_detections", "rule_ref", "siem_id", "space"),
        ("rule_issues", "rule_id", "siem_id", "space"),
        ("rule_issue_history", "rule_id", "siem_id", "space"),
        ("rule_issue_mutes", "rule_id", "siem_id", "space"),
        ("rule_tuning_marks", "rule_id", "siem_id", "space"),
        ("rule_tuning_effects", "rule_id", "siem_id", "space"),
    )

    def rekey_rule(self, old_rule_id: str, new_rule_id: str, siem_id: str, space: str,
                   object_id: Optional[str] = None) -> None:
        """Move everything TIDE holds for the rule ``old_rule_id`` at one destination to
        ``new_rule_id`` there, when Kibana now holds the rule under a new rule id: the rule row, its
        history, scores, origin, links and the baseline mappings made at this destination. Copies of
        the rule at other destinations keep the old id and everything that is theirs. Its
        validation is copied, since validation is shared by every copy with the same rule id.
        The stored rule takes the new rule id and ``object_id`` (Kibana's saved-object id for it), so
        a refresh finds it in Kibana rather than the deleted original."""
        with self.get_connection() as conn:
            tables = {r[0] for r in conn.execute("SELECT table_name FROM duckdb_tables() "
                                                   "WHERE database_name = current_database()").fetchall()}
            conn.execute("BEGIN TRANSACTION")
            try:
                for table, id_col, siem_col, space_col in self._RULE_KEY_COLUMNS:
                    if table in tables:
                        conn.execute(f"UPDATE {table} SET {id_col} = ? WHERE {id_col} = ? AND {siem_col} = ? "
                                     f"AND COALESCE({space_col}, 'default') = ?", [new_rule_id, old_rule_id, siem_id, space])
                patch = {"rule_id": new_rule_id, **({"id": object_id} if object_id else {})}
                conn.execute("UPDATE detection_rules SET raw_data = json_merge_patch(raw_data, ?::JSON), "
                             "kibana_rule_id = ? WHERE rule_id = ? AND siem_id = ? AND space = ?",
                             [json.dumps(patch), new_rule_id, new_rule_id, siem_id, space])
                if "checkedRule" in tables:
                    conn.execute("INSERT INTO checkedRule (rule_name, last_checked_on, checked_by, rule_id) "
                                 "SELECT rule_name, last_checked_on, checked_by, ? FROM checkedRule WHERE rule_id = ? "
                                 "AND NOT EXISTS (SELECT 1 FROM checkedRule WHERE rule_id = ?)",
                                 [new_rule_id, old_rule_id, new_rule_id])
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            from app.services import rule_facts
            rule_facts.refresh(conn, [(new_rule_id, siem_id, space)])

    def note_rule_recreated(self, client_id: str, rule_id: str, siem_id: str, space: str,
                            old_object_id: Optional[str], new_object_id: str, actor_name: Optional[str] = None,
                            actor_user_id: Optional[str] = None, why: Optional[str] = None) -> None:
        """Kibana deleted and re-created a rule (same rule_id, new saved-object id): because its stored
        API key couldn't be decrypted (elastic_helper._put_rule), or, as ``why`` says, because it
        became another type of rule (elastic_helper._retype_rule). TIDE keys rules by rule_id, so its
        mappings, links and validation still match. What carries the saved-object id moves to the new
        one, at this destination only: the stored JSON's id, search-time samples, and mappings recorded
        by that id before destinations were (Migration 77). The rule's history says what happened."""
        from app.services.tenant_manager import tenant_context_for
        with tenant_context_for(client_id), self.get_connection() as conn:
            row = conn.execute("SELECT raw_data, name FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                               [rule_id, siem_id, space]).fetchone()
            if row and row[0]:
                try:
                    raw = json.loads(row[0]) if isinstance(row[0], str) else dict(row[0])
                    raw["id"] = new_object_id
                    conn.execute("UPDATE detection_rules SET raw_data = ? WHERE rule_id = ? AND siem_id = ? AND space = ?",
                                 [json.dumps(raw), rule_id, siem_id, space])
                    from app.services import rule_facts
                    rule_facts.refresh(conn, [(rule_id, siem_id, space)])
                except (TypeError, ValueError):
                    logger.warning("Rule %s: stored JSON unreadable; the next sync refreshes it", rule_label(row[1], rule_id))
            if old_object_id:
                self._ensure_search_time_table(conn)
                conn.execute("UPDATE rule_search_time_samples SET rule_id = ? WHERE rule_id = ? AND siem_id = ? AND space = ?",
                             [new_object_id, old_object_id, siem_id, space])
                conn.execute("UPDATE step_detections SET rule_ref = ?, siem_id = ?, space = ? "
                             "WHERE rule_ref = ? AND siem_id IS NULL",
                             [rule_id, siem_id, space, old_object_id])
        self.record_rule_history(
            rule_id=rule_id, siem_id=siem_id, space=space, client_id=client_id, action="recreated",
            actor_user_id=actor_user_id, actor_name=actor_name,
            detail={"message": (why or "Kibana couldn't read the rule's stored API key and refreshing it didn't help, "
                                       "so TIDE deleted and re-created the rule there with the same rule ID.")
                               + f" Kibana ID {new_object_id}, was {old_object_id or 'unknown'}."},
        )

    def kibana_recreate_hook(self, client_id: str, rule_id: str, siem_id: str, space: str,
                             actor_name: Optional[str] = None, actor_user_id: Optional[str] = None):
        """The ``on_recreated(old_id, new_id, why=None)`` callback for elastic_helper's rule updates."""
        def hook(old_object_id, new_object_id, why=None):
            self.note_rule_recreated(client_id, rule_id, siem_id, space or "default", old_object_id, new_object_id,
                                     actor_name=actor_name, actor_user_id=actor_user_id, why=why)
        return hook

    # --- DUPLICATE RULE ROWS ---
    # Every genuinely different rule in a Kibana space has its own portable ``rule_id`` (the field
    # Elastic itself enforces uniqueness on) — that never changes if the rule is later edited. TIDE's
    # own ``detection_rules.rule_id`` column, by contrast, is Kibana's saved-object ``id``, which is
    # generated fresh whenever a rule is (re)created rather than updated in place. If that ever
    # happens for a rule already in TIDE — a retried promotion, a rule deleted and recreated in
    # Kibana, or similar — the old saved-object id is not automatically removed, and TIDE ends up
    # with two or more database rows (each a different ``rule_id`` column value) for one real rule.
    # They always share a validation timestamp, since validation is looked up by the portable id.
    #
    # ``find_duplicate_rule_groups``/``merge_duplicate_rules`` are the manual side of this (Rule
    # Health > "..." > Find duplicate rules); ``save_audit_results`` above also closes the loop
    # automatically at sync time, folding a stale row into the one a sync just confirmed is current.

    def find_duplicate_rule_groups(self, limit: int = 200) -> List[Dict[str, Any]]:
        """Groups of active-tenant rows that are the same real rule stored more than once.

        Grouped by (portable rule_id, siem_id, space) — the same triple Elastic itself would refuse
        to let collide for two genuinely different rules. A rule legitimately in both a staging and
        a production space is a different (siem_id, space) pair per row, so it is never one of these
        groups (that is what the "Migrated" state already covers).
        """
        with self.get_connection() as conn:
            rows = conn.execute(
                f"SELECT rule_id, siem_id, space, name, score, enabled, deprecated, last_updated, "
                f"{VALIDATION_KEY_SQL} AS portable_id "
                f"FROM detection_rules"
            ).fetchall()
        groups: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
        for rule_id, siem_id, space, name, score, enabled, deprecated, last_updated, portable_id in rows:
            groups.setdefault((portable_id, siem_id, space), []).append({
                "rule_id": rule_id, "siem_id": siem_id, "space": space, "name": name,
                "score": score, "enabled": bool(enabled), "deprecated": bool(deprecated),
                "last_updated": last_updated,
            })
        validation_data = self._load_validation_data()
        out = []
        for (portable_id, siem_id, space), members in groups.items():
            if len(members) < 2:
                continue
            val = validation_data.get(portable_id) or {}
            for m in members:
                m["rule_id_matches_portable"] = m["rule_id"] == portable_id
            members.sort(key=lambda m: (m["deprecated"], -(m["last_updated"].timestamp() if m["last_updated"] else 0)))
            out.append({
                "portable_id": portable_id, "siem_id": siem_id, "space": space,
                "members": members, "validated_by": val.get("checked_by") or "",
                "validated_on": val.get("last_checked_on") or "",
            })
            if len(out) >= limit:
                break
        return out

    def merge_duplicate_rules(self, keep_rule_id: str, siem_id: str, space: str,
                              drop_rule_ids: List[str]) -> Dict[str, int]:
        """Keep ``keep_rule_id`` in ``(siem_id, space)``; move baseline links off each of
        ``drop_rule_ids`` and delete those rows outright (unlike :meth:`remap_rule_references`,
        which deprecates-and-keeps — these are duplicate rows, not a promotion's source copy, so
        there is nothing worth retaining). Score/lifecycle history for the dropped rows is left in
        place as a record of what TIDE did with that saved-object id; only the live row goes."""
        drop_rule_ids = [d for d in dict.fromkeys(drop_rule_ids) if d and d != keep_rule_id]
        if not keep_rule_id or not drop_rule_ids:
            return {"moved_links": 0, "deleted": 0}
        moved = deleted = 0
        with self.get_connection() as conn:
            conn.execute("BEGIN TRANSACTION")
            try:
                if not conn.execute(
                    "SELECT 1 FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                    [keep_rule_id, siem_id, space],
                ).fetchone():
                    conn.execute("ROLLBACK")
                    return {"moved_links": 0, "deleted": 0}
                for old_id in drop_rule_ids:
                    if not conn.execute(
                        "SELECT 1 FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                        [old_id, siem_id, space],
                    ).fetchone():
                        continue
                    moved += len(conn.execute(
                        "UPDATE step_detections SET rule_ref = ? WHERE rule_ref = ? AND siem_id = ? "
                        "AND COALESCE(space, 'default') = ? RETURNING id",
                        [keep_rule_id, old_id, siem_id, space or "default"],
                    ).fetchall())
                    conn.execute("DELETE FROM checkedRule WHERE rule_id = ?", [old_id])
                    conn.execute(
                        "DELETE FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                        [old_id, siem_id, space],
                    )
                    deleted += 1
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {"moved_links": moved, "deleted": deleted}

    def rekey_rule_identities(self) -> Dict[str, int]:
        """One-time, idempotent: re-key every ``detection_rules`` row in the active tenant from
        Kibana's saved-object id to Elastic's own portable rule id — the field Elastic itself
        enforces as unique per space (``raw_data.rule_id``; see ``VALIDATION_KEY_SQL``). This is
        what ``find_duplicate_rule_groups`` and every sync-time fallback (``enable``/``disable``,
        promotion's existence check, restore) already treat as "the" id; after this runs it is
        also what the DB row itself is keyed by, so those fallbacks have nothing left to fall back
        from.

        Caller MUST resolve every duplicate group first (``find_duplicate_rule_groups`` /
        ``merge_duplicate_rules``) — a row whose portable id collides with another row's in the
        same (siem_id, space) cannot be re-keyed (see ``skipped_collisions`` in the return value)
        until that happens. Rows with no portable id recorded (no raw_data, or raw_data missing
        rule_id — legacy/imported rows) are left as they are; their existing id is already the
        only one on record.

        Every table that stores a rule identity is updated in the same pass: precisely, by
        (rule_id, siem_id, space), for tables that carry all three (rule_migrations' three sides,
        logical_rule_members, the three history tables); by value alone for tables that are
        deliberately siem/space-agnostic because validation and baseline links already have to
        survive a promotion (checkedRule, step_detections.rule_ref, vuln_detections.rule_ref,
        logical_rule_identities.canonical_rule_id) — matching the same scope those tables' other
        write paths (``remap_rule_references``, ``_bind_checked_rule_ids``) already use.
        ``detection_rules.source_rule_id`` (a purely informational "renamed from" trace) is not
        rewritten; it can end up referring to a pre-migration id, which affects no lookup or join.

        Returns ``{"rekeyed", "unchanged", "skipped_collisions", "skipped_no_portable_id"}``.
        """
        rekeyed = unchanged = skipped_collisions = skipped_no_id = 0
        with self.get_connection() as conn:
            rows = conn.execute(
                f"SELECT rule_id, siem_id, space, {VALIDATION_KEY_SQL} AS portable_id, "
                f"json_extract_string(raw_data, '$.rule_id') AS has_portable "
                f"FROM detection_rules"
            ).fetchall()
            existing_keys = {(r[0], r[1], r[2]) for r in rows}
            claimed_keys: set = set()  # destinations already assigned to a move in this same pass
            moves: List[Tuple[str, str, str, str]] = []  # (old_id, siem_id, space, new_id)
            for old_id, siem_id, space, portable_id, has_portable in rows:
                if not has_portable:
                    skipped_no_id += 1
                    continue
                if portable_id == old_id:
                    unchanged += 1
                    continue
                dest = (portable_id, siem_id, space)
                # Either another row already holds this key, or a second row in this very pass
                # wants the same one (two not-yet-merged duplicates both moving to their shared
                # portable id) — either way a duplicate find_duplicate_rule_groups has not
                # resolved yet. Leave every row sharing that destination alone rather than guess
                # which one is current.
                if dest in existing_keys or dest in claimed_keys:
                    skipped_collisions += 1
                    continue
                claimed_keys.add(dest)
                moves.append((old_id, siem_id, space, portable_id))

            if not moves:
                return {"rekeyed": rekeyed, "unchanged": unchanged,
                        "skipped_collisions": skipped_collisions, "skipped_no_portable_id": skipped_no_id}

            conn.execute("BEGIN TRANSACTION")
            try:
                for old_id, siem_id, space, new_id in moves:
                    conn.execute(
                        "UPDATE detection_rules SET rule_id = ? WHERE rule_id = ? AND siem_id = ? AND space = ?",
                        [new_id, old_id, siem_id, space],
                    )
                    # Precisely scoped: every one of these tables carries the same (rule_id, siem_id,
                    # space) triple as detection_rules, so only the exact row that just moved is touched.
                    for table, id_col, siem_col, space_col in (
                        ("rule_migrations", "source_rule_id", "source_siem_id", "source_space"),
                        ("rule_migrations", "target_rule_id", "target_siem_id", "target_space"),
                        ("rule_migrations", "master_rule_id", "master_siem_id", "master_space"),
                        ("logical_rule_identities", "master_rule_id", "master_siem_id", "master_space"),
                        ("logical_rule_members", "rule_id", "siem_id", "space"),
                        ("rule_score_history", "rule_id", "siem_id", "space"),
                        ("rule_lifecycle_history", "rule_id", "siem_id", "space"),
                        ("rule_search_time_samples", "rule_id", "siem_id", "space"),
                    ):
                        try:
                            conn.execute(
                                f"UPDATE {table} SET {id_col} = ? "
                                f"WHERE {id_col} = ? AND {siem_col} = ? AND {space_col} = ?",
                                [new_id, old_id, siem_id, space],
                            )
                        except Exception as exc:
                            logger.warning("rekey_rule_identities: %s.%s skipped: %r", table, id_col, exc)
                    # Not siem/space-scoped in the schema — match by value, same as
                    # remap_rule_references / _bind_checked_rule_ids already do for these.
                    for table, id_col in (
                        ("checkedRule", "rule_id"),
                        ("step_detections", "rule_ref"),
                        ("vuln_detections", "rule_ref"),
                        ("logical_rule_identities", "canonical_rule_id"),
                    ):
                        try:
                            conn.execute(f"UPDATE {table} SET {id_col} = ? WHERE {id_col} = ?", [new_id, old_id])
                        except Exception as exc:
                            logger.warning("rekey_rule_identities: %s.%s skipped: %r", table, id_col, exc)
                    rekeyed += 1
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        logger.info(
            "rekey_rule_identities: %d rekeyed, %d already correct, %d collisions skipped "
            "(resolve duplicates first), %d had no portable id to move to",
            rekeyed, unchanged, skipped_collisions, skipped_no_id,
        )
        return {"rekeyed": rekeyed, "unchanged": unchanged,
                "skipped_collisions": skipped_collisions, "skipped_no_portable_id": skipped_no_id}

    def ensure_logical_rule_identity(
        self,
        canonical_rule_id: str,
        rule_id: str,
        siem_id: str,
        space: str,
        master: bool = False,
    ) -> str:
        """Create or extend a stable TIDE logical rule identity."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT id FROM logical_rule_identities WHERE canonical_rule_id = ? "
                "ORDER BY created_at LIMIT 1",
                [canonical_rule_id],
            ).fetchone()
            if row:
                logical_id = row[0]
            else:
                logical_id = str(uuid.uuid4())
                conn.execute(
                    "INSERT INTO logical_rule_identities (id, canonical_rule_id) VALUES (?, ?)",
                    [logical_id, canonical_rule_id],
                )
            conn.execute(
                "INSERT INTO logical_rule_members "
                "(logical_rule_id, rule_id, siem_id, space) VALUES (?, ?, ?, ?) "
                "ON CONFLICT DO NOTHING",
                [logical_id, rule_id, siem_id, space],
            )
            if master:
                conn.execute(
                    "UPDATE logical_rule_identities SET master_rule_id = ?, "
                    "master_siem_id = ?, master_space = ?, state = 'active', "
                    "updated_at = now() WHERE id = ?",
                    [rule_id, siem_id, space, logical_id],
                )
        return logical_id


    def normalize_baseline_rule_refs(self, client_id: Optional[str] = None) -> Dict[str, int]:
        """Resolve unique SIEM rule-name references to authoritative rule IDs.

        Sigma references are intentionally left unchanged because Sigma IDs are
        already authoritative and are not rows in ``detection_rules``.
        Ambiguous names remain untouched for operator review.
        """
        changed = 0
        ambiguous = 0
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT id, rule_ref, source FROM step_detections "
                "WHERE COALESCE(source, 'manual') != 'sigma' "
                "AND rule_ref IS NOT NULL AND trim(rule_ref) != ''"
            ).fetchall()
            for detection_id, rule_ref, _source in rows:
                matches = conn.execute(
                    "SELECT DISTINCT rule_id FROM detection_rules WHERE name = ?",
                    [rule_ref],
                ).fetchall()
                ids = {row[0] for row in matches if row[0]}
                if len(ids) == 1 and rule_ref not in ids:
                    conn.execute(
                        "UPDATE step_detections SET rule_ref = ? WHERE id = ?",
                        [next(iter(ids)), detection_id],
                    )
                    changed += 1
                elif len(ids) > 1:
                    ambiguous += 1
        return {"changed": changed, "ambiguous": ambiguous}

    def create_rule_link(
        self,
        rule_a_id: str, siem_a_id: str, space_a: str,
        rule_b_id: str, siem_b_id: str, space_b: str,
        actor_name: str,
    ) -> Optional[str]:
        """Link two existing rules together. Returns the new link id, or None if either rule
        doesn't exist, they're the same rule, or this exact pair is already linked."""
        a = (rule_a_id, siem_a_id, space_a)
        b = (rule_b_id, siem_b_id, space_b)
        if a == b:
            return None
        with self.get_connection() as conn:
            for rid, sid, sp in (a, b):
                if not conn.execute(
                    "SELECT 1 FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                    [rid, sid, sp],
                ).fetchone():
                    return None
            if conn.execute(
                "SELECT 1 FROM rule_links WHERE "
                "(rule_a_id=? AND siem_a_id=? AND space_a=? AND rule_b_id=? AND siem_b_id=? AND space_b=?) OR "
                "(rule_a_id=? AND siem_a_id=? AND space_a=? AND rule_b_id=? AND siem_b_id=? AND space_b=?)",
                [*a, *b, *b, *a],
            ).fetchone():
                return None
            row = conn.execute(
                "INSERT INTO rule_links (rule_a_id, siem_a_id, space_a, rule_b_id, siem_b_id, space_b, created_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
                [*a, *b, actor_name],
            ).fetchone()
        return row[0]

    def delete_rule_link(self, link_id: str) -> bool:
        """Remove a link. Never touches either rule, its history or its validation."""
        with self.get_connection() as conn:
            row = conn.execute(
                "DELETE FROM rule_links WHERE id = ? RETURNING id", [link_id]
            ).fetchone()
        return row is not None

    def search_rule_names(
        self, siem_id: str, space: str, query: str,
        exclude_rule_id: Optional[str] = None, exclude_siem_id: Optional[str] = None,
        exclude_space: Optional[str] = None, limit: int = 8,
    ) -> List[Dict[str, Any]]:
        """Rule names in one destination matching ``query`` (TIDE's search: words, NOT, OR), those
        holding it as typed first --
        backs the rule modal's Add-link search box. Excludes deprecated rules and, if given, one
        exact (rule_id, siem_id, space) row -- the rule you're linking from, in case the chosen
        target destination happens to be its own. A portable rule_id is shared by every copy of
        the same rule across destinations by design, so excluding by rule_id alone would hide
        every *other* copy too -- the exact thing Add-link searches for.
        """
        cond, search_params = SearchQuery(query).sql("name")
        with self.get_connection() as conn:
            rows = conn.execute(
                f"SELECT rule_id, name FROM detection_rules "
                f"WHERE siem_id = ? AND space = ? AND {cond} AND NOT deprecated "
                "AND NOT (rule_id = COALESCE(?, '') AND siem_id = COALESCE(?, '') AND space = COALESCE(?, '')) "
                "ORDER BY contains(lower(name), lower(?)) DESC, name LIMIT ?",
                [siem_id, space, *search_params, exclude_rule_id, exclude_siem_id, exclude_space, query.strip(), limit],
            ).fetchall()
        return [{"rule_id": r[0], "name": r[1]} for r in rows]

    def rule_ids_named(self, siem_id: str, space: str, name: str) -> List[str]:
        """The rules in one destination called ``name``, for Add-link when a name was typed rather
        than picked: the exact name if any rule has it, else the same name ignoring case and
        surrounding spaces (as the search matched it). Deprecated rules are left out, as the search
        leaves them out. Names are not unique, so this can return several."""
        with self.get_connection() as conn:
            for clause in ("name = ?", "lower(trim(name)) = lower(trim(?))"):
                rows = conn.execute(
                    f"SELECT rule_id FROM detection_rules WHERE siem_id = ? AND space = ? AND {clause} "
                    "AND NOT deprecated",
                    [siem_id, space, name],
                ).fetchall()
                if rows:
                    return [r[0] for r in rows]
        return []

    def record_siem_space_status(self, siem_id: str, space: str, reachable: bool, reason: str = "") -> None:
        """Store the result of the pre-sync reachability check for one (siem_id, space). A reason that is
        an errors.Failure keeps its code in ``error_code``."""
        code = getattr(reason, "code", None)
        with self.get_connection() as conn:
            self.ensure_siem_space_status(conn)
            conn.execute(
                "INSERT OR REPLACE INTO siem_space_status (siem_id, space, reachable, reason, checked_at, error_code) "
                "VALUES (?, ?, ?, ?, now(), ?)",
                [siem_id, space, reachable, str(reason) if reason else None, str(code) if code and not reachable else None],
            )

    SIEM_VERSION_DDL = """
        CREATE TABLE IF NOT EXISTS siem_versions (
            siem_id    VARCHAR PRIMARY KEY,
            version    VARCHAR NOT NULL,
            checked_at TIMESTAMP DEFAULT now()
        )
    """

    def record_siem_version(self, siem_id: str, version: Optional[str]) -> None:
        """Store the Elastic version a SIEM runs, read at each sync and deploy: Elastic ships some
        of its rules under other version numbers for newer Elastic versions."""
        if not (siem_id and version):
            return
        with self.get_connection() as conn:
            conn.execute(self.SIEM_VERSION_DDL)
            conn.execute("INSERT OR REPLACE INTO siem_versions (siem_id, version, checked_at) VALUES (?, ?, now())",
                         [siem_id, version])

    SPACE_FETCH_DDL = """
        CREATE TABLE IF NOT EXISTS space_fetch_results (
            siem_id           VARCHAR NOT NULL,
            space             VARCHAR NOT NULL,
            synced_at         TIMESTAMP NOT NULL DEFAULT now(),
            kibana_total      INTEGER,
            returned          INTEGER,
            complete          BOOLEAN,
            held_not_returned INTEGER,
            duplicates        JSON
        )
    """
    SPACE_FETCH_KEEP = 10   # results kept per (siem_id, space)

    def record_space_fetch(self, siem_id: str, space: str, diag: Dict[str, Any]) -> None:
        """Keep how a sync's fetch of one SIEM space went (``elastic_helper.fetch_detection_rules``
        diagnostics): Kibana's total, the rules it returned, whether TIDE trusted it to mark deleted
        rules deprecated, the rules TIDE holds there that it did not return (when it was not
        trusted) and rule ids Kibana holds on more than one rule. Diagnostics reads them."""
        keep = sorted(diag.get("rule_ids") or [])
        with self.get_connection() as conn:
            conn.execute(self.SPACE_FETCH_DDL)
            held_not_returned = 0 if diag.get("complete") else conn.execute(
                "SELECT count(*) FROM detection_rules WHERE siem_id = ? AND space = ? "
                "AND NOT COALESCE(deprecated, false) AND NOT list_contains(?::VARCHAR[], rule_id)",
                [siem_id, space, keep]).fetchone()[0]
            conn.execute(
                "INSERT INTO space_fetch_results (siem_id, space, synced_at, kibana_total, returned, complete, "
                "held_not_returned, duplicates) VALUES (?, ?, now(), ?, ?, ?, ?, ?)",
                [siem_id, space, diag.get("total"), diag.get("returned", diag.get("fetched")),
                 bool(diag.get("complete")), held_not_returned, json.dumps(diag.get("duplicates") or [])])
            conn.execute(
                "DELETE FROM space_fetch_results WHERE siem_id = ? AND space = ? AND synced_at < ("
                "SELECT min(synced_at) FROM (SELECT synced_at FROM space_fetch_results WHERE siem_id = ? "
                "AND space = ? ORDER BY synced_at DESC LIMIT ?))",
                [siem_id, space, siem_id, space, self.SPACE_FETCH_KEEP])

    def shared_rule_id_copies(self, siem_id: str, space: str, rule_id: str) -> List[Dict[str, Any]]:
        """The other rules Kibana held under ``rule_id`` in this space at the latest sync (the ones
        TIDE doesn't hold): ``[{id, name, created_at, prebuilt}]``, empty when there are none."""
        with self.get_connection() as conn:
            # No such table until a sync records a fetch: nothing to say, and not an error.
            if not conn.execute("SELECT 1 FROM duckdb_tables() WHERE database_name = current_database() "
                                "AND table_name = 'space_fetch_results'").fetchone():
                return []
            row = conn.execute(
                "SELECT arg_max(duplicates, synced_at) FROM space_fetch_results WHERE siem_id = ? AND space = ?",
                [siem_id, space]).fetchone()
        pairs = json.loads(row[0]) if row and row[0] else []
        return [r for d in pairs if d.get("rule_id") == rule_id for r in d.get("rules", []) if not r.get("kept")]

    def forget_shared_copy(self, siem_id: str, space: str, rule_id: str, copy_id: str) -> None:
        """Take the copy ``copy_id`` out of the latest sync's record of rules sharing ``rule_id``, once
        Kibana no longer holds it under that id (deleted, given its own, or gone): the rule window and
        Rule Monitoring stop offering it now, not at the next sync of the destination."""
        with self.get_connection() as conn:
            if not conn.execute("SELECT 1 FROM duckdb_tables() WHERE database_name = current_database() "
                                "AND table_name = 'space_fetch_results'").fetchone():
                return
            row = conn.execute(
                "SELECT synced_at, duplicates FROM space_fetch_results WHERE siem_id = ? AND space = ? "
                "ORDER BY synced_at DESC LIMIT 1", [siem_id, space]).fetchone()
            if not row or not row[1]:
                return
            pairs = []
            for d in json.loads(row[1]):
                if d.get("rule_id") == rule_id:
                    d = {**d, "rules": [r for r in d.get("rules", []) if r.get("id") != copy_id]}
                pairs += [d] if len(d.get("rules", [])) > 1 else []
            conn.execute("UPDATE space_fetch_results SET duplicates = ? WHERE siem_id = ? AND space = ? "
                         "AND synced_at = ?", [json.dumps(pairs), siem_id, space, row[0]])

    def get_offline_scopes(self) -> Dict[Tuple[str, str], Dict[str, Any]]:
        """``(siem_id, space)`` -> ``{reason, checked_at}`` for every destination that failed its
        last reachability check. Empty when none did, or before the first check."""
        with self.get_connection() as conn:
            try:
                rows = conn.execute(
                    "SELECT siem_id, space, reason, checked_at, error_code FROM siem_space_status WHERE NOT reachable"
                ).fetchall()
            except duckdb.CatalogException:
                return {}
        return {(sid, sp): {"reason": reason or "Unreachable", "checked_at": at, "code": errors.CODES.get(code or "")}
                for sid, sp, reason, at, code in rows}

    # A table k(r, s, sp) of (rule_id, siem_id, space) keys, from three parallel array parameters
    # (_key_arrays): joining against it costs the same for 5 keys or 5,000.
    _KEYS_CTE = "k AS (SELECT unnest(?::VARCHAR[]) AS r, unnest(?::VARCHAR[]) AS s, unnest(?::VARCHAR[]) AS sp)"

    @staticmethod
    def _key_arrays(keys) -> List[List[str]]:
        keys = list(keys)
        return [[k[0] for k in keys], [k[1] for k in keys], [k[2] for k in keys]]

    def rule_link_destinations(self) -> Dict[Tuple[str, str, str], Set[str]]:
        """Every (rule_id, siem_id, space) on either side of a rule link, in the active tenant, and the
        destinations of the rules it is linked to (:func:`destination_key`)."""
        with self.get_connection() as conn:
            try:
                rows = conn.execute(
                    "SELECT rule_a_id, siem_a_id, space_a, siem_b_id, space_b FROM rule_links "
                    "UNION ALL SELECT rule_b_id, siem_b_id, space_b, siem_a_id, space_a FROM rule_links").fetchall()
            except duckdb.CatalogException:
                return {}      # a tenant DB Migration 74 has not reached yet: nothing is linked
        out: Dict[Tuple[str, str, str], Set[str]] = {}
        for r, si, sp, other_siem, other_space in rows:
            out.setdefault((str(r), str(si), str(sp)), set()).add(destination_key(other_siem, other_space))
        return out

    def rule_filter_counts(self, filters: Optional[RuleFilters] = None,
                           client_id: Optional[str] = None) -> Dict[str, Counter]:
        """How many rules each Rule Health filter choice would show, with the other filters as they
        are: a filter's own choice never narrows its counts, so each count is what the grid holds once
        that choice is picked. ``scope`` by :func:`destination_key` (a deprecated rule only when a
        State is picked, as the SIEM filter shows it), ``enabled`` by ``"true"``/``"false"``,
        ``state`` by the card's badge, ``upstream`` by ``rule_origins.filter_value`` (``own`` when the
        rule has no origin), ``linked_to`` by destination: how many of the Linked rules are linked
        to a copy there, ``validation`` by the rule's validation status (Validate's Show), and
        ``rule_type`` / ``language`` by the rule's type and query language (``rule_language_of``), and
        ``tuning`` by ``rule_tuning.FILTER_STATES`` (a rule can be in both)."""
        from app.models.rules import rule_language_of
        from app.services.rule_origins import filter_value, filter_values
        f = filters or RuleFilters()
        counts = {k: Counter() for k in ("scope", "enabled", "state", "upstream", "linked_to", "validation",
                                         "rule_type", "language", "tuning")}
        # Search and score narrow every count; the counted filters, and Validate's date range (which
        # Never validated sets aside), are applied here.
        rules = self.get_rules(f.model_copy(update={
            "siem_id": None, "space": None, "enabled": None, "state": [], "upstream": [], "linked_to": None,
            "validation": [], "validated_from": None, "validated_to": None, "rule_type": [], "language": [],
            "tuning": [], "page": 1, "page_size": 1_000_000}), client_id=client_id, slim=True)[0]
        offline, links, upstream = self.get_offline_scopes(), self.rule_link_destinations(), self.upstream_statuses()
        tuning = self.tuning_states(client_id)
        states, wanted_upstream = set(normalize_rule_states(f.state)), set(filter_values(f.upstream))
        wanted_validation, wanted_types, wanted_languages = set(f.validation), set(f.rule_type), set(f.language)
        wanted_tuning = [tuning.get(t, set()) for t in f.tuning]
        siem = destination_key(f.siem_id or "", f.space) if f.space else ""
        linked_to = f.linked_to if "linked" in states else None
        for r in rules:
            key = (r.rule_id, r.siem_id, r.space)
            dest = destination_key(r.siem_id, r.space)
            badge, up = rule_badge(r, offline, links), filter_value(upstream.get(key))
            kind, language = r.rule_type, rule_language_of(r.raw_data)
            at_siem = not siem or dest == siem
            # Each filter as it is now. With no State picked, a SIEM leaves deprecated rules out.
            in_siem = not siem or (dest == siem and (bool(states) or not r.deprecated))
            in_status = f.enabled is None or r.enabled == f.enabled
            in_state = not states or rule_badge(r, offline, links, linked_to) in states
            in_upstream = not wanted_upstream or up in wanted_upstream
            in_validation = ((not wanted_validation or r.validation_status in wanted_validation)
                             and in_validated_range(r, f.validated_from, f.validated_to, wanted_validation))
            in_type = not wanted_types or kind in wanted_types
            in_language = not wanted_languages or language in wanted_languages
            in_tuning = not wanted_tuning or any(key in keys for keys in wanted_tuning)
            if in_status and in_state and in_upstream and in_validation and in_type and in_language and in_tuning \
                    and (states or not r.deprecated):
                counts["scope"][dest] += 1
            if in_siem and in_state and in_upstream and in_validation and in_type and in_language and in_tuning:
                counts["enabled"]["true" if r.enabled else "false"] += 1
            if at_siem and in_status and in_upstream and in_validation and in_type and in_language and in_tuning:
                counts["state"][rule_badge(r, offline, links, f.linked_to)] += 1
            if in_siem and in_status and in_state and in_validation and in_type and in_language and in_tuning:
                counts["upstream"][up] += 1
            if badge == "linked" and at_siem and in_status and in_upstream and in_validation and in_type and in_language \
                    and in_tuning:
                counts["linked_to"].update(links[key])
            if in_siem and in_status and in_state and in_upstream and in_type and in_language and in_tuning \
                    and in_validated_range(r, f.validated_from, f.validated_to, {"never"}):
                counts["validation"][r.validation_status] += 1
            if in_siem and in_status and in_state and in_upstream and in_validation and in_language and in_tuning:
                counts["rule_type"][kind] += 1
            if in_siem and in_status and in_state and in_upstream and in_validation and in_type and language and in_tuning:
                counts["language"][language] += 1
            if in_siem and in_status and in_state and in_upstream and in_validation and in_type and in_language:
                for state, keys in tuning.items():
                    if key in keys:
                        counts["tuning"][state] += 1
        return counts

    def tuning_states(self, client_id: Optional[str] = None) -> Dict[str, set]:
        """The rules each of Rule Health's Tuning choices shows (``rule_tuning.filter_states``). Never
        raises: the page works without them."""
        from app.services import rule_tuning
        try:
            with self.get_connection() as conn:
                from app.services import rule_alerts
                return rule_tuning.filter_states(conn, rule_alerts.thresholds(self, client_id))
        except Exception:
            logger.warning("Could not read the rules marked for tuning", exc_info=True)
            return {}

    def get_rule_links_bulk(
        self, items: List[Tuple[str, str, str]]
    ) -> Dict[Tuple[str, str, str], List[Dict[str, Any]]]:
        """For each (rule_id, siem_id, space) in ``items``, every other rule it's linked to --
        the link id (for unlinking), the linked rule's own id/siem/space/name, and its
        destination name and deprecated/enabled state. One query, not one per rule."""
        keys = {(str(r), str(s), str(sp)) for r, s, sp in items}
        if not keys:
            return {}
        with self.get_connection() as conn:
            # The keys go in as three arrays joined against, not one OR term per key: Rule Health
            # asks about every rule at once, and thousands of OR terms took DuckDB seconds to plan.
            try:
                rows = conn.execute(
                    f"WITH {self._KEYS_CTE} "
                    "SELECT l.id, l.rule_a_id, l.siem_a_id, l.space_a, l.rule_b_id, l.siem_b_id, l.space_b "
                    "FROM rule_links l JOIN k ON l.rule_a_id = k.r AND l.siem_a_id = k.s AND l.space_a = k.sp "
                    "UNION "
                    "SELECT l.id, l.rule_a_id, l.siem_a_id, l.space_a, l.rule_b_id, l.siem_b_id, l.space_b "
                    "FROM rule_links l JOIN k ON l.rule_b_id = k.r AND l.siem_b_id = k.s AND l.space_b = k.sp",
                    self._key_arrays(keys),
                ).fetchall()
            except duckdb.CatalogException:
                # A tenant DB Migration 74 has not reached yet: show rules without links, never fail.
                logger.warning("rule_links table missing in this tenant DB; rules shown without links")
                return {}
            if not rows:
                return {}
            other_keys = set()
            for _id, ra, sa, spa, rb, sb, spb in rows:
                other_keys.add((ra, sa, spa)); other_keys.add((rb, sb, spb))
            rule_info = {}
            for rid, sid, sp, name, dep, en in conn.execute(
                f"WITH {self._KEYS_CTE} "
                "SELECT d.rule_id, d.siem_id, d.space, d.name, d.deprecated, d.enabled "
                "FROM detection_rules d JOIN k ON d.rule_id = k.r AND d.siem_id = k.s AND d.space = k.sp",
                self._key_arrays(other_keys),
            ).fetchall():
                rule_info[(rid, sid, sp)] = {"name": name, "deprecated": bool(dep), "enabled": bool(en)}
        dest_names, dest_colors = {}, {}
        with self.get_shared_connection() as sconn:
            siem_ids = {sid for _, sid, _ in other_keys}
            if siem_ids:
                pred = " OR ".join("(siem_id=? AND space=?)" for _ in other_keys)
                p2 = [v for (_, sid, sp) in other_keys for v in (sid, sp)]
                for sid, sp, nm, color in sconn.execute(
                    f"SELECT siem_id, space, name, color FROM client_siem_map WHERE {pred}", p2,
                ).fetchall():
                    dest_names[(sid, sp)] = nm
                    dest_colors[(sid, sp)] = color

        out: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
        for link_id, ra, sa, spa, rb, sb, spb in rows:
            a, b = (ra, sa, spa), (rb, sb, spb)
            for me, other in ((a, b), (b, a)):
                if me not in keys:
                    continue
                # ``other`` may no longer exist in detection_rules -- it was deleted from TIDE
                # some time after this link was made. Never fall back to printing its raw id;
                # the caller shows a plain "no longer in TIDE" state instead (missing=True).
                missing = other not in rule_info
                info = rule_info.get(other, {})
                out.setdefault(me, []).append({
                    "link_id": link_id,
                    "rule_id": other[0], "siem_id": other[1], "space": other[2],
                    "rule_name": None if missing else (info.get("name") or None),
                    "destination_name": dest_names.get((other[1], other[2])) or other[2],
                    "destination_color": dest_colors.get((other[1], other[2])),
                    "deprecated": info.get("deprecated", False),
                    "enabled": info.get("enabled", True),
                    "missing": missing,
                })
        return out

    def get_logical_rule_identity_for_rule(
        self, rule_id: str, siem_id: Optional[str] = None, space: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            tables = {row[0] for row in conn.execute("SHOW TABLES").fetchall()}
            if "logical_rule_identities" not in tables or "logical_rule_members" not in tables:
                return None
            query = (
                "SELECT l.* FROM logical_rule_identities l "
                "JOIN logical_rule_members m ON m.logical_rule_id = l.id "
                "WHERE m.rule_id = ?"
            )
            params: List[Any] = [rule_id]
            if siem_id is not None:
                query += " AND m.siem_id = ?"
                params.append(siem_id)
            if space is not None:
                query += " AND m.space = ?"
                params.append(space)
            query += " ORDER BY l.updated_at DESC LIMIT 1"
            row = conn.execute(query, params).fetchone()
            if not row:
                return None
            return dict(zip([desc[0] for desc in conn.description], row))

    def get_rule_identity_lookups(self) -> Tuple[Dict[str, Dict[str, Any]], Dict[Tuple[str, str, str], Dict[str, Any]]]:
        """Bulk form of the two per-rule identity lookups, for list pages.

        Returns ``(migration_by_rule_id, logical_by_key)`` where
        ``migration_by_rule_id`` maps a source OR target rule id to its
        latest ``rule_migrations`` row and ``logical_by_key`` maps
        ``(rule_id, siem_id, space)`` to its latest logical identity (same
        winner as :meth:`get_logical_rule_identity_for_rule` with both
        scope arguments set). Two queries in total instead of two per rule.
        """
        migrations: Dict[str, Dict[str, Any]] = {}
        logical: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM rule_migrations ORDER BY updated_at ASC").fetchall()
            cols = [d[0] for d in conn.description]
            for row in rows:
                rec = dict(zip(cols, row))
                for rid in (rec.get("source_rule_id"), rec.get("target_rule_id")):
                    if rid:
                        migrations[rid] = rec  # ascending order: latest wins
            tables = {r[0] for r in conn.execute("SHOW TABLES").fetchall()}
            if "logical_rule_identities" in tables and "logical_rule_members" in tables:
                rows = conn.execute(
                    "SELECT m.rule_id AS _m_rule_id, m.siem_id AS _m_siem_id, m.space AS _m_space, l.* "
                    "FROM logical_rule_identities l "
                    "JOIN logical_rule_members m ON m.logical_rule_id = l.id "
                    "ORDER BY l.updated_at ASC"
                ).fetchall()
                cols = [d[0] for d in conn.description]
                for row in rows:
                    rec = dict(zip(cols, row))
                    key = (rec.pop("_m_rule_id"), rec.pop("_m_siem_id"), rec.pop("_m_space"))
                    logical[key] = rec
        return migrations, logical

    def get_logical_rule_members(self, logical_id: str) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT rule_id, siem_id, space, relation FROM logical_rule_members "
                "WHERE logical_rule_id = ? ORDER BY created_at",
                [logical_id],
            ).fetchall()
            return [
                dict(zip(["rule_id", "siem_id", "space", "relation"], row))
                for row in rows
            ]

    def backfill_unique_rule_migrations(
        self,
        staging_scopes: List[Tuple[str, str]],
        production_scopes: List[Tuple[str, str]],
        actor_name: str = "migration-backfill",
    ) -> int:
        """Link unambiguous same-name staging/production copies.

        Names are used only to discover legacy pairs when each side has one
        matching rule. Rule IDs remain the stored authoritative identities;
        ambiguous names are intentionally skipped for manual mapping.
        """
        if not staging_scopes or not production_scopes:
            return 0
        with self.get_connection() as conn:
            def rows_for(scopes, live_only=True):
                predicate = " OR ".join("(siem_id = ? AND space = ?)" for _ in scopes)
                params = [value for scope in scopes for value in scope]
                return conn.execute(
                    f"SELECT rule_id, siem_id, space, name FROM detection_rules "
                    f"WHERE ({predicate})" + (" AND COALESCE(deprecated, false) = false" if live_only else ""),
                    params,
                ).fetchall()

            # A staging copy that was deleted at promotion is kept as a deprecated row; it still
            # belongs to its production copy, so include it on the source side.
            staging = rows_for(staging_scopes, live_only=False)
            production = rows_for(production_scopes)
            by_name_staging: Dict[str, List[Tuple[str, str, str]]] = {}
            by_name_production: Dict[str, List[Tuple[str, str, str]]] = {}
            for rule_id, siem_id, space, name in staging:
                by_name_staging.setdefault(name or "", []).append((rule_id, siem_id, space))
            for rule_id, siem_id, space, name in production:
                by_name_production.setdefault(name or "", []).append((rule_id, siem_id, space))

            created = 0
            for name, source_rows in by_name_staging.items():
                target_rows = by_name_production.get(name, [])
                if not name or len(source_rows) != 1 or len(target_rows) != 1:
                    continue
                source = source_rows[0]
                target = target_rows[0]
                exists = conn.execute(
                    "SELECT 1 FROM rule_migrations WHERE source_rule_id = ? "
                    "AND target_rule_id = ? LIMIT 1",
                    [source[0], target[0]],
                ).fetchone()
                if exists:
                    continue
                conn.execute(
                    """INSERT INTO rule_migrations (
                        source_rule_id, source_siem_id, source_space,
                        target_rule_id, target_siem_id, target_space,
                        master_rule_id, master_siem_id, master_space,
                        source_retained, actor_name
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, true, ?)""",
                    [
                        source[0], source[1], source[2],
                        target[0], target[1], target[2],
                        target[0], target[1], target[2], actor_name,
                    ],
                )
                created += 1
            return created

    def set_rule_migration_master(
        self,
        migration_id: str,
        master_rule_id: str,
        master_siem_id: str,
        master_space: str,
    ) -> bool:
        with self.get_connection() as conn:
            row = conn.execute(
                "UPDATE rule_migrations SET master_rule_id = ?, master_siem_id = ?, "
                "master_space = ?, updated_at = now() WHERE id = ? RETURNING id",
                [master_rule_id, master_siem_id, master_space, migration_id],
            ).fetchone()
        return row is not None
    
    @staticmethod
    def _safe_int(val, default=0):
        """Safely convert a value to int, handling NaN/None/pd.NA from DuckDB NULL columns."""
        if val is None:
            return default
        try:
            if pd.isna(val):
                return default
        except (TypeError, ValueError):
            pass
        try:
            return int(val)
        except (TypeError, ValueError, OverflowError):
            return default

    @staticmethod
    def _safe_str(val, default=''):
        """Safely convert a value to str, handling None/NaN/pd.NA from DuckDB NULL columns."""
        if val is None:
            return default
        try:
            if pd.isna(val):
                return default
        except (TypeError, ValueError):
            pass
        s = str(val)
        return s if s and s.lower() != 'nan' else default

    @staticmethod
    def _safe_dt(val):
        """Return a datetime or None, converting pandas NaT/NA to None."""
        if val is None:
            return None
        try:
            if pd.isna(val):
                return None
        except (TypeError, ValueError):
            pass
        if isinstance(val, datetime):
            return val
        return None

    def _row_to_rule(
        self,
        row: Dict[str, Any],
        validation_data: Dict,
        thresholds: Optional[Tuple[int, int]] = None,
        client_id: Optional[str] = None,
        threshold_cache: Optional[Dict[Tuple[str, str], Tuple[int, int]]] = None,
    ) -> DetectionRule:
        """Convert database row to DetectionRule model.

        ``thresholds`` is an optional ``(amber_weeks, expired_weeks)``
        pair — callers that know which tenant they're rendering for
        should pass per-tenant overrides via
        :meth:`get_client_validation_thresholds`. When omitted the
        global settings defaults are used.
        """
        _si = self._safe_int
        _ss = self._safe_str

        # Parse raw_data (a slim row has none: just the values lists use, from their columns)
        if 'raw_data' not in row and 'kibana_rule_id' in row:
            row = {**row, 'raw_data': {k: v for k, v in (('rule_id', row.get('kibana_rule_id')),
                                                          ('language', row.get('rule_language')),
                                                          ('type', row.get('rule_type'))) if v}}
        raw_data = row.get('raw_data')
        if isinstance(raw_data, str):
            try:
                raw_data = json.loads(raw_data)
            except:
                raw_data = {}
        elif raw_data is None or (not isinstance(raw_data, dict)):
            # Handle pd.NA, NaN, or unexpected types
            try:
                if pd.isna(raw_data):
                    raw_data = {}
            except (TypeError, ValueError):
                if not isinstance(raw_data, dict):
                    raw_data = {}
        # What changes though the rule doesn't (its score detail, field check lines, search time and last
        # run) lives in columns (rule_facts.KEPT); a rule read whole carries them in its raw_data, where
        # everything that reads them looks.
        if isinstance(raw_data, dict):
            from app.services import rule_facts
            raw_data = rule_facts.whole(raw_data, row)

        # Parse mitre_ids
        mitre_ids = row.get('mitre_ids', [])
        if hasattr(mitre_ids, 'tolist'):
            mitre_ids = mitre_ids.tolist()
        elif not isinstance(mitre_ids, list):
            mitre_ids = []
        # Filter out None/empty entries that can appear from DuckDB NULL array elements
        mitre_ids = [m for m in mitre_ids if m]

        # Parse severity — NULL / unexpected values fall back to 'low'
        sev_str = _ss(row.get('severity'), 'low').lower()
        severity = sev_str if sev_str in {'low', 'medium', 'high', 'critical'} else 'low'

        if client_id:
            # ``threshold_cache`` is a per-request dict supplied by list
            # callers: without it every row re-reads the client row from the
            # shared DB (~1 query per rule).
            cache_key = (client_id, severity)
            if threshold_cache is not None and cache_key in threshold_cache:
                amber_weeks, expired_weeks = threshold_cache[cache_key]
            else:
                amber_weeks, expired_weeks = self.get_client_validation_thresholds(
                    client_id,
                    severity=severity,
                )
                if threshold_cache is not None:
                    threshold_cache[cache_key] = (amber_weeks, expired_weeks)
        elif thresholds is None:
            amber_weeks = int(self.settings.rule_validation_amber_weeks)
            expired_weeks = int(self.settings.rule_validation_expired_weeks)
        else:
            amber_weeks, expired_weeks = thresholds

        # Get validation info
        rule_name = _ss(row.get('name'))
        val_info = validation_for(validation_data, validation_key(row.get('rule_id'), raw_data), rule_name)

        validation_date = None
        validated_by = None
        validation_status = "never"

        if val_info:
            val_str = val_info.get('last_checked_on', '')
            validated_by = val_info.get('checked_by')
            if val_str:
                try:
                    validation_date = datetime.strptime(val_str[:19], "%Y-%m-%dT%H:%M:%S")
                    weeks = (datetime.now() - validation_date).days / 7
                    if weeks > expired_weeks:
                        validation_status = "expired"
                    elif weeks > amber_weeks:
                        validation_status = "amber"
                    else:
                        validation_status = "valid"
                except Exception:
                    pass

        return DetectionRule(
            rule_id=_ss(row.get('rule_id')),
            siem_id=_ss(row.get('siem_id')) or None,
            name=rule_name,
            severity=severity,
            author=_ss(row.get('author'), 'Unknown'),
            enabled=bool(_si(row.get('enabled'), 0)),
            space=_ss(row.get('space'), 'default'),
            score=_si(row.get('score')),
            quality_score=_si(row.get('quality_score')),
            meta_score=_si(row.get('meta_score')),
            score_mapping=_si(row.get('score_mapping')),
            score_field_type=_si(row.get('score_field_type')),
            score_search_time=_si(row.get('score_search_time')),
            score_language=_si(row.get('score_language')),
            score_note=_si(row.get('score_note')),
            score_override=_si(row.get('score_override')),
            score_tactics=_si(row.get('score_tactics')),
            score_techniques=_si(row.get('score_techniques')),
            score_author=_si(row.get('score_author')),
            score_highlights=_si(row.get('score_highlights')),
            mitre_ids=mitre_ids,
            last_updated=self._safe_dt(row.get('last_updated')),
            rule_updated_at=(self._safe_dt(row.get('rule_updated_at')) if 'rule_updated_at' in row
                             else kibana_utc((raw_data or {}).get('updated_at') if isinstance(raw_data, dict) else None)),
            raw_data=raw_data,
            deprecated=bool(row.get('deprecated') or False),
            source_rule_id=_ss(row.get('source_rule_id')) or None,
            validation_date=validation_date,
            validated_by=validated_by,
            validation_status=validation_status,
        )
    
    def get_rule_health_metrics(
        self,
        allowed_scopes: Optional[List[Tuple[str, str]]] = None,
        thresholds: Optional[Tuple[int, int]] = None,
        client_id: Optional[str] = None,
    ) -> RuleHealthMetrics:
        """Calculate comprehensive rule health metrics across ALL rows.

        Tenant scoping is by composite ``(siem_id, space)`` pairs from
        :py:meth:`get_client_siem_scopes`. Space-name-only filtering would
        leak rules between two SIEMs that share a Kibana space name
        (CLAUDE.md §8.2 g4).

        This is unfiltered/un-deduplicated by design (used only for the
        dashboard widget and to populate filter dropdown option lists).
        Callers needing counts scoped to the Rule Health grid's active
        filters must use ``app.api.rules._get_filtered_deduped_rules`` +
        ``_metrics_from_rules`` instead — a migrated/merged rule's staging
        and production copies both match the same raw-SQL filters here,
        which would double-count it against the grid's single card.
        """
        with self.get_connection() as conn:
            if allowed_scopes is not None:
                if not allowed_scopes:
                    return RuleHealthMetrics()
                frag, params = _scope_predicate(allowed_scopes)
                df = conn.execute(
                    f"SELECT enabled, score, siem_id, space, severity, name, raw_data "
                    f"FROM detection_rules WHERE {frag}",
                    params,
                ).df()
            else:
                df = conn.execute(
                    "SELECT enabled, score, siem_id, space, severity, name, raw_data FROM detection_rules"
                ).df()

            if df.empty:
                return RuleHealthMetrics()
            
            # Basic counts
            total_rules = len(df)
            enabled_rules = len(df[df['enabled'] == 1])
            
            # Score stats
            avg_score = float(df['score'].mean()) if 'score' in df.columns else 0
            min_score = int(df['score'].min()) if 'score' in df.columns else 0
            max_score = int(df['score'].max()) if 'score' in df.columns else 0
            
            # Quality tiers
            low_quality_count = len(df[df['score'] < 50])
            high_quality_count = len(df[df['score'] >= 80])
            
            # Quality brackets
            quality_excellent = len(df[df['score'] >= 80])
            quality_good = len(df[(df['score'] >= 70) & (df['score'] < 80)])
            quality_fair = len(df[(df['score'] >= 50) & (df['score'] < 70)])
            quality_poor = len(df[df['score'] < 50])
            
            # Rules by space (legacy, space-only) AND by composite scope.
            # The composite map is the authoritative one — keying by space
            # alone collapses two SIEMs that share a Kibana space-name into
            # a single bucket (CLAUDE.md §8.2 g4). Templates should prefer
            # ``rules_by_scope`` and use ``rules_by_space`` only for
            # single-SIEM legacy views.
            rules_by_space = {}
            rules_by_scope = {}
            if 'space' in df.columns:
                space_counts = df['space'].value_counts().to_dict()
                rules_by_space = {str(k): int(v) for k, v in space_counts.items()}
                if 'siem_id' in df.columns:
                    pair_counts = (
                        df.dropna(subset=['siem_id', 'space'])
                          .groupby(['siem_id', 'space'])
                          .size()
                          .to_dict()
                    )
                    rules_by_scope = {
                        f"{sid}|{str(sp).lower()}": int(cnt)
                        for (sid, sp), cnt in pair_counts.items()
                    }
            
            # Severity breakdown
            severity_breakdown = {}
            if 'severity' in df.columns:
                sev_counts = df['severity'].value_counts().to_dict()
                severity_breakdown = {str(k): int(v) for k, v in sev_counts.items()}
            
            # Language breakdown
            language_breakdown = {}
            if 'raw_data' in df.columns:
                try:
                    langs = df['raw_data'].apply(
                        lambda x: json.loads(x).get('language', 'unknown') if x else 'unknown'
                    )
                    lang_counts = langs.value_counts().to_dict()
                    language_breakdown = {str(k): int(v) for k, v in lang_counts.items()}
                except:
                    pass
        
        # Validation stats (from JSON file)
        validated_count = 0
        validation_expired_count = 0
        validation_data = self._load_validation_data()
        if thresholds is None:
            expired_weeks = int(self.settings.rule_validation_expired_weeks)
        else:
            _, expired_weeks = thresholds

        if validation_data:
            now = datetime.now()
            _sev_thresholds: Dict[str, Tuple[int, int]] = {}
            for _, row in df.iterrows():
                rule_name = str(row.get('name') or '')
                rule_v = validation_for(validation_data, validation_key(row.get('rule_id'), row.get('raw_data')), rule_name)
                if rule_v:
                    validated_count += 1
                    val_str = rule_v.get('last_checked_on', '')
                    if val_str:
                        try:
                            val_date = datetime.strptime(val_str[:10], "%Y-%m-%d")
                            weeks = (now - val_date).days / 7
                            severity = str(row.get('severity') or 'low').lower()
                            if client_id and severity not in _sev_thresholds:
                                _sev_thresholds[severity] = self.get_client_validation_thresholds(
                                    client_id, severity=severity
                                )
                            amber_weeks, expired_weeks = (
                                _sev_thresholds[severity]
                                if client_id
                                else thresholds or (
                                    int(self.settings.rule_validation_amber_weeks),
                                    int(self.settings.rule_validation_expired_weeks),
                                )
                            )
                            if weeks > expired_weeks:
                                validation_expired_count += 1
                        except:
                            pass
        
        return RuleHealthMetrics(
            total_rules=total_rules,
            enabled_rules=enabled_rules,
            disabled_rules=total_rules - enabled_rules,
            avg_score=round(avg_score, 1),
            min_score=min_score,
            max_score=max_score,
            validated_count=validated_count,
            validation_expired_count=validation_expired_count,
            never_validated_count=total_rules - validated_count,
            low_quality_count=low_quality_count,
            high_quality_count=high_quality_count,
            quality_excellent=quality_excellent,
            quality_good=quality_good,
            quality_fair=quality_fair,
            quality_poor=quality_poor,
            rules_by_space=rules_by_space,
            rules_by_scope=rules_by_scope,
            severity_breakdown=severity_breakdown,
            language_breakdown=language_breakdown,
        )
    
    def get_unique_spaces(self, allowed_spaces: List[str] = None) -> List[str]:
        """Get list of unique Kibana spaces.
        If allowed_spaces is provided, only return spaces in that allow-list (tenant isolation)."""
        with self.get_connection() as conn:
            if allowed_spaces is not None:
                if not allowed_spaces:
                    return []
                placeholders = ", ".join("?" for _ in allowed_spaces)
                result = conn.execute(
                    f"SELECT DISTINCT space FROM detection_rules WHERE LOWER(space) IN ({placeholders}) ORDER BY space",
                    [s.lower() for s in allowed_spaces],
                ).fetchall()
            else:
                result = conn.execute(
                    "SELECT DISTINCT space FROM detection_rules ORDER BY space"
                ).fetchall()
            return [row[0] for row in result if row[0]]
    
    def get_threat_actor_filter_options(self) -> Tuple[List[str], List[str]]:
        """Get unique origins and sources for filter dropdowns (lightweight query)."""
        with self.get_connection() as conn:
            origins = []
            sources = []
            try:
                origin_rows = conn.execute(
                    "SELECT DISTINCT origin FROM threat_actors WHERE origin IS NOT NULL ORDER BY origin"
                ).fetchall()
                origins = [row[0] for row in origin_rows if row[0]]
            except Exception:
                pass
            try:
                source_rows = conn.execute(
                    "SELECT DISTINCT unnest(source) as src FROM threat_actors ORDER BY src"
                ).fetchall()
                sources = [row[0] for row in source_rows if row[0]]
            except Exception:
                pass
            return origins, sources
    
    # --- RULE LIFECYCLE HISTORY ---

    def _ensure_rule_lifecycle_history_table(self, conn) -> None:
        """Ensure lifecycle history table exists in the active DB connection.

        TIDE uses per-tenant DuckDB files for tenant-scoped rule data. Migrations
        run on the shared DB at startup, so this guard also creates the table in
        tenant DBs lazily when lifecycle methods are called.
        """
        conn.execute("""
            CREATE TABLE IF NOT EXISTS rule_lifecycle_history (
                id VARCHAR PRIMARY KEY DEFAULT (uuid()::VARCHAR),
                rule_id VARCHAR NOT NULL,
                siem_id VARCHAR NOT NULL,
                space VARCHAR NOT NULL,
                client_id VARCHAR NOT NULL,
                action VARCHAR NOT NULL,
                actor_user_id VARCHAR,
                actor_name VARCHAR,
                detail JSON,
                created_at TIMESTAMP DEFAULT now()
            )
        """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rule_lifecycle_rule "
            "ON rule_lifecycle_history (rule_id, siem_id, space, client_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rule_lifecycle_created "
            "ON rule_lifecycle_history (created_at DESC)"
        )

    @staticmethod
    def rebuild_history_indexes(conn) -> int:
        """Build the rule history tables' indexes again from their rows (TIDE does it at startup).
        An index missing rows stops DuckDB at the next delete or update of those rows ("Failed to
        delete all rows from index") and shuts the tenant's database until TIDE restarts; the
        restart then puts it right. A few seconds at most. Returns how many indexes were rebuilt."""
        tables = {r[0] for r in conn.execute("SELECT table_name FROM duckdb_tables() "
                                             "WHERE database_name = current_database()").fetchall()}
        rebuilt = 0
        for table, index, columns in HISTORY_INDEXES:
            if table in tables:
                conn.execute(f"DROP INDEX IF EXISTS {index}")
                conn.execute(f"CREATE INDEX {index} ON {table} ({columns})")
                rebuilt += 1
        return rebuilt

    def record_rule_history(
        self,
        rule_id: str,
        siem_id: str,
        space: str,
        client_id: str,
        action: str,
        actor_user_id: Optional[str] = None,
        actor_name: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
        created_at: Optional[datetime] = None,
    ) -> str:
        """Record a rule lifecycle event (create/edit/enable/disable/validate/promote).
        
        Returns the history record ID.
        """
        import json as _json
        history_id = str(uuid.uuid4())
        detail_json = _json.dumps(detail or {})
        with self.get_connection() as conn:
            self._ensure_rule_lifecycle_history_table(conn)
            if created_at is None:
                conn.execute(
                    "INSERT INTO rule_lifecycle_history "
                    "(id, rule_id, siem_id, space, client_id, action, actor_user_id, actor_name, detail) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [history_id, rule_id, siem_id, space, client_id, action, actor_user_id, actor_name, detail_json],
                )
            else:
                conn.execute(
                    "INSERT INTO rule_lifecycle_history "
                    "(id, rule_id, siem_id, space, client_id, action, actor_user_id, actor_name, detail, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [history_id, rule_id, siem_id, space, client_id, action, actor_user_id, actor_name, detail_json, created_at],
                )
        return history_id
    
    def get_rule_history(
        self,
        rule_id: str,
        siem_id: str,
        space: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get audit trail for a specific rule (scoped by siem_id + space).

        "synced" is a side effect of many other actions (promote, demote,
        restore, bulk edit and the Sync-this-rule button all call the same
        refresh-and-record path), so it collapses to one entry per day —
        that day's latest — instead of listing every refresh. Every other
        action (created, edited, validated, promoted, ...) is a deliberate
        operator event and is never collapsed.

        Returns a list of history records sorted by creation time (newest first).
        """
        import json as _json
        with self.get_connection() as conn:
            self._ensure_rule_lifecycle_history_table(conn)
            rows = conn.execute(
                """
                SELECT id, action, actor_user_id, actor_name, detail, created_at
                FROM (
                    SELECT *, CASE WHEN action = 'synced' THEN ROW_NUMBER() OVER (
                        PARTITION BY action, CAST(created_at AS DATE) ORDER BY created_at DESC
                    ) ELSE 1 END AS rn
                    FROM rule_lifecycle_history
                    WHERE rule_id = ? AND siem_id = ? AND space = ?
                )
                WHERE rn = 1
                ORDER BY created_at DESC
                LIMIT ?
                """,
                [rule_id, siem_id, space, limit],
            ).fetchall()
        
        result = []
        for row in rows:
            detail = {}
            try:
                if row[4]:
                    detail = _json.loads(row[4])
            except Exception:
                pass
            result.append({
                "id": row[0],
                "action": row[1],
                "actor_user_id": row[2],
                "actor_name": row[3],
                "detail": detail,
                "created_at": row[5],
            })
        return result

    def _ensure_rule_score_history_table(self, conn) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS rule_score_history (
                id UUID DEFAULT uuid(),
                rule_id VARCHAR NOT NULL,
                siem_id VARCHAR NOT NULL,
                space VARCHAR NOT NULL,
                client_id VARCHAR NOT NULL,
                score INTEGER,
                quality_score INTEGER,
                meta_score INTEGER,
                score_mapping INTEGER,
                score_field_type INTEGER,
                score_search_time INTEGER,
                score_language INTEGER,
                score_note INTEGER,
                score_override INTEGER,
                score_tactics INTEGER,
                score_techniques INTEGER,
                score_author INTEGER,
                score_highlights INTEGER,
                created_at TIMESTAMP DEFAULT now()
            )
        """)
        # Snapshots record the scoring model that produced them (NULL = model 1).
        if "scoring_version" not in {c[0] for c in conn.execute("DESCRIBE rule_score_history").fetchall()}:
            conn.execute("ALTER TABLE rule_score_history ADD COLUMN scoring_version INTEGER")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rule_score_history_rule "
            "ON rule_score_history (rule_id, siem_id, space, client_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rule_score_history_created "
            "ON rule_score_history (created_at DESC)"
        )

    _SCORE_COLUMNS = [
        "score", "quality_score", "meta_score", "score_mapping",
        "score_field_type", "score_search_time", "score_language", "score_note",
        "score_override", "score_tactics", "score_techniques", "score_author",
        "score_highlights", "scoring_version",
    ]

    @staticmethod
    def _norm_score_value(value: Any) -> Any:
        """Normalise a score cell so DB values and pandas values compare equal."""
        if value is None:
            return None
        # Pandas uses NaN for nullable numeric columns.
        if isinstance(value, float) and value != value:
            return None
        try:
            if hasattr(value, "item"):
                value = value.item()
        except Exception:
            pass
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            if stripped.isdigit() or (stripped.startswith("-") and stripped[1:].isdigit()):
                try:
                    return int(stripped)
                except Exception:
                    return stripped
            return stripped
        return value

    def record_rule_score_snapshots_bulk(
        self,
        client_id: str,
        rows: List[Dict[str, Any]],
        conn: Any,
    ) -> int:
        """Bulk equivalent of ``record_rule_score_snapshot(only_if_changed=True)``.

        Ensures the history table once, loads the latest snapshot per
        ``(rule_id, siem_id, space)`` for the client in a single query, and
        inserts only the rows whose score payload changed — instead of four
        queries per rule during a sync. Returns the number of rows inserted.
        """
        if not rows:
            return 0
        norm = self._norm_score_value
        score_columns = self._SCORE_COLUMNS
        self._ensure_rule_score_history_table(conn)
        latest: Dict[Tuple[Any, Any, Any], List[Any]] = {}
        for rec in conn.execute(
            "SELECT rule_id, siem_id, space, " + ", ".join(score_columns) + " "
            "FROM rule_score_history WHERE client_id = ? "
            "QUALIFY row_number() OVER ("
            "PARTITION BY rule_id, siem_id, space ORDER BY created_at DESC) = 1",
            [client_id],
        ).fetchall():
            latest[(rec[0], rec[1], rec[2])] = [norm(v) for v in rec[3:]]
        version_at = score_columns.index("scoring_version")
        for prev in latest.values():
            if prev[version_at] is None:
                prev[version_at] = 1

        columns = ["rule_id", "siem_id", "space", "client_id", *score_columns]
        to_insert: List[List[Any]] = []
        for row in rows:
            rule_id, siem_id = row.get("rule_id"), row.get("siem_id")
            space = row.get("space") or "default"
            values = [row.get(col) for col in score_columns]
            if norm(values[version_at]) is None:
                values[version_at] = 1
            previous = latest.get((rule_id, siem_id, space))
            if previous is not None and previous == [norm(v) for v in values]:
                continue
            to_insert.append([rule_id, siem_id, space, client_id, *values])
        if to_insert:
            # DataFrame bulk insert (executemany is row-by-row in DuckDB).
            insert_df = pd.DataFrame(to_insert, columns=columns)
            conn.register("score_history_src", insert_df)
            try:
                conn.execute(
                    f"INSERT INTO rule_score_history ({', '.join(columns)}) "
                    f"SELECT {', '.join(columns)} FROM score_history_src"
                )
            finally:
                conn.unregister("score_history_src")
        return len(to_insert)

    def record_rule_score_snapshot(
        self,
        rule_id: str,
        siem_id: str,
        space: str,
        client_id: str,
        rule_data: Dict[str, Any],
        created_at: Optional[datetime] = None,
        only_if_changed: bool = False,
        conn: Optional[Any] = None,
    ) -> Optional[str]:
        """Store the score payload for one synced rule.

        When ``only_if_changed`` is true, this performs a delta check against
        the latest historical row for the same ``(rule_id, siem_id, space,
        client_id)`` and skips writes when score payloads are identical.
        """
        score_columns = [
            "score",
            "quality_score",
            "meta_score",
            "score_mapping",
            "score_field_type",
            "score_search_time",
            "score_language",
            "score_note",
            "score_override",
            "score_tactics",
            "score_techniques",
            "score_author",
            "score_highlights",
        ]

        _norm = self._norm_score_value

        local_conn = conn
        owns_conn = local_conn is None
        if owns_conn:
            local_conn_cm = self.get_connection()
            local_conn = local_conn_cm.__enter__()
        try:
            self._ensure_rule_score_history_table(local_conn)
            columns = [
                "rule_id", "siem_id", "space", "client_id", *score_columns
            ]
            values = [
                rule_id,
                siem_id,
                space,
                client_id,
                *[rule_data.get(col) for col in score_columns],
            ]

            if only_if_changed:
                previous = local_conn.execute(
                    "SELECT " + ", ".join(score_columns) + " "
                    "FROM rule_score_history "
                    "WHERE rule_id = ? AND siem_id = ? AND space = ? AND client_id = ? "
                    "ORDER BY created_at DESC LIMIT 1",
                    [rule_id, siem_id, space, client_id],
                ).fetchone()
                if previous is not None:
                    if [_norm(v) for v in previous] == [_norm(v) for v in values[4:]]:
                        return None

            if created_at is None:
                local_conn.execute(
                    f"INSERT INTO rule_score_history ({', '.join(columns)}) VALUES ({', '.join(['?'] * len(columns))})",
                    values,
                )
            else:
                local_conn.execute(
                    f"INSERT INTO rule_score_history ({', '.join(columns)}, created_at) VALUES ({', '.join(['?'] * len(columns))}, ?)",
                    values + [created_at],
                )
            row = local_conn.execute(
                "SELECT id FROM rule_score_history "
                "WHERE rule_id = ? AND siem_id = ? AND space = ? AND client_id = ? "
                "ORDER BY created_at DESC LIMIT 1",
                [rule_id, siem_id, space, client_id],
            ).fetchone()
            return row[0] if row else None
        finally:
            if owns_conn:
                local_conn_cm.__exit__(None, None, None)

    def prune_orphan_score_history(self) -> int:
        """Delete the score history of rules that no longer exist in this tenant (deleted, moved
        or re-created under a new id). A rule is its (rule_id, siem_id, space); deprecated rules
        are still rules, so their history stays. Returns the number of rows removed."""
        with self.get_connection() as conn:
            if not conn.execute(
                "SELECT 1 FROM duckdb_tables() WHERE database_name = current_database() "
                "AND table_name = 'rule_score_history'"
            ).fetchone():
                return 0
            removed = conn.execute(
                "DELETE FROM rule_score_history h WHERE NOT EXISTS (SELECT 1 FROM detection_rules r "
                "WHERE r.rule_id = h.rule_id AND r.siem_id = h.siem_id AND r.space = h.space)"
            ).fetchone()[0]
            if removed:
                conn.execute("CHECKPOINT")
            return removed

    def get_rule_score_history(
        self,
        rule_id: str,
        siem_id: str,
        space: str,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Return one score snapshot per calendar day (the day's latest), newest first.

        A rule can be rescored many times a day (every sync); without this, the
        history table and score-over-time chart fill up with same-day noise
        instead of showing how the score moved day to day.
        """
        with self.get_connection() as conn:
            self._ensure_rule_score_history_table(conn)
            rows = conn.execute(
                """
                SELECT score, quality_score, meta_score, score_mapping, score_field_type, score_search_time, score_language, score_note, score_override, score_tactics, score_techniques, score_author, score_highlights, created_at, scoring_version
                FROM (
                    SELECT *, ROW_NUMBER() OVER (
                        PARTITION BY CAST(created_at AS DATE) ORDER BY created_at DESC
                    ) AS rn
                    FROM rule_score_history
                    WHERE rule_id = ? AND siem_id = ? AND space = ?
                )
                WHERE rn = 1
                ORDER BY created_at DESC
                LIMIT ?
                """,
                [rule_id, siem_id, space, limit],
            ).fetchall()
        return [
            {
                "score": row[0],
                "quality_score": row[1],
                "meta_score": row[2],
                "score_mapping": row[3],
                "score_field_type": row[4],
                "score_search_time": row[5],
                "score_language": row[6],
                "score_note": row[7],
                "score_override": row[8],
                "score_tactics": row[9],
                "score_techniques": row[10],
                "score_author": row[11],
                "score_highlights": row[12],
                "created_at": row[13],
                "scoring_version": row[14] or 1,
            }
            for row in rows
        ]
    
    # ── per-client scoring weights ───────────────────────────────────────
    def get_client_scoring(self, client_id: str) -> Dict[str, Any]:
        """The client's points per scoring check (defaults filled in) and who last changed them."""
        from app.scoring import DEFAULT_WEIGHTS, resolve_weights
        row = None
        try:
            with self.get_shared_connection() as conn:
                row = conn.execute(
                    "SELECT weights_json, updated_at, updated_by FROM client_scoring_weights WHERE client_id = ?",
                    [client_id],
                ).fetchone()
        except Exception:
            logger.warning("Could not read scoring weights for client %s; using defaults", client_label(client_id), exc_info=True)
        try:
            stored = json.loads(row[0]) if row and row[0] else {}
        except ValueError:
            stored = {}
        weights = resolve_weights(stored)
        return {"weights": weights, "custom": weights != DEFAULT_WEIGHTS,
                "updated_at": row[1] if row else None, "updated_by": row[2] if row else None}

    def set_client_scoring(self, client_id: str, weights: Dict[str, int], updated_by: str = "") -> None:
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO client_scoring_weights (client_id, weights_json, updated_at, updated_by) "
                "VALUES (?, ?, now(), ?) ON CONFLICT (client_id) DO UPDATE SET "
                "weights_json = EXCLUDED.weights_json, updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by",
                [client_id, json.dumps(weights, sort_keys=True), updated_by],
            )

    def reset_client_scoring(self, client_id: str) -> None:
        with self.get_shared_connection() as conn:
            conn.execute("DELETE FROM client_scoring_weights WHERE client_id = ?", [client_id])

    def rescore_rules_with_weights(self, client_id: str, weights: Dict[str, int]) -> Dict[str, int]:
        """Re-apply new weights to every stored rule of the ACTIVE tenant, without asking any SIEM.

        Uses the per-check fractions saved with each rule's ``score_detail``. Rules scored before
        fractions were stored are skipped and pick the weights up on their next sync. Records a
        score-history snapshot for every rule whose score changed.
        """
        from app.scoring import SCORING_VERSION, rescore_detail
        updates: List[Dict[str, Any]] = []
        skipped = 0
        with self.get_connection() as conn:
            self._ensure_rule_key_columns(conn)
            # Each rule's score detail from its own column (rule_facts), not its JSON.
            rows = conn.execute(f"SELECT rule_id, siem_id, space, {SCORE_DETAIL_SQL} FROM detection_rules").fetchall()
            for rule_id, siem_id, space, kept in rows:
                result = rescore_detail(_loads_dict(kept), weights)
                if result is None:
                    skipped += 1
                    continue
                detail, columns = result
                updates.append({"rule_id": rule_id, "siem_id": siem_id, "space": space, **columns,
                                "scoring_version": SCORING_VERSION, "score_detail": json.dumps(detail, default=str)})
            if updates:
                frame = pd.DataFrame(updates)
                conn.register("rescore_src", frame)
                try:
                    conn.execute(
                        "UPDATE detection_rules SET score = s.score, quality_score = s.quality_score, "
                        "meta_score = s.meta_score, score_mapping = s.score_mapping, "
                        "score_field_type = s.score_field_type, score_search_time = s.score_search_time, "
                        "score_language = s.score_language, score_note = s.score_note, "
                        "score_override = s.score_override, score_tactics = s.score_tactics, "
                        "score_techniques = s.score_techniques, score_author = s.score_author, "
                        "score_highlights = s.score_highlights, score_detail = s.score_detail "
                        "FROM rescore_src s WHERE detection_rules.rule_id = s.rule_id "
                        "AND detection_rules.siem_id = s.siem_id AND detection_rules.space = s.space"
                    )
                finally:
                    conn.unregister("rescore_src")
                self.record_rule_score_snapshots_bulk(client_id, updates, conn)
        return {"rescored": len(updates), "skipped": skipped}

    def _ensure_search_time_table(self, conn) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS rule_search_time_samples (
                rule_id VARCHAR NOT NULL,
                siem_id VARCHAR NOT NULL,
                space VARCHAR NOT NULL,
                executed_at VARCHAR NOT NULL,
                search_ms INTEGER NOT NULL
            )
        """)

    def get_search_time_history(self, per_rule: int = 10) -> Dict[Tuple[str, str, str], List[Tuple[str, int]]]:
        """Recent search durations per ``(rule_id, siem_id, space)``, newest first.

        Feeds the search-time score, which uses the median of recent runs
        instead of whichever single run happened to be last.
        """
        with self.get_connection() as conn:
            self._ensure_search_time_table(conn)
            rows = conn.execute(
                "SELECT rule_id, siem_id, space, executed_at, search_ms FROM rule_search_time_samples "
                "QUALIFY row_number() OVER (PARTITION BY rule_id, siem_id, space ORDER BY executed_at DESC) <= ?",
                [per_rule],
            ).fetchall()
        out: Dict[Tuple[str, str, str], List[Tuple[str, int]]] = {}
        for rule_id, siem_id, space, executed_at, ms in rows:
            out.setdefault((rule_id, siem_id, space), []).append((executed_at, int(ms)))
        for samples in out.values():
            samples.sort(reverse=True)
        return out

    def get_rule_search_times(self, rule_id: str, siem_id: str, space: str, limit: int = 10) -> List[int]:
        """Recent search durations (ms) recorded for one rule, newest first."""
        with self.get_connection() as conn:
            self._ensure_search_time_table(conn)
            rows = conn.execute(
                "SELECT search_ms FROM rule_search_time_samples WHERE rule_id = ? AND siem_id = ? AND space = ? "
                "ORDER BY executed_at DESC LIMIT ?",
                [rule_id, siem_id, space, int(limit)],
            ).fetchall()
        return [int(r[0]) for r in rows]

    def get_rule_search_samples(self, rule_id: str, siem_id: str, space: str) -> List[Tuple[str, int]]:
        """Every search time kept for one rule (the last 30 days), ``[(executed_at, ms)]`` oldest first:
        the rule window's chart (#76)."""
        with self.get_connection() as conn:
            self._ensure_search_time_table(conn)
            rows = conn.execute(
                "SELECT executed_at, search_ms FROM rule_search_time_samples WHERE rule_id = ? AND siem_id = ? "
                "AND space = ? ORDER BY executed_at", [rule_id, siem_id, space],
            ).fetchall()
        return [(str(at), int(ms)) for at, ms in rows]

    def clear_search_time_samples(self, rule_id: str, siem_id: str, space: str) -> None:
        with self.get_connection() as conn:
            self._ensure_search_time_table(conn)
            conn.execute(
                "DELETE FROM rule_search_time_samples WHERE rule_id = ? AND siem_id = ? AND space = ?",
                [rule_id, siem_id, space],
            )

    def rescore_rule_search_time(self, client_id: str, rule_id: str, siem_id: str, space: str,
                                 samples_ms: List[int]) -> Optional[int]:
        """Re-apply only the search-time check to one stored rule (no SIEM call).

        Returns the rule's new score, or ``None`` when its stored score predates per-check fractions
        (it then picks the search time up on its next sync).
        """
        from app.scoring import SCORING_VERSION, apply_search_time
        weights = self.get_client_scoring(client_id)["weights"]
        with self.get_connection() as conn:
            self._ensure_rule_key_columns(conn)
            rows = conn.execute(
                f"SELECT {SCORE_DETAIL_SQL} FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                [rule_id, siem_id, space],
            ).fetchall()
            if not rows:
                return None
            result = apply_search_time(_loads_dict(rows[0][0]), samples_ms, weights)
            if result is None:
                return None
            detail, columns = result
            text = json.dumps(detail, default=str)
            conn.execute(
                "UPDATE detection_rules SET score = ?, quality_score = ?, meta_score = ?, score_mapping = ?, "
                "score_field_type = ?, score_search_time = ?, score_language = ?, score_note = ?, score_override = ?, "
                "score_tactics = ?, score_techniques = ?, score_author = ?, score_highlights = ?, "
                "score_detail = ? WHERE rule_id = ? AND siem_id = ? AND space = ?",
                [columns["score"], columns["quality_score"], columns["meta_score"], columns["score_mapping"],
                 columns["score_field_type"], columns["score_search_time"], columns["score_language"],
                 columns["score_note"], columns["score_override"], columns["score_tactics"],
                 columns["score_techniques"], columns["score_author"], columns["score_highlights"],
                 text, rule_id, siem_id, space],
            )
            self.record_rule_score_snapshots_bulk(
                client_id,
                [{"rule_id": rule_id, "siem_id": siem_id, "space": space, **columns,
                  "scoring_version": SCORING_VERSION, "score_detail": text}],
                conn,
            )
        return int(columns["score"])

    def record_search_time_samples(self, samples: List[Dict[str, Any]], keep_days: int = 30) -> int:
        """Store new ``{rule_id, siem_id, space, executed_at, search_ms}`` samples (already-seen ones are skipped)."""
        rows = [s for s in samples if s.get("executed_at") and s.get("search_ms") is not None]
        if not rows:
            return 0
        frame = pd.DataFrame(rows, columns=["rule_id", "siem_id", "space", "executed_at", "search_ms"])
        frame["executed_at"] = frame["executed_at"].astype(str)
        frame = frame.drop_duplicates(subset=["rule_id", "siem_id", "space", "executed_at"])
        with self.get_connection() as conn:
            self._ensure_search_time_table(conn)
            conn.register("search_samples_src", frame)
            try:
                inserted = conn.execute(
                    "INSERT INTO rule_search_time_samples "
                    "SELECT s.rule_id, s.siem_id, s.space, s.executed_at, s.search_ms FROM search_samples_src s "
                    "WHERE NOT EXISTS (SELECT 1 FROM rule_search_time_samples t WHERE t.rule_id = s.rule_id "
                    "AND t.siem_id = s.siem_id AND t.space = s.space AND t.executed_at = s.executed_at) "
                    "RETURNING 1"
                ).fetchall()
            finally:
                conn.unregister("search_samples_src")
            cutoff = (datetime.now() - timedelta(days=keep_days)).strftime("%Y-%m-%dT%H:%M:%S")
            conn.execute("DELETE FROM rule_search_time_samples WHERE executed_at < ?", [cutoff])
        return len(inserted)

    def bootstrap_rule_history_from_elastic(
        self,
        rule_data: Dict[str, Any],
        client_id: str,
    ) -> None:
        """Bootstrap lifecycle history for one rule (see the bulk form)."""
        self.bootstrap_rule_history_bulk([rule_data], client_id)

    @staticmethod
    def _relink_history_by_object_id(conn) -> int:
        """Move history recorded under a rule's Kibana saved-object id to the rule's own key.

        Until 6.0.2 the sync's Elastic 'created'/'edited' events were keyed by the saved-object
        id, which no rule row carries since rules are keyed by their portable rule_id, so those
        events never showed. A history row is moved only when its id is exactly the saved-object
        id of a rule at the same SIEM and space. An Elastic 'created' or 'edited' event the move
        duplicates (the same event under both keys) is dropped, keeping the earliest.
        Idempotent: once done it matches nothing.
        """
        from app.services.rule_facts import object_id_sql, ready
        ready(conn)
        match = ("h.siem_id = r.siem_id AND h.space = r.space "
                 f"AND h.rule_id = {object_id_sql('r')} AND h.rule_id <> r.rule_id")
        if not conn.execute(f"SELECT count(*) FROM rule_lifecycle_history h, detection_rules r "
                            f"WHERE {match}").fetchone()[0]:
            return 0
        with history_index_dropped(conn, "idx_rule_lifecycle_rule"):
            moved = conn.execute(f"UPDATE rule_lifecycle_history h SET rule_id = r.rule_id "
                                 f"FROM detection_rules r WHERE {match}").fetchone()[0]
        if moved:
            conn.execute(
                "DELETE FROM rule_lifecycle_history WHERE id IN ("
                " SELECT id FROM (SELECT id, row_number() OVER ("
                "  PARTITION BY rule_id, siem_id, space, action,"
                "   CASE WHEN action = 'edited' THEN json_extract_string(detail, '$.elastic_timestamp') END"
                "  ORDER BY created_at, id) AS n"
                "  FROM rule_lifecycle_history WHERE action IN ('created', 'edited') AND actor_name = 'elastic'"
                "  AND json_extract_string(detail, '$.source') = 'elastic_sync') WHERE n > 1)"
            )
            logger.info("Rule history: attached %d event(s) recorded under a saved-object id.", moved)
        return moved

    @staticmethod
    def _localise_synced_history_times(conn) -> int:
        """Give the sync's Elastic events TIDE's local time.

        Until 6.2.2 a 'created' or 'edited' event found at a sync was timed by Kibana's timestamp
        in UTC, while every other history entry is in local time: they sorted out of order, and a
        sync took a TIDE edit coming back from Kibana for a new edit. Such an event still has the
        time of its ``elastic_timestamp``; it moves to that time in local time. Idempotent: once
        done it changes nothing.
        """
        rows = conn.execute(
            "SELECT id, created_at FROM rule_lifecycle_history "
            "WHERE json_extract_string(detail, '$.source') = 'elastic_sync' "
            "AND created_at = TRY_CAST(json_extract_string(detail, '$.elastic_timestamp') AS TIMESTAMP)"
        ).fetchall()
        moved = [(history_id, utc_to_local(ts)) for history_id, ts in rows if utc_to_local(ts) != ts]
        if moved:
            conn.register("history_times_src", pd.DataFrame(moved, columns=["id", "created_at"]))
            try:
                with history_index_dropped(conn, "idx_rule_lifecycle_created"):
                    conn.execute("UPDATE rule_lifecycle_history h SET created_at = s.created_at "
                                 "FROM history_times_src s WHERE h.id = s.id")
            finally:
                conn.unregister("history_times_src")
            logger.info("Rule history: moved %d synced event(s) from UTC to local time.", len(moved))
        return len(moved)

    def bootstrap_rule_history_bulk(
        self,
        records: List[Dict[str, Any]],
        client_id: str,
    ) -> int:
        """Bootstrap lifecycle history from Elastic metadata for many rules.

        For each record, extracts created_by/created_at from ``raw_data`` and
        records a 'created' event if this is the rule's first appearance in
        TIDE, plus an 'edited' event when Elastic's ``updated_at`` is newer
        and not already recorded. The history table is ensured and the
        existing events are loaded once, and new events are inserted in one
        batch — instead of a table check, a query and 1-2 inserts per rule.
        Returns the number of events inserted. Events are timed in local time, like every other
        history entry; ``elastic_timestamp`` keeps Kibana's own time (UTC).
        """
        # (rule_id, siem_id, space) -> [has_created, {elastic edit timestamps}]
        state: Dict[Tuple[Any, Any, Any], List[Any]] = {}
        with self.get_connection() as conn:
            self._ensure_rule_lifecycle_history_table(conn)
            self._relink_history_by_object_id(conn)
            self._localise_synced_history_times(conn)
            for rule_id, siem_id, space, action, detail_json in conn.execute(
                "SELECT rule_id, siem_id, space, action, detail FROM rule_lifecycle_history "
                "WHERE action = 'created' OR action = 'edited'"
            ).fetchall():
                entry = state.setdefault((rule_id, siem_id, space), [False, set()])
                if action == "created":
                    entry[0] = True
                    continue
                try:
                    detail = json.loads(detail_json) if detail_json else {}
                except Exception:
                    detail = {}
                if detail.get("source") == "elastic_sync":
                    entry[1].add(detail.get("elastic_timestamp"))

            events: List[List[Any]] = []
            for rule_data in records:
                siem_id = rule_data.get("siem_id")
                space = rule_data.get("space") or rule_data.get("space_id") or "default"
                raw_data = rule_data.get("raw_data") or {}
                # Key by the identity ``save_audit_results`` persists: Elastic's portable
                # ``rule_id`` (see normalize_rule_id there), not the saved-object ``id``. Rule
                # cards look history up by the stored id, so any other key leaves the event
                # unattached.
                rule_id = raw_data.get("rule_id") or rule_data.get("rule_id")
                if not all([rule_id, siem_id, space]):
                    continue

                created_by = (raw_data.get("created_by") or "").strip()
                updated_by = (raw_data.get("updated_by") or created_by or "").strip()
                created_utc = kibana_utc(raw_data.get("created_at"))
                created_at = utc_to_local(created_utc) or datetime.now()
                updated_utc = kibana_utc(raw_data.get("updated_at"))
                updated_at = utc_to_local(updated_utc)
                updated_stamp = updated_utc.isoformat() if updated_utc else ""
                has_created, elastic_edits = state.get((rule_id, siem_id, space), (False, set()))

                if not has_created and raw_data.get("type") == "wazuh":
                    # Wazuh keeps no creation date or author for a rule (app.services.wazuh_sync).
                    events.append([
                        str(uuid.uuid4()), rule_id, siem_id, space, client_id, "created", None, "Wazuh",
                        json.dumps({"source": "wazuh_sync", "message": "In Wazuh when TIDE first read it."}),
                        created_at,
                    ])
                elif not has_created:
                    events.append([
                        str(uuid.uuid4()), rule_id, siem_id, space, client_id, "created", None, "elastic",
                        json.dumps({
                            "source": "elastic_sync",
                            "message": "Created in Kibana before initial sync.",
                            "elastic_timestamp": (created_utc or created_at).isoformat(),
                            "kibana_user": created_by or "",
                        }),
                        created_at,
                    ])

                if updated_at and updated_at > created_at and updated_stamp not in elastic_edits:
                    events.append([
                        str(uuid.uuid4()), rule_id, siem_id, space, client_id, "edited", None, "elastic",
                        json.dumps({
                            "source": "elastic_sync",
                            "message": "Updated in Kibana before sync.",
                            "changed_fields": "updated_at, updated_by",
                            "field_diffs": [
                                {"field": "updated_at", "before": "-", "after": updated_stamp},
                                {"field": "updated_by", "before": "-", "after": updated_by or ""},
                            ],
                            "elastic_timestamp": updated_stamp,
                            "kibana_user": updated_by or "",
                        }),
                        updated_at,
                    ])

            self._insert_history_rows(conn, events)
        return len(events)

    @staticmethod
    def _insert_history_rows(conn, events: List[List[Any]]) -> None:
        """Insert lifecycle history rows ``[id, rule_id, siem_id, space, client_id, action,
        actor_user_id, actor_name, detail, created_at]`` at once."""
        if not events:
            return
        # DataFrame bulk insert: ~50x faster than executemany, which
        # DuckDB runs row-by-row (with index maintenance) per call.
        cols = ["id", "rule_id", "siem_id", "space", "client_id", "action",
                "actor_user_id", "actor_name", "detail", "created_at"]
        events_df = pd.DataFrame(events, columns=cols)
        events_df["actor_user_id"] = events_df["actor_user_id"].astype("object")
        conn.register("lifecycle_events_src", events_df)
        try:
            conn.execute(
                f"INSERT INTO rule_lifecycle_history ({', '.join(cols)}) "
                f"SELECT {', '.join(cols)} FROM lifecycle_events_src"
            )
        finally:
            conn.unregister("lifecycle_events_src")
    
    # --- THREAT ACTOR OPERATIONS ---

    def _client_has_opencti(self, client_id: Optional[str]) -> bool:
        """Return True when *client_id* has at least one ACTIVE CTI connector linked.

        Post-5.0.0: the legacy ``client_opencti_map`` + ``opencti_inventory``
        tables are dropped (migration 50). Linkage now lives in
        ``cti_connector_clients`` keyed against ``cti_connectors`` (any
        vendor — OpenCTI TAXII, Mandiant, CrowdStrike, MITRE, GreyNoise).
        """
        if not client_id:
            return False
        try:
            with self.get_shared_connection() as conn:
                row = conn.execute(
                    "SELECT 1 FROM cti_connector_clients ccc "
                    "JOIN cti_connectors c ON c.id = ccc.connector_id "
                    "WHERE ccc.client_id = ? "
                    "AND COALESCE(c.is_active, TRUE) = TRUE "
                    "LIMIT 1",
                    [client_id],
                ).fetchone()
            return bool(row)
        except Exception as exc:
            logger.warning(f"_client_has_opencti({client_label(client_id)}) failed: {exc}")
            return False

    # ─── MITRE-source detection (used by threat-actor isolation) ─────
    # 4.1.5 — A threat_actors row is considered "MITRE baseline" (visible to
    # every client) if its ``source`` array contains any string that begins
    # with ``"mitre"`` (case-insensitive). That covers every form
    # ``cti_helper.process_stix_bundle`` writes — ``"MITRE: enterprise"``,
    # ``"MITRE: ics"``, ``"MITRE: mobile"``, ``"MITRE: pre"`` — plus historic
    # variants like ``"mitre-enterprise"`` / ``"mitre:ics"`` and the bare
    # ``"mitre"`` token. Anything else is treated as OpenCTI-sourced and is
    # per-tenant.
    @staticmethod
    def _row_is_mitre(source_value) -> bool:
        if hasattr(source_value, "tolist"):
            source_value = source_value.tolist()
        if source_value is None:
            return False
        if not isinstance(source_value, (list, tuple, set)):
            source_value = [source_value]
        if not source_value:
            return False
        for s in source_value:
            if not s:
                continue
            tok = str(s).strip().lower()
            if tok == "mitre" or tok.startswith("mitre:") or tok.startswith("mitre-") or tok.startswith("mitre "):
                return True
        return False

    def clear_octi_threat_actors_in_active_db(self) -> int:
        """Delete OpenCTI-sourced threat_actors rows from the active DB context.

        In a tenant DB the table is the client's OpenCTI actors, so this wipes it,
        a copy of MITRE's an earlier version left there included, but keeps the
        attackers its running simulations added (source ``Simulation``): their
        clean-up removes them. Without a tenant context it keeps any MITRE-sourced
        rows, so the shared DB does not lose its baseline.
        """
        from app.services.tenant_manager import get_tenant_db_path
        in_tenant = get_tenant_db_path() is not None
        try:
            with self.get_connection() as conn:
                # Count first (DuckDB rowcount on bulk DELETE is unreliable).
                rows = conn.execute("SELECT name, source FROM threat_actors").fetchall()
                def simulated(src) -> bool:
                    src = src.tolist() if hasattr(src, "tolist") else src
                    return "Simulation" in (src if isinstance(src, (list, tuple)) else [src])
                victims = [r[0] for r in rows
                           if not simulated(r[1]) and (in_tenant or not self._row_is_mitre(r[1]))]
                if not victims:
                    return 0
                conn.executemany(
                    "DELETE FROM threat_actors WHERE name = ?",
                    [[v] for v in victims],
                )
                return len(victims)
        except Exception as exc:
            logger.error(f"clear_octi_threat_actors_in_active_db failed: {exc}")
            return 0

    def save_octi_threat_actors_to_active_db(self, df) -> int:
        """Upsert OpenCTI-sourced threat_actors rows into the active DB context.

        4.1.5 isolation: callers must wrap this in
        ``tenant_manager.tenant_context_for(client_id)`` so the rows land in
        the correct tenant DB.

        4.1.19 hardening: refuse to run without an active tenant context.
        Falling back to the shared DB historically caused OpenCTI-sourced
        actors from one tenant's link to bleed into every other tenant's
        landscape view (the shared ``threat_actors`` table is read by every
        tenant before its per-tenant rows are merged in). Every tenant now
        owns its own DuckDB file, so a missing context is a bug, not a
        legacy fallback path.

        Mirrors the input shape of ``app.database.save_threat_data`` but uses
        the tenant-aware connection pool. Returns the number of rows
        upserted.
        """
        if df is None or df.empty:
            return 0
        from app.services.tenant_manager import get_tenant_db_path
        if get_tenant_db_path() is None:
            logger.error(
                "save_octi_threat_actors_to_active_db refused: no tenant "
                "context active. Wrap the call in "
                "tenant_manager.tenant_context_for(client_id). Writing "
                "OpenCTI rows to the shared DB would leak them into every "
                "tenant's threat landscape."
            )
            return 0
        try:
            from datetime import datetime as _dt
            df = df.copy()
            df.columns = [c.lower().strip() for c in df.columns]
            renames = {"actor": "name", "type": "origin"}
            df.rename(columns=renames, inplace=True)
            if "ttp_count" not in df.columns and "ttps" in df.columns:
                df["ttp_count"] = df["ttps"].apply(
                    lambda x: len(x) if isinstance(x, list) else 0
                )
            if "last_updated" not in df.columns:
                df["last_updated"] = _dt.now()
            for col in ("description", "aliases", "origin"):
                if col not in df.columns:
                    df[col] = None
            if "source" not in df.columns:
                df["source"] = [["OCTI"]] * len(df)
            df["source"] = df["source"].apply(
                lambda x: x if isinstance(x, list) else (
                    [x] if x else ["OCTI"]
                )
            )
            df["ttps"] = df["ttps"].apply(
                lambda x: x if isinstance(x, list) else []
            )

            # 4.1.19: alias-aware merge. OpenCTI and MITRE often disagree
            # on the canonical name for the same actor (e.g. MITRE calls
            # them "APT28" with "Fancy Bear" in aliases, OpenCTI returns
            # "FANCY BEAR" with "APT28" in aliases). Without merging, the
            # Threat Landscape shows two rows for the same group. Build a
            # lookup of every known name+alias (case-insensitive) from the
            # shared MITRE catalog AND any rows already in the tenant DB,
            # then rewrite each incoming OCTI ``name`` to the canonical
            # name it matches. MITRE-sourced canonicals win over OCTI when
            # both match, so the user-visible name stays consistent with
            # the ATT&CK framework.
            def _split_aliases(raw):
                if not raw:
                    return []
                if isinstance(raw, list):
                    items = raw
                else:
                    items = str(raw).split(",")
                return [a.strip() for a in items if a and str(a).strip()]

            alias_to_canonical: dict = {}
            canonical_is_mitre: dict = {}

            def _register(name: str, aliases_raw, is_mitre: bool):
                if not name:
                    return
                key = name.lower()
                # MITRE canonical always wins; otherwise first writer wins.
                if key not in alias_to_canonical or (
                    is_mitre and not canonical_is_mitre.get(
                        alias_to_canonical[key], False
                    )
                ):
                    alias_to_canonical[key] = name
                    canonical_is_mitre[name] = is_mitre
                canonical = alias_to_canonical[key]
                for alias in _split_aliases(aliases_raw):
                    akey = alias.lower()
                    if akey == key:
                        continue
                    # Don't overwrite a MITRE-owned alias with an OCTI one.
                    if akey in alias_to_canonical and canonical_is_mitre.get(
                        alias_to_canonical[akey], False
                    ):
                        continue
                    alias_to_canonical[akey] = canonical

            # Seed the lookup from existing rows (shared MITRE first so it
            # claims canonical ownership, then tenant DB).
            try:
                with self.get_shared_connection() as sconn:
                    for _n, _a, _s in sconn.execute(
                        "SELECT name, aliases, source FROM threat_actors"
                    ).fetchall():
                        _register(_n, _a, self._row_is_mitre(_s))
            except Exception as _exc:
                logger.warning(
                    f"save_octi_threat_actors_to_active_db: "
                    f"failed to seed MITRE alias map: {_exc}"
                )

            saved = 0
            with self.get_connection() as conn:
                # Seed from any rows already in this tenant DB (previous OCTI
                # sync) so re-runs stay stable.
                try:
                    for _n, _a, _s in conn.execute(
                        "SELECT name, aliases, source FROM threat_actors"
                    ).fetchall():
                        _register(_n, _a, self._row_is_mitre(_s))
                except Exception:
                    pass

                for _, row in df.iterrows():
                    name = row.get("name")
                    if not name:
                        continue

                    # Resolve canonical name via alias map.
                    candidates = {name.lower()} | {
                        a.lower() for a in _split_aliases(row.get("aliases"))
                    }
                    canonical = None
                    for cand in candidates:
                        hit = alias_to_canonical.get(cand)
                        if hit:
                            # Prefer a MITRE-owned canonical if multiple hit.
                            if canonical is None or (
                                canonical_is_mitre.get(hit, False)
                                and not canonical_is_mitre.get(canonical, False)
                            ):
                                canonical = hit
                    if canonical is None:
                        canonical = name
                    # Remember for the rest of the batch so later OCTI rows
                    # whose alias list overlaps merge into the same row.
                    _register(canonical, row.get("aliases"), False)

                    # Union the aliases string with whatever the canonical
                    # row already has, so MITRE's alias list survives the
                    # OCTI update.
                    existing_aliases = ""
                    try:
                        existing_aliases = conn.execute(
                            "SELECT aliases FROM threat_actors WHERE name = ?",
                            [canonical],
                        ).fetchone()
                        existing_aliases = (
                            existing_aliases[0] if existing_aliases else ""
                        ) or ""
                    except Exception:
                        existing_aliases = ""
                    merged_aliases_set = []
                    seen_alias = set()
                    # Include the *other* canonical names of this group so
                    # the alias field always carries the OCTI display name
                    # when MITRE wins (and vice versa).
                    for src in (
                        existing_aliases,
                        row.get("aliases"),
                        name if name.lower() != canonical.lower() else "",
                    ):
                        for a in _split_aliases(src):
                            akey = a.lower()
                            if akey == canonical.lower() or akey in seen_alias:
                                continue
                            seen_alias.add(akey)
                            merged_aliases_set.append(a)
                    merged_aliases = (
                        ", ".join(merged_aliases_set)
                        if merged_aliases_set else None
                    )

                    # 4.1.19: union the source array on conflict so the
                    # MITRE-baseline marker is preserved when an OpenCTI
                    # actor name collides with a MITRE actor name (e.g.
                    # APT28, Lazarus). Previously ``SET source =
                    # EXCLUDED.source`` overwrote ``["MITRE: enterprise"]``
                    # with ``["OCTI"]``, which then caused the row to be
                    # filtered out for tenants without an OpenCTI link
                    # (``_row_is_mitre`` no longer matched).
                    conn.execute(
                        """
                        INSERT INTO threat_actors
                            (name, description, ttps, ttp_count, aliases,
                             origin, source, last_updated)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (name) DO UPDATE SET
                            -- Two OpenCTI intrusion sets that are one actor (APT28 and Fancy
                            -- Bear) keep both their techniques; the sync clears the client's
                            -- OpenCTI actors first, so none is left from before.
                            ttps = list_distinct(list_concat(COALESCE(threat_actors.ttps, []),
                                                             COALESCE(EXCLUDED.ttps, []))),
                            ttp_count = len(list_distinct(list_concat(COALESCE(threat_actors.ttps, []),
                                                                      COALESCE(EXCLUDED.ttps, [])))),
                            source = list_distinct(
                                list_concat(
                                    COALESCE(threat_actors.source, []),
                                    COALESCE(EXCLUDED.source, [])
                                )
                            ),
                            aliases = EXCLUDED.aliases,
                            description = COALESCE(EXCLUDED.description,
                                                   threat_actors.description),
                            origin = COALESCE(EXCLUDED.origin,
                                              threat_actors.origin),
                            last_updated = EXCLUDED.last_updated
                        """,
                        [
                            canonical,
                            row.get("description"),
                            row["ttps"],
                            int(row.get("ttp_count") or 0),
                            merged_aliases,
                            row.get("origin"),
                            row["source"],
                            row.get("last_updated"),
                        ],
                    )
                    saved += 1
            return saved
        except Exception as exc:
            logger.error(f"save_octi_threat_actors_to_active_db failed: {exc}")
            return 0

    def get_threat_actors(self, client_id: Optional[str] = None) -> List[ThreatActor]:
        """Get all threat actors ordered by TTP count.

        Isolation rules:
        * MITRE-sourced actors live in the **shared** DB and are visible to
          every client (loaded by the threat sync's MITRE phase). Only those
          are read from it, and only their MITRE sources: OpenCTI data an
          earlier version merged in there never reaches a client
          (sync.rebuild_shared_actors_if_mixed clears it at start).
        * OpenCTI-sourced actors live in the **tenant** DB and are only
          returned when the request is in that tenant's context. One that is
          a MITRE actor (by name, as the OpenCTI save resolves aliases to
          MITRE's name) merges into it: MITRE's techniques plus OpenCTI's.
        ``client_id`` is kept for callers; the tenant context decides.
        """
        from app.services.tenant_manager import get_tenant_db_path
        in_tenant_ctx = get_tenant_db_path() is not None

        with self.get_shared_connection() as conn:
            df = conn.execute(
                "SELECT * FROM threat_actors ORDER BY ttp_count DESC"
            ).df()

            actors = []
            for _, row in df.iterrows():
                ttps = row.get('ttps', [])
                if hasattr(ttps, 'tolist'):
                    ttps = ttps.tolist()
                
                source = row.get('source', [])
                if hasattr(source, 'tolist'):
                    source = source.tolist()
                
                # Handle NaN values for optional string fields
                import math
                origin_val = row.get('origin')
                if origin_val is None or (isinstance(origin_val, float) and math.isnan(origin_val)):
                    origin_val = None
                    
                description_val = row.get('description')
                if description_val is None or (isinstance(description_val, float) and math.isnan(description_val)):
                    description_val = None
                    
                aliases_val = row.get('aliases')
                if aliases_val is None or (isinstance(aliases_val, float) and math.isnan(aliases_val)):
                    aliases_val = None
                
                # MITRE's actors only, with their MITRE sources only.
                source = [s for s in (source if isinstance(source, list) else []) if self._row_is_mitre([s])]
                if not source:
                    continue
                actors.append(ThreatActor(
                    name=row.get('name', ''),
                    description=description_val,
                    ttps=ttps,
                    ttp_count=row.get('ttp_count', 0),
                    aliases=aliases_val,
                    origin=origin_val,
                    source=source,
                    last_updated=row.get('last_updated'),
                ))

        # Tenant DB OpenCTI rows (4.1.5 isolation). Only attempt this when a
        # tenant context is active AND the tenant DB is registered, so the
        # shared DB read above is not duplicated for legacy/primary clients.
        if in_tenant_ctx:
            try:
                with self.get_connection() as tconn:
                    tdf = tconn.execute(
                        "SELECT * FROM threat_actors ORDER BY ttp_count DESC"
                    ).df()
                import math as _math
                # 4.1.19: when a tenant row's name matches a shared row
                # (alias-aware merge writes OCTI updates under the MITRE
                # canonical name), union the source markers and aliases
                # into the shared row instead of dropping the tenant copy
                # silently — otherwise the OCTI badge for actors like
                # APT28 / Lazarus disappears even though OpenCTI knows
                # about them.
                by_name = {a.name: a for a in actors}
                for _, row in tdf.iterrows():
                    name = row.get("name", "")
                    if not name:
                        continue
                    ttps = row.get("ttps", [])
                    if hasattr(ttps, "tolist"):
                        ttps = ttps.tolist()
                    source = row.get("source", [])
                    if hasattr(source, "tolist"):
                        source = source.tolist()
                    # The client's table holds its OpenCTI actors, and the attackers of its running
                    # simulations (sim/client.py): a copy of MITRE's or a removed vendor's left there by an
                    # earlier version is neither, and shows nowhere.
                    from app.services.cti_source_labels import display_label
                    labels = {display_label(str(s or "")) for s in (source if isinstance(source, list) else [])}
                    if "Simulation" in labels:
                        source = ["Simulation"]
                    elif "OpenCTI" in labels:
                        source = ["OCTI"]
                    else:
                        continue
                    origin_val = row.get("origin")
                    if origin_val is None or (isinstance(origin_val, float)
                                              and _math.isnan(origin_val)):
                        origin_val = None
                    description_val = row.get("description")
                    if description_val is None or (isinstance(description_val, float)
                                                   and _math.isnan(description_val)):
                        description_val = None
                    aliases_val = row.get("aliases")
                    if aliases_val is None or (isinstance(aliases_val, float)
                                               and _math.isnan(aliases_val)):
                        aliases_val = None

                    existing = by_name.get(name)
                    if existing is not None:
                        # Merge: MITRE's techniques plus OpenCTI's, union
                        # source markers, union aliases string, prefer shared
                        # description (MITRE-curated) but fall back to OCTI's
                        # if shared is empty.
                        merged_ttps = list(existing.ttps or [])
                        for t in (ttps or []):
                            if t and t not in merged_ttps:
                                merged_ttps.append(t)
                        existing.ttps = merged_ttps
                        existing.ttp_count = len(merged_ttps)
                        merged_src = list(existing.source or [])
                        for s in (source or []):
                            if s and s not in merged_src:
                                merged_src.append(s)
                        existing.source = merged_src
                        if aliases_val:
                            existing_aliases = existing.aliases or ""
                            seen = {
                                a.strip().lower()
                                for a in existing_aliases.split(",")
                                if a.strip()
                            }
                            extra = []
                            for a in aliases_val.split(","):
                                ak = a.strip()
                                if ak and ak.lower() not in seen:
                                    extra.append(ak)
                                    seen.add(ak.lower())
                            if extra:
                                existing.aliases = ", ".join(
                                    ([existing_aliases] if existing_aliases else [])
                                    + extra
                                )
                        if not existing.description and description_val:
                            existing.description = description_val
                        continue

                    new_actor = ThreatActor(
                        name=name,
                        description=description_val,
                        ttps=ttps,
                        ttp_count=row.get("ttp_count", 0),
                        aliases=aliases_val,
                        origin=origin_val,
                        source=source if isinstance(source, list) else [],
                        last_updated=row.get("last_updated"),
                    )
                    actors.append(new_actor)
                    by_name[name] = new_actor
                actors.sort(key=lambda a: (a.ttp_count or 0), reverse=True)
            except Exception as exc:
                logger.warning(
                    f"get_threat_actors: tenant DB read failed for "
                    f"client {client_label(client_id)}: {exc}"
                )

        return actors
    
    def get_covered_ttps_by_space(self, space: str = "production") -> Set[str]:
        """Get TTPs covered by enabled detection rules in a specific space."""
        with self.get_connection() as conn:
            result = conn.execute("""
                SELECT DISTINCT unnest(mitre_ids) 
                FROM detection_rules 
                WHERE enabled = 1 AND LOWER(space) = LOWER(?)
            """, [space]).fetchall()
            return {row[0].upper() for row in result if row[0]}
    
    def get_technique_rule_counts(self, space: str = "production") -> dict:
        """Get count of enabled rules per MITRE technique in a specific space."""
        with self.get_connection() as conn:
            try:
                # Use CTE to unnest first, then group
                result = conn.execute("""
                    WITH unnested AS (
                        SELECT UPPER(unnest(mitre_ids)) as technique
                        FROM detection_rules 
                        WHERE enabled = 1 AND LOWER(space) = LOWER(?)
                    )
                    SELECT technique, COUNT(*) as rule_count
                    FROM unnested
                    WHERE technique IS NOT NULL
                    GROUP BY technique
                """, [space]).fetchall()
                return {row[0]: row[1] for row in result if row[0]}
            except Exception as e:
                logger.warning(f"Failed to get technique rule counts: {e}")
                return {}
    
    def get_threat_landscape_metrics(self, client_id: str = None) -> "ThreatLandscapeMetrics":
        """Calculate comprehensive threat landscape metrics.
        If client_id provided, coverage is scoped to every ``(siem_id, space)`` destination linked
        to the client, as get_covered_ttps_for_client counts it. Composite scope is mandatory — a
        space-only filter would leak TTP coverage from any other SIEM that
        shares a Kibana space name (CLAUDE.md §8.2 g4)."""
        from app.models.threats import ThreatLandscapeMetrics

        # Pre-fetch composite scopes outside the main connection. Every linked destination: a
        # destination's name is a label, never a key (CLAUDE.md §6).
        prod_scopes = None
        if client_id:
            prod_scopes = self.get_client_siem_scopes(client_id)
        
        # The actors are exactly those Threat Landscape lists (get_threat_actors): MITRE's, which
        # every client sees, and the client's own OpenCTI actors merged in. Only rule *coverage*
        # is scoped to the active client's production SIEM spaces below.
        import pandas as pd
        actors = self.get_threat_actors(client_id=client_id)
        if not actors:
            return ThreatLandscapeMetrics()
        df = pd.DataFrame([{"name": a.name, "ttp_count": a.ttp_count or 0, "ttps": list(a.ttps or []),
                            "origin": a.origin, "source": list(a.source or [])} for a in actors])

        with self.get_connection() as conn:
            # Get covered TTPs inline (avoid nested connection)
            if prod_scopes is not None:
                if prod_scopes:
                    frag, params = _scope_predicate(prod_scopes)
                    covered_result = conn.execute(f"""
                        SELECT DISTINCT unnest(mitre_ids)
                        FROM detection_rules
                        WHERE enabled = 1 AND {frag}
                    """, params).fetchall()
                else:
                    # Client has 0 mapped (siem,space) pairs — no covered TTPs
                    covered_result = []
            else:
                covered_result = conn.execute("""
                    SELECT DISTINCT unnest(mitre_ids) 
                    FROM detection_rules 
                    WHERE enabled = 1
                """).fetchall()
            covered_ttps = {row[0].upper() for row in covered_result if row[0]}
            
            # Basic counts
            total_actors = len(df)
            total_ttps = int(df['ttp_count'].sum()) if 'ttp_count' in df.columns else 0
            
            # Gather all unique TTPs across all actors
            all_ttps = set()
            for ttps_list in df['ttps']:
                if ttps_list is not None and hasattr(ttps_list, '__len__') and len(ttps_list) > 0:
                    for t in ttps_list:
                        all_ttps.add(str(t).strip().upper())
            
            unique_ttps = len(all_ttps)
            
            # Coverage stats
            covered_unique = all_ttps.intersection(covered_ttps)
            uncovered_unique = all_ttps - covered_ttps
            covered_count = len(covered_unique)
            uncovered_count = len(uncovered_unique)
            global_coverage_pct = round((covered_count / unique_ttps * 100), 1) if unique_ttps > 0 else 0
            
            # Actor stats
            avg_ttps = round(total_ttps / total_actors, 1) if total_actors > 0 else 0
            
            # Origin breakdown
            origin_breakdown = {}
            if 'origin' in df.columns:
                origin_counts = df['origin'].value_counts().to_dict()
                origin_breakdown = {str(k): int(v) for k, v in origin_counts.items() if k}
            
            # Source breakdown
            source_breakdown = {}
            if 'source' in df.columns:
                for source_list in df['source']:
                    if source_list is not None:
                        if hasattr(source_list, 'tolist'):
                            source_list = source_list.tolist()
                        if isinstance(source_list, list):
                            for src in source_list:
                                source_breakdown[src] = source_breakdown.get(src, 0) + 1
            
            # Actor coverage tiers
            fully_covered = 0
            partially_covered = 0
            uncovered_actors = 0
            
            for ttps_list in df['ttps']:
                if ttps_list is None or len(ttps_list) == 0:
                    uncovered_actors += 1
                    continue
                
                actor_ttps = {str(t).strip().upper() for t in ttps_list}
                actor_covered = actor_ttps.intersection(covered_ttps)
                
                if len(actor_covered) == len(actor_ttps):
                    fully_covered += 1
                elif len(actor_covered) > 0:
                    partially_covered += 1
                else:
                    uncovered_actors += 1
            
            return ThreatLandscapeMetrics(
                total_actors=total_actors,
                total_ttps=total_ttps,
                unique_ttps=unique_ttps,
                avg_ttps_per_actor=avg_ttps,
                covered_ttps=covered_count,
                uncovered_ttps=uncovered_count,
                global_coverage_pct=global_coverage_pct,
                origin_breakdown=origin_breakdown,
                source_breakdown=source_breakdown,
                fully_covered_actors=fully_covered,
                partially_covered_actors=partially_covered,
                uncovered_actors=uncovered_actors,
            )
    
    def get_all_covered_ttps(self, client_id: str = None) -> Set[str]:
        """Get all TTPs covered by enabled detection rules.
        If client_id provided, restrict to that client's linked destinations."""
        if client_id:
            return self.get_covered_ttps_for_client(client_id)
        with self.get_connection() as conn:
            result = conn.execute(
                "SELECT DISTINCT unnest(mitre_ids) FROM detection_rules WHERE enabled = 1"
            ).fetchall()
            return {row[0].upper() for row in result if row[0]}

    def get_ttp_rule_counts(self, client_id: str = None) -> Dict[str, int]:
        """Get count of enabled rules per MITRE technique ID.
        If client_id provided, restrict to that client's linked destinations."""
        if client_id:
            return self.get_technique_rule_counts_for_client(client_id)
        with self.get_connection() as conn:
            result = conn.execute("""
                SELECT ttp_id, COUNT(*) as rule_count
                FROM (
                    SELECT unnest(mitre_ids) as ttp_id
                    FROM detection_rules
                    WHERE enabled = 1
                )
                GROUP BY ttp_id
            """).fetchall()
            return {row[0].upper(): row[1] for row in result if row[0]}

    def get_sigma_coverage_data(self, client_id: str = None) -> Tuple[Set[str], Dict[str, int]]:
        """Get covered TTPs and rule counts in a single DB connection (for sigma page)."""
        if client_id:
            covered = self.get_covered_ttps_for_client(client_id)
            counts = self.get_technique_rule_counts_for_client(client_id)
            return covered, counts
        with self.get_connection() as conn:
            covered_result = conn.execute(
                "SELECT DISTINCT unnest(mitre_ids) FROM detection_rules WHERE enabled = 1"
            ).fetchall()
            covered_ttps = {row[0].upper() for row in covered_result if row[0]}
            
            count_result = conn.execute("""
                SELECT ttp_id, COUNT(*) as rule_count
                FROM (
                    SELECT unnest(mitre_ids) as ttp_id
                    FROM detection_rules 
                    WHERE enabled = 1
                )
                GROUP BY ttp_id
            """).fetchall()
            ttp_rule_counts = {row[0].upper(): row[1] for row in count_result if row[0]}
            
            return covered_ttps, ttp_rule_counts
    
    def get_technique_map(self) -> Dict[str, str]:
        """Get mapping of technique IDs to tactics."""
        with self.get_connection() as conn:
            result = conn.execute(
                "SELECT id, tactic FROM mitre_techniques"
            ).fetchall()
            return {row[0]: row[1] for row in result if row[0] and row[1]}
    
    def get_technique_revisions(self) -> Dict[str, str]:
        """Each ATT&CK technique id a later release replaced, and the id that stands for it now
        (``mitre_technique_revisions``; a chain of replacements is followed to its end). Empty on a
        reference database built before the table existed."""
        try:
            with self.get_connection() as conn:
                rows = conn.execute("SELECT old_id, new_id FROM mitre_technique_revisions").fetchall()
        except Exception:
            return {}
        step = {old: new for old, new in rows if old and new}
        out = {}
        for old in step:
            cur, seen = old, set()
            while cur in step and cur not in seen:
                seen.add(cur)
                cur = step[cur]
            out[old] = cur
        return out

    def get_technique_names(self) -> Dict[str, str]:
        """Get mapping of technique IDs to names."""
        with self.get_connection() as conn:
            result = conn.execute(
                "SELECT id, name FROM mitre_techniques"
            ).fetchall()
            return {row[0]: row[1] for row in result if row[0] and row[1]}

    def get_mitre_techniques(self) -> List[Dict[str, str]]:
        """Return MITRE technique definitions for rule form selections."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT id, name, tactic, url "
                "FROM mitre_techniques "
                "WHERE id IS NOT NULL AND name IS NOT NULL "
                "ORDER BY COALESCE(tactic, ''), id"
            ).fetchall()
        return [
            {
                "id": row[0],
                "name": row[1],
                "tactic": row[2] or "",
                "url": row[3] or "",
            }
            for row in rows
        ]

    def get_mitre_technique_options(self) -> List[Dict[str, str]]:
        """One row per (technique, tactic) for the tactic -> technique pickers. A technique can
        sit under several tactics (T1078 Valid Accounts is under four); ``mitre_techniques.tactic``
        holds only the first (``primary_tactic``), so the others come from
        ``mitre_technique_tactics``. A technique with no tactic links falls back to that first one."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT mt.id, mt.name, COALESCE(NULLIF(t.shortname, ''), mt.tactic, '') AS tactic,
                       COALESCE(mt.url, '') AS url, COALESCE(mt.tactic, '') AS primary_tactic
                FROM mitre_techniques mt
                LEFT JOIN mitre_technique_tactics mtt
                    ON mtt.technique_stix_id = mt.stix_id AND LOWER(mtt.domain) = LOWER(mt.domain)
                LEFT JOIN mitre_tactics t
                    ON t.stix_id = mtt.tactic_stix_id AND LOWER(t.domain) = LOWER(mtt.domain)
                WHERE mt.id IS NOT NULL AND mt.name IS NOT NULL
                ORDER BY 3, 1
                """
            ).fetchall()
        return [{"id": r[0], "name": r[1], "tactic": r[2], "url": r[3], "primary_tactic": r[4]} for r in rows]

    def get_mitre_overview(self) -> Dict[str, int]:
        """Return high-level offline MITRE KB counts."""
        with self.get_connection() as conn:
            return {
                "tactics": int(conn.execute("SELECT COUNT(*) FROM mitre_tactics").fetchone()[0]),
                "techniques": int(conn.execute("SELECT COUNT(*) FROM mitre_techniques").fetchone()[0]),
                "groups": int(conn.execute("SELECT COUNT(*) FROM mitre_groups").fetchone()[0]),
                "mitigations": int(conn.execute("SELECT COUNT(*) FROM mitre_mitigations").fetchone()[0]),
                "software": int(conn.execute("SELECT COUNT(*) FROM mitre_software").fetchone()[0]),
                "campaigns": int(conn.execute("SELECT COUNT(*) FROM mitre_campaigns").fetchone()[0]),
                "group_techniques": int(conn.execute("SELECT COUNT(*) FROM mitre_group_techniques").fetchone()[0]),
                "technique_mitigations": int(conn.execute("SELECT COUNT(*) FROM mitre_technique_mitigations").fetchone()[0]),
                "group_associations": int(conn.execute("SELECT COUNT(*) FROM mitre_group_associations").fetchone()[0]),
                "group_software": int(conn.execute("SELECT COUNT(*) FROM mitre_group_software").fetchone()[0]),
                "software_techniques": int(conn.execute("SELECT COUNT(*) FROM mitre_software_techniques").fetchone()[0]),
                "campaign_techniques": int(conn.execute("SELECT COUNT(*) FROM mitre_campaign_techniques").fetchone()[0]),
                "campaign_software": int(conn.execute("SELECT COUNT(*) FROM mitre_campaign_software").fetchone()[0]),
                "campaign_groups": int(conn.execute("SELECT COUNT(*) FROM mitre_campaign_groups").fetchone()[0]),
            }

    def get_nist_overview(self) -> Dict[str, int]:
        """Return high-level offline NIST KB counts."""
        with self.get_shared_connection() as conn:
            return {
                "groups": int(conn.execute("SELECT COUNT(*) FROM nist_capability_groups").fetchone()[0]),
                "capabilities": int(
                    conn.execute(
                        """
                        SELECT COUNT(DISTINCT capability_group || '|' || capability_slug)
                        FROM nist_capabilities
                        """
                    ).fetchone()[0]
                ),
                "techniques": int(
                    conn.execute("SELECT COUNT(DISTINCT attack_object_id) FROM nist_capabilities").fetchone()[0]
                ),
                "mappings": int(conn.execute("SELECT COUNT(*) FROM nist_capabilities").fetchone()[0]),
            }

    _NIST_GROUP_ORDER = ("AC", "CA", "CM", "SC", "SI", "CP", "IA", "SA", "RA", "MP", "SR")

    def _nist_group_order_clause(self, column: str = "group_code") -> str:
        clause = f"CASE UPPER({column}) "
        for index, group_code in enumerate(self._NIST_GROUP_ORDER):
            clause += f"WHEN '{group_code}' THEN {index} "
        clause += "ELSE 999 END"
        return clause

    def list_nist_capability_groups(self, search: Optional[str] = None, domain: str = "enterprise") -> List[Dict[str, Any]]:
        include_all = (domain or "").strip().lower() == "all"
        where_clause = "" if include_all else "WHERE LOWER(g.domain) = LOWER(?)"
        params = [] if include_all else [domain]
        if search:
            cond, search_params = SearchQuery(search).sql("g.group_code", "g.group_name")
            where_clause += (" WHERE " if not where_clause else " AND ") + cond
            params.extend(search_params)
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    g.group_code,
                    COALESCE(MAX(NULLIF(g.group_name, g.group_code)), MAX(g.group_name), g.group_code) AS group_name,
                    COALESCE(MAX(NULLIF(g.attack_version, '')), '') AS attack_version,
                    COALESCE(MAX(NULLIF(g.framework_version, '')), '') AS framework_version,
                    COUNT(DISTINCT c.capability_group || '|' || c.capability_slug) AS capability_count,
                    COUNT(DISTINCT c.attack_object_id) AS technique_count
                FROM nist_capability_groups g
                                LEFT JOIN nist_capabilities c
                                    ON c.capability_group = g.group_code
                                 AND LOWER(c.domain) = LOWER(g.domain)
                {where_clause}
                GROUP BY g.group_code
                ORDER BY {self._nist_group_order_clause('g.group_code')}, group_name
                """,
                params,
            ).fetchall()
        return [
            {
                "code": r[0],
                "name": r[1],
                "attack_version": r[2] or "",
                "framework_version": r[3] or "",
                "capability_count": int(r[4] or 0),
                "technique_count": int(r[5] or 0),
                "url": f"/mitre/nist/{r[0]}",
            }
            for r in rows
            if r[0]
        ]

    def get_nist_capability_group_detail(self, group_code: str, search: Optional[str] = None, domain: str = "enterprise") -> Dict[str, Any]:
        code = (group_code or "").strip().upper()
        if not code:
            return {}
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(c.domain) = LOWER(?)"
        params = [code] if include_all else [code, domain]
        with self.get_shared_connection() as conn:
            group_row = conn.execute(
                f"""
                SELECT
                    g.group_code,
                    COALESCE(MAX(NULLIF(g.group_name, g.group_code)), MAX(g.group_name), g.group_code) AS group_name,
                    COALESCE(MAX(NULLIF(g.attack_version, '')), '') AS attack_version,
                    COALESCE(MAX(NULLIF(g.framework_version, '')), '') AS framework_version
                FROM nist_capability_groups g
                WHERE UPPER(g.group_code) = ?{'' if include_all else ' AND LOWER(g.domain) = LOWER(?)'}
                GROUP BY g.group_code
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not group_row:
                return {}

            capability_where = where_domain
            capability_params = list(params)
            if search:
                cond, search_params = SearchQuery(search).sql("c.capability_description", "c.comments", "c.capability_id")
                capability_where += f" AND {cond}"
                capability_params.extend(search_params)

            capabilities = conn.execute(
                f"""
                SELECT
                    c.capability_slug,
                    COALESCE(MAX(NULLIF(c.capability_id, '')), '') AS capability_id,
                    COALESCE(MAX(NULLIF(c.capability_description, '')), '') AS capability_description,
                    COALESCE(MAX(NULLIF(c.comments, '')), '') AS comments,
                    COUNT(DISTINCT c.attack_object_id) AS technique_count
                FROM nist_capabilities c
                WHERE UPPER(c.capability_group) = ?{where_domain}
                {capability_where[len(where_domain):] if search else ''}
                GROUP BY c.capability_slug, c.capability_id, c.capability_description
                ORDER BY capability_description, capability_slug
                """,
                capability_params,
            ).fetchall()

        return {
            "code": group_row[0],
            "name": group_row[1],
            "attack_version": group_row[2] or "",
            "framework_version": group_row[3] or "",
            "url": f"/mitre/nist/{group_row[0]}",
            "capabilities": [
                {
                    "group_code": group_row[0],
                    "group_name": group_row[1],
                    "capability_id": r[1],
                    "slug": r[0],
                    "title": r[2] or r[1] or r[0],
                    "comments": r[3] or "",
                    "technique_count": int(r[4] or 0),
                    "url": f"/mitre/nist/{group_row[0]}/{r[0]}",
                }
                for r in capabilities
                if r[0]
            ],
        }

    def get_nist_capability_detail(self, group_code: str, capability_slug: str, domain: str = "enterprise") -> Dict[str, Any]:
        code = (group_code or "").strip().upper()
        slug = (capability_slug or "").strip().lower()
        if not code or not slug:
            return {}
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(c.domain) = LOWER(?)"
        params = [code, slug] if include_all else [code, slug, domain]
        with self.get_shared_connection() as conn:
            row = conn.execute(
                f"""
                SELECT
                    c.capability_group,
                    COALESCE(MAX(NULLIF(g.group_name, g.group_code)), MAX(c.group_name), c.capability_group) AS group_name,
                    COALESCE(MAX(NULLIF(c.capability_id, '')), '') AS capability_id,
                    COALESCE(MAX(NULLIF(c.capability_description, '')), '') AS capability_description,
                    COALESCE(MAX(NULLIF(c.comments, '')), '') AS comments,
                    COALESCE(MAX(NULLIF(c.mapping_type, '')), '') AS mapping_type,
                    COUNT(DISTINCT c.attack_object_id) AS technique_count
                FROM nist_capabilities c
                                LEFT JOIN nist_capability_groups g
                                    ON g.group_code = c.capability_group
                                 AND LOWER(g.domain) = LOWER(c.domain)
                WHERE UPPER(c.capability_group) = ? AND LOWER(c.capability_slug) = ?{where_domain}
                GROUP BY c.capability_group
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not row:
                return {}

            techniques = conn.execute(
                f"""
                SELECT
                    c.attack_object_id,
                    COALESCE(MAX(NULLIF(t.name, '')), MAX(NULLIF(c.attack_object_name, '')), c.attack_object_id) AS technique_name,
                    COALESCE(MAX(NULLIF(t.description, '')), '') AS technique_description,
                    COUNT(*) AS mapping_count
                FROM nist_capabilities c
                                LEFT JOIN mitre_techniques t
                                    ON UPPER(t.id) = UPPER(c.attack_object_id)
                                 AND LOWER(t.domain) = LOWER(c.domain)
                WHERE UPPER(c.capability_group) = ? AND LOWER(c.capability_slug) = ?{where_domain}
                GROUP BY c.attack_object_id
                ORDER BY c.attack_object_id
                """,
                params,
            ).fetchall()

            capability_count_map: Dict[str, int] = {}
            technique_ids = [r[0] for r in techniques if r[0]]
            if technique_ids:
                placeholders = ",".join(["?"] * len(technique_ids))
                count_where_domain = "" if include_all else " AND LOWER(domain) = LOWER(?)"
                count_params = technique_ids if include_all else [*technique_ids, domain]
                capability_count_rows = conn.execute(
                    f"""
                    SELECT
                        UPPER(attack_object_id) AS attack_object_id,
                        COUNT(DISTINCT capability_group || '|' || capability_slug) AS capability_count
                    FROM nist_capabilities
                    WHERE UPPER(attack_object_id) IN ({placeholders}){count_where_domain}
                    GROUP BY UPPER(attack_object_id)
                    """,
                    count_params,
                ).fetchall()
                capability_count_map = {str(r[0]).upper(): int(r[1] or 0) for r in capability_count_rows if r and r[0]}
            source_map = self._mitre_sources_map(conn, "mitre_techniques", "id", [r[0] for r in techniques if r[0]])

        return {
            "group_code": row[0],
            "group_name": row[1],
            "capability_id": row[2],
            "title": row[3] or row[2] or slug,
            "comments": row[4] or "",
            "mapping_type": row[5] or "",
            "technique_count": int(row[6] or 0),
            "slug": slug,
            "url": f"/mitre/nist/{code}/{slug}",
            "group_url": f"/mitre/nist/{code}",
            "techniques": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2] or "",
                    "mapping_count": int(r[3] or 0),
                    "capability_count": capability_count_map.get((r[0] or "").strip().upper(), 0),
                    "sources": source_map.get((r[0] or "").strip().upper(), self._default_mitre_sources(domain)),
                    "url": f"/mitre/technique/{r[0]}",
                }
                for r in techniques
                if r[0]
            ],
        }

    def list_nist_capabilities_for_technique(self, technique_id: str, domain: str = "enterprise") -> List[Dict[str, Any]]:
        tid = (technique_id or "").strip().upper()
        if not tid:
            return []
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(c.domain) = LOWER(?)"
        params = [tid] if include_all else [tid, domain]
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    c.capability_group,
                    COALESCE(MAX(NULLIF(g.group_name, g.group_code)), MAX(c.group_name), c.capability_group) AS group_name,
                    c.capability_slug,
                    COALESCE(MAX(NULLIF(c.capability_id, '')), '') AS capability_id,
                    COALESCE(MAX(NULLIF(c.capability_description, '')), '') AS capability_description,
                    COALESCE(MAX(NULLIF(c.comments, '')), '') AS comments,
                    COUNT(*) AS mapping_count
                FROM nist_capabilities c
                                LEFT JOIN nist_capability_groups g
                                    ON g.group_code = c.capability_group
                                 AND LOWER(g.domain) = LOWER(c.domain)
                WHERE UPPER(c.attack_object_id) = ?{where_domain}
                GROUP BY c.capability_group, c.capability_slug
                ORDER BY c.capability_group, capability_description, capability_slug
                """,
                params,
            ).fetchall()

        return [
            {
                "group_code": r[0],
                "group_name": r[1],
                "slug": r[2],
                "capability_id": r[3],
                "title": r[4] or r[3] or r[2],
                "comments": r[5] or "",
                "mapping_count": int(r[6] or 0),
                "url": f"/mitre/nist/{r[0]}/{r[2]}",
                "group_url": f"/mitre/nist/{r[0]}",
            }
            for r in rows
            if r[0] and r[2]
        ]

    _MITRE_DOMAIN_ORDER = ("enterprise", "ics", "mobile")

    def _sort_mitre_sources(self, sources: List[str]) -> List[str]:
        order = {d: i for i, d in enumerate(self._MITRE_DOMAIN_ORDER)}
        unique = sorted({(s or "").strip().lower() for s in sources if s}, key=lambda d: (order.get(d, 99), d))
        return [d for d in unique if d]

    def _mitre_sources_map(self, conn, table: str, id_col: str, ids: List[str]) -> Dict[str, List[str]]:
        keys = sorted({(i or "").strip().upper() for i in ids if i})
        if not keys:
            return {}
        placeholders = ", ".join(["?"] * len(keys))
        rows = conn.execute(
            f"""
            SELECT UPPER({id_col}) AS object_id, LOWER(domain) AS domain
            FROM {table}
            WHERE UPPER({id_col}) IN ({placeholders})
            """,
            keys,
        ).fetchall()
        out: Dict[str, List[str]] = {}
        for object_id, domain in rows:
            out.setdefault(object_id, []).append(domain)
        return {k: self._sort_mitre_sources(v) for k, v in out.items()}

    def _mitre_sources_for_id(self, conn, table: str, id_col: str, object_id: str) -> List[str]:
        val = (object_id or "").strip().upper()
        if not val:
            return []
        rows = conn.execute(
            f"""
            SELECT LOWER(domain) AS domain
            FROM {table}
            WHERE UPPER({id_col}) = ?
            """,
            [val],
        ).fetchall()
        return self._sort_mitre_sources([r[0] for r in rows])

    def _default_mitre_sources(self, domain: str) -> List[str]:
        key = (domain or "").strip().lower()
        if key == "all":
            return []
        return self._sort_mitre_sources([key])

    def list_mitre_tactics(self, domain: str = "enterprise") -> List[Dict[str, Any]]:
        """List tactics with rollup counts for techniques and groups."""
        from app.attack_tactics import TACTICS
        order_clause = "CASE t.tactic_id "
        for index, tactic_id in enumerate(tid for tid, _, _ in TACTICS):
            order_clause += f"WHEN '{tactic_id}' THEN {index} "
        order_clause += "ELSE 999 END"
        include_all = (domain or "").strip().lower() == "all"
        with self.get_connection() as conn:
            where_clause = "" if include_all else "WHERE LOWER(t.domain) = LOWER(?)"
            params = [] if include_all else [domain]
            rows = conn.execute(
                f"""
                SELECT
                    t.tactic_id,
                    COALESCE(MAX(NULLIF(t.name, t.tactic_id)), MAX(t.name), t.tactic_id) AS name,
                    COALESCE(MAX(NULLIF(t.shortname, '')), '') AS shortname,
                    COALESCE(MAX(NULLIF(t.description, '')), '') AS description,
                    COUNT(DISTINCT tt.technique_id) AS technique_count,
                    COUNT(DISTINCT gt.group_id) AS group_count
                FROM mitre_tactics t
                                LEFT JOIN mitre_technique_tactics tt
                                    ON tt.tactic_stix_id = t.stix_id
                                 AND LOWER(tt.domain) = LOWER(t.domain)
                                LEFT JOIN mitre_group_techniques gt
                                    ON gt.technique_stix_id = tt.technique_stix_id
                                 AND LOWER(gt.domain) = LOWER(t.domain)
                {where_clause}
                GROUP BY t.tactic_id
                ORDER BY {order_clause}, name
                """,
                params,
            ).fetchall()
            source_map = self._mitre_sources_map(conn, "mitre_tactics", "tactic_id", [r[0] for r in rows if r[0]])
        return [
            {
                "id": r[0],
                "name": r[1],
                "shortname": r[2] or "",
                "description": r[3] or "",
                "technique_count": int(r[4] or 0),
                "group_count": int(r[5] or 0),
                "url": f"/mitre/tactic/{r[0]}",
                "sources": source_map.get((r[0] or "").upper(), self._default_mitre_sources(domain)),
            }
            for r in rows
            if r[0]
        ]

    def get_mitre_tactic_detail(self, tactic_id: str, domain: str = "enterprise") -> Dict[str, Any]:
        """Return one tactic and its related techniques/groups."""
        tid = (tactic_id or "").strip().upper()
        if not tid:
            return {}
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(domain) = LOWER(?)"
        where_mt_domain = "" if include_all else " AND LOWER(mt.domain) = LOWER(?)"
        where_domain_joined = "" if include_all else " AND LOWER(t.domain) = LOWER(?)"
        params = [tid] if include_all else [tid, domain]
        with self.get_connection() as conn:
            tactic_row = conn.execute(
                f"""
                SELECT tactic_id, COALESCE(name, tactic_id), shortname, description
                FROM mitre_tactics
                WHERE UPPER(tactic_id) = ?{where_domain}
                ORDER BY CASE LOWER(domain)
                    WHEN 'enterprise' THEN 0
                    WHEN 'ics' THEN 1
                    WHEN 'mobile' THEN 2
                    ELSE 9
                END
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not tactic_row:
                return {}

            techniques = conn.execute(
                f"""
                SELECT mt.id, mt.name, COALESCE(MAX(NULLIF(mt.description, '')), ''), BOOL_OR(mt.is_subtechnique)
                FROM mitre_technique_tactics mtt
                                JOIN mitre_tactics t
                                    ON t.stix_id = mtt.tactic_stix_id
                                 AND LOWER(t.domain) = LOWER(mtt.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mtt.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mtt.domain)
                WHERE UPPER(t.tactic_id) = ?{where_domain_joined}
                GROUP BY mt.id, mt.name
                ORDER BY mt.id
                """,
                params,
            ).fetchall()

            groups = conn.execute(
                f"""
                SELECT mg.group_id, mg.name
                FROM mitre_group_techniques mgt
                JOIN mitre_technique_tactics mtt
                                    ON mtt.technique_stix_id = mgt.technique_stix_id
                                 AND LOWER(mtt.domain) = LOWER(mgt.domain)
                                JOIN mitre_tactics t
                                    ON t.stix_id = mtt.tactic_stix_id
                                 AND LOWER(t.domain) = LOWER(mtt.domain)
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mgt.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mgt.domain)
                                WHERE UPPER(t.tactic_id) = ?{where_domain_joined}
                GROUP BY mg.group_id, mg.name
                ORDER BY mg.name
                """,
                params,
            ).fetchall()

            tactic_sources = self._mitre_sources_for_id(conn, "mitre_tactics", "tactic_id", tid)
            technique_source_map = self._mitre_sources_map(conn, "mitre_techniques", "id", [r[0] for r in techniques if r[0]])
            group_source_map = self._mitre_sources_map(conn, "mitre_groups", "group_id", [r[0] for r in groups if r[0]])

        return {
            "id": tactic_row[0],
            "name": tactic_row[1],
            "shortname": tactic_row[2] or "",
            "description": tactic_row[3] or "",
            "sources": tactic_sources,
            "techniques": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "is_subtechnique": bool(r[3]),
                    "parent_id": (r[0].split(".", 1)[0] if bool(r[3]) and "." in (r[0] or "") else ""),
                    "url": f"/mitre/technique/{r[0]}",
                    "sources": technique_source_map.get((r[0] or "").upper(), []),
                }
                for r in techniques
            ],
            "groups": [
                {
                    "id": r[0],
                    "name": r[1],
                    "url": f"/mitre/groups/{r[0]}",
                    "sources": group_source_map.get((r[0] or "").upper(), []),
                }
                for r in groups
            ],
        }

    def list_mitre_techniques(self, search: Optional[str] = None, tactic_id: Optional[str] = None, domain: str = "enterprise") -> List[Dict[str, Any]]:
        """List MITRE techniques with optional free-text and tactic filter."""
        include_all = (domain or "").strip().lower() == "all"
        domain_sql = (domain or "enterprise").replace("'", "''").lower()
        where = [] if include_all else [f"LOWER(mt.domain) = '{domain_sql}'"]
        params: list = []
        if search:
            cond, search_params = SearchQuery(search).sql("mt.id", "mt.name", "mt.description")
            where.append(cond)
            params.extend(search_params)
        if tactic_id:
            where.append("EXISTS (SELECT 1 FROM mitre_technique_tactics mtt JOIN mitre_tactics t ON t.stix_id = mtt.tactic_stix_id AND LOWER(t.domain) = LOWER(mtt.domain) WHERE mtt.technique_stix_id = mt.stix_id AND LOWER(mtt.domain) = LOWER(mt.domain) AND UPPER(t.tactic_id) = ?)")
            params.append((tactic_id or "").upper())

        where_clause = f"WHERE {' AND '.join(where)}" if where else ""
        with self.get_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    mt.id,
                    mt.name,
                    COALESCE(mt.description, '') AS description,
                    mt.is_subtechnique,
                    COALESCE(string_agg(DISTINCT NULLIF(tshort.shortname, ''), ', '), '') AS tactic_shortname,
                    COUNT(DISTINCT mgt.group_stix_id) AS group_count,
                    COUNT(DISTINCT mtm.mitigation_stix_id) AS mitigation_count
                FROM mitre_techniques mt
                                LEFT JOIN mitre_technique_tactics mtt
                                    ON mtt.technique_stix_id = mt.stix_id
                                 AND LOWER(mtt.domain) = LOWER(mt.domain)
                                LEFT JOIN mitre_tactics tshort
                                    ON tshort.stix_id = mtt.tactic_stix_id
                                 AND LOWER(tshort.domain) = LOWER(mtt.domain)
                                LEFT JOIN mitre_group_techniques mgt
                                    ON mgt.technique_stix_id = mt.stix_id
                                 AND LOWER(mgt.domain) = LOWER(mt.domain)
                                LEFT JOIN mitre_technique_mitigations mtm
                                    ON mtm.technique_stix_id = mt.stix_id
                                 AND LOWER(mtm.domain) = LOWER(mt.domain)
                {where_clause}
                GROUP BY mt.id, mt.name, mt.description, mt.is_subtechnique
                ORDER BY mt.id
                """,
                params,
            ).fetchall()

        if search:
            needle, query = search.strip().upper(), SearchQuery(search)

            def _rank(row: tuple) -> tuple:
                row_id = (row[0] or "").upper()
                if row_id == needle:
                    return (0, row_id)
                if row_id.startswith(needle):
                    return (1, row_id)
                if query.matches(row[1]):
                    return (2, row_id)
                if query.matches(row[2]):
                    return (3, row_id)
                return (9, row_id)

            rows = sorted(rows, key=_rank)

        out_rows = [r for r in rows if r[0]]

        # When a sub-technique matches search, include its parent technique so
        # the list page can render context and nested sub-techniques together.
        if search and out_rows:
            present_ids = {(r[0] or "").upper() for r in out_rows if r and r[0]}
            parent_ids = sorted(
                {
                    (r[0] or "").split(".", 1)[0].upper()
                    for r in out_rows
                    if bool(r[3]) and "." in (r[0] or "")
                    and (r[0] or "").split(".", 1)[0].upper() not in present_ids
                }
            )

            if parent_ids:
                parent_params: list = list(parent_ids)
                parent_where = [
                    "UPPER(mt.id) IN ({})".format(", ".join(["?"] * len(parent_ids))),
                    "mt.is_subtechnique = FALSE",
                ]
                if not include_all:
                    parent_where.append("LOWER(mt.domain) = LOWER(?)")
                    parent_params.append(domain)
                if tactic_id:
                    parent_where.append(
                        "EXISTS (SELECT 1 FROM mitre_technique_tactics mtt JOIN mitre_tactics t ON t.stix_id = mtt.tactic_stix_id AND LOWER(t.domain) = LOWER(mtt.domain) WHERE mtt.technique_stix_id = mt.stix_id AND LOWER(mtt.domain) = LOWER(mt.domain) AND UPPER(t.tactic_id) = ?)"
                    )
                    parent_params.append((tactic_id or "").upper())

                parent_where_clause = f"WHERE {' AND '.join(parent_where)}"

                with self.get_connection() as conn:
                    parent_rows = conn.execute(
                        f"""
                        SELECT
                            mt.id,
                            mt.name,
                            COALESCE(mt.description, '') AS description,
                            mt.is_subtechnique,
                            COALESCE(string_agg(DISTINCT NULLIF(tshort.shortname, ''), ', '), '') AS tactic_shortname,
                            COUNT(DISTINCT mgt.group_stix_id) AS group_count,
                            COUNT(DISTINCT mtm.mitigation_stix_id) AS mitigation_count
                        FROM mitre_techniques mt
                                        LEFT JOIN mitre_technique_tactics mtt
                                            ON mtt.technique_stix_id = mt.stix_id
                                         AND LOWER(mtt.domain) = LOWER(mt.domain)
                                        LEFT JOIN mitre_tactics tshort
                                            ON tshort.stix_id = mtt.tactic_stix_id
                                         AND LOWER(tshort.domain) = LOWER(mtt.domain)
                                        LEFT JOIN mitre_group_techniques mgt
                                            ON mgt.technique_stix_id = mt.stix_id
                                         AND LOWER(mgt.domain) = LOWER(mt.domain)
                                        LEFT JOIN mitre_technique_mitigations mtm
                                            ON mtm.technique_stix_id = mt.stix_id
                                         AND LOWER(mtm.domain) = LOWER(mt.domain)
                        {parent_where_clause}
                        GROUP BY mt.id, mt.name, mt.description, mt.is_subtechnique
                        ORDER BY mt.id
                        """,
                        parent_params,
                    ).fetchall()

                parent_by_id = {(r[0] or "").upper(): r for r in parent_rows if r and r[0]}
                merged_rows = []
                inserted = set()
                for r in out_rows:
                    if bool(r[3]) and "." in (r[0] or ""):
                        pid = (r[0] or "").split(".", 1)[0].upper()
                        prow = parent_by_id.get(pid)
                        if prow and pid not in inserted:
                            merged_rows.append(prow)
                            inserted.add(pid)
                    rid = (r[0] or "").upper()
                    if rid not in inserted:
                        merged_rows.append(r)
                        inserted.add(rid)

                # Keep any parent rows that were not inserted in the first pass.
                for pid in parent_ids:
                    prow = parent_by_id.get(pid)
                    if prow and pid not in inserted:
                        merged_rows.append(prow)
                        inserted.add(pid)

                out_rows = merged_rows

        with self.get_connection() as conn:
            source_map = self._mitre_sources_map(conn, "mitre_techniques", "id", [r[0] for r in out_rows])

        return [
            {
                "id": r[0],
                "name": r[1],
                "description": r[2],
                "is_subtechnique": bool(r[3]),
                "parent_id": (r[0].split(".", 1)[0] if bool(r[3]) and "." in (r[0] or "") else ""),
                "tactic": r[4] or "",
                "group_count": int(r[5] or 0),
                "mitigation_count": int(r[6] or 0),
                "url": f"/mitre/technique/{r[0]}",
                "sources": source_map.get((r[0] or "").upper(), self._default_mitre_sources(domain)),
            }
            for r in out_rows
        ]

    def get_mitre_technique_detail(self, technique_id: str, domain: str = "enterprise") -> Dict[str, Any]:
        """Return one technique plus its tactics, groups, and mitigations."""
        tid = (technique_id or "").strip().upper()
        if not tid:
            return {}
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(domain) = LOWER(?)"
        where_mt_domain = "" if include_all else " AND LOWER(mt.domain) = LOWER(?)"
        params = [tid] if include_all else [tid, domain]

        with self.get_shared_connection() as conn:
            row = conn.execute(
                f"""
                SELECT id, name, COALESCE(description, ''), COALESCE(tactic, ''), is_subtechnique
                FROM mitre_techniques
                WHERE UPPER(id) = ?{where_domain}
                ORDER BY CASE LOWER(domain)
                    WHEN 'enterprise' THEN 0
                    WHEN 'ics' THEN 1
                    WHEN 'mobile' THEN 2
                    ELSE 9
                END
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not row:
                return {}

            parent_technique = None
            if bool(row[4]) and "." in (row[0] or ""):
                parent_id = row[0].split(".", 1)[0]
                parent_params = [parent_id] if include_all else [parent_id, domain]
                parent_row = conn.execute(
                    f"""
                    SELECT id, name
                    FROM mitre_techniques
                    WHERE UPPER(id) = ?{"" if include_all else " AND LOWER(domain) = LOWER(?)"}
                    ORDER BY CASE LOWER(domain)
                        WHEN 'enterprise' THEN 0
                        WHEN 'ics' THEN 1
                        WHEN 'mobile' THEN 2
                        ELSE 9
                    END
                    LIMIT 1
                    """,
                    parent_params,
                ).fetchone()
                if parent_row:
                    parent_technique = {
                        "id": parent_row[0],
                        "name": parent_row[1],
                        "url": f"/mitre/technique/{parent_row[0]}",
                    }

            subtechniques = conn.execute(
                f"""
                SELECT id, name, COALESCE(description, '')
                FROM mitre_techniques
                WHERE UPPER(id) LIKE ?{"" if include_all else " AND LOWER(domain) = LOWER(?)"} AND is_subtechnique = TRUE
                GROUP BY id, name, description
                ORDER BY id
                """,
                ([f"{tid}.%"] if include_all else [f"{tid}.%", domain]),
            ).fetchall()

            tactics = conn.execute(
                f"""
                SELECT t.tactic_id, COALESCE(MAX(NULLIF(t.name, '')), t.tactic_id)
                FROM mitre_technique_tactics mtt
                                JOIN mitre_tactics t
                                    ON t.stix_id = mtt.tactic_stix_id
                                 AND LOWER(t.domain) = LOWER(mtt.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mtt.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mtt.domain)
                WHERE UPPER(mt.id) = ?{where_mt_domain}
                GROUP BY t.tactic_id
                ORDER BY t.tactic_id
                """,
                params,
            ).fetchall()

            groups = conn.execute(
                f"""
                SELECT mg.group_id, mg.name, COALESCE(MAX(NULLIF(mg.aliases, '')), '')
                FROM mitre_group_techniques mgt
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mgt.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mgt.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mgt.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mgt.domain)
                WHERE UPPER(mt.id) = ?{where_mt_domain}
                GROUP BY mg.group_id, mg.name
                ORDER BY mg.name
                """,
                params,
            ).fetchall()

            mitigations = conn.execute(
                f"""
                SELECT mm.mitigation_id, mm.name, COALESCE(MAX(NULLIF(mm.description, '')), ''), COALESCE(MAX(NULLIF(mm.url, '')), '')
                FROM mitre_technique_mitigations mtm
                                JOIN mitre_mitigations mm
                                    ON mm.stix_id = mtm.mitigation_stix_id
                                 AND LOWER(mm.domain) = LOWER(mtm.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mtm.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mtm.domain)
                WHERE UPPER(mt.id) = ?{where_mt_domain}
                GROUP BY mm.mitigation_id, mm.name
                ORDER BY mm.mitigation_id
                """,
                params,
            ).fetchall()

            software = conn.execute(
                f"""
                SELECT ms.software_id,
                       ms.name,
                       COALESCE(MAX(NULLIF(ms.software_type, '')), ''),
                       COALESCE(MAX(NULLIF(ms.platforms, '')), ''),
                       COALESCE(MAX(NULLIF(ms.description, '')), ''),
                       COALESCE(MAX(NULLIF(ms.url, '')), '')
                FROM mitre_software_techniques mst
                                JOIN mitre_software ms
                                    ON ms.stix_id = mst.software_stix_id
                                 AND LOWER(ms.domain) = LOWER(mst.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mst.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mst.domain)
                WHERE UPPER(mt.id) = ?{where_mt_domain}
                GROUP BY ms.software_id, ms.name
                ORDER BY ms.software_id
                """,
                params,
            ).fetchall()

            campaigns = conn.execute(
                f"""
                SELECT mc.campaign_id,
                       COALESCE(MAX(NULLIF(mc.name, '')), mc.campaign_id),
                       COALESCE(MAX(NULLIF(mc.description, '')), ''),
                       COALESCE(MAX(NULLIF(mc.url, '')), '')
                FROM mitre_campaign_techniques mct
                                JOIN mitre_campaigns mc
                                    ON mc.stix_id = mct.campaign_stix_id
                                 AND LOWER(mc.domain) = LOWER(mct.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mct.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mct.domain)
                WHERE UPPER(mt.id) = ?{where_mt_domain}
                GROUP BY mc.campaign_id
                ORDER BY mc.campaign_id
                """,
                params,
            ).fetchall()

            procedure_examples = conn.execute(
                f"""
                SELECT mg.group_id, mg.name, COALESCE(MAX(NULLIF(mgt.use_description, '')), '')
                FROM mitre_group_techniques mgt
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mgt.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mgt.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mgt.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mgt.domain)
                WHERE UPPER(mt.id) = ?{where_mt_domain}
                GROUP BY mg.group_id, mg.name
                ORDER BY mg.name
                """,
                params,
            ).fetchall()

            technique_sources = self._mitre_sources_for_id(conn, "mitre_techniques", "id", tid)
            tactic_source_map = self._mitre_sources_map(conn, "mitre_tactics", "tactic_id", [r[0] for r in tactics if r[0]])
            sub_source_map = self._mitre_sources_map(conn, "mitre_techniques", "id", [r[0] for r in subtechniques if r[0]])
            group_source_map = self._mitre_sources_map(conn, "mitre_groups", "group_id", [r[0] for r in groups if r[0]])
            mitigation_source_map = self._mitre_sources_map(conn, "mitre_mitigations", "mitigation_id", [r[0] for r in mitigations if r[0]])
            campaign_source_map = self._mitre_sources_map(conn, "mitre_campaigns", "campaign_id", [r[0] for r in campaigns if r[0]])
            proc_group_source_map = self._mitre_sources_map(conn, "mitre_groups", "group_id", [r[0] for r in procedure_examples if r[0]])
            software_source_map = self._mitre_sources_map(conn, "mitre_software", "software_id", [r[0] for r in software if r[0]])

        return {
            "id": row[0],
            "name": row[1],
            "description": row[2],
            "tactic": row[3],
            "is_subtechnique": bool(row[4]),
            "sources": technique_sources,
            "parent_technique": parent_technique,
            "url": f"/mitre/technique/{row[0]}",
            "tactics": [
                {
                    "id": r[0],
                    "name": r[1],
                    "url": f"/mitre/tactic/{r[0]}",
                    "sources": tactic_source_map.get((r[0] or "").upper(), []),
                }
                for r in tactics
            ],
            "subtechniques": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "url": f"/mitre/technique/{r[0]}",
                    "sources": sub_source_map.get((r[0] or "").upper(), []),
                }
                for r in subtechniques
            ],
            "groups": [
                {
                    "id": r[0],
                    "name": r[1],
                    "aliases": r[2],
                    "url": f"/mitre/groups/{r[0]}",
                    "sources": group_source_map.get((r[0] or "").upper(), []),
                }
                for r in groups
            ],
            "mitigations": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "reference": r[3],
                    "url": f"/mitre/mitigations/{r[0]}",
                    "sources": mitigation_source_map.get((r[0] or "").upper(), []),
                }
                for r in mitigations
            ],
            "campaigns": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "reference": r[3],
                    "url": f"/mitre/campaigns/{r[0]}",
                    "sources": campaign_source_map.get((r[0] or "").upper(), []),
                }
                for r in campaigns
            ],
            "procedure_examples": [
                {
                    "group_id": r[0],
                    "group_name": r[1],
                    "use": r[2],
                    "url": f"/mitre/groups/{r[0]}",
                    "sources": proc_group_source_map.get((r[0] or "").upper(), []),
                }
                for r in procedure_examples
            ],
            "software": [
                {
                    "id": r[0],
                    "name": r[1],
                    "software_type": r[2],
                    "platforms": r[3],
                    "description": r[4],
                    "reference": r[5],
                    "url": f"/mitre/software/{r[0]}",
                    "sources": software_source_map.get((r[0] or "").upper(), []),
                }
                for r in software
            ],
        }

    def list_mitre_groups(self, search: Optional[str] = None, domain: str = "enterprise") -> List[Dict[str, Any]]:
        """List MITRE intrusion-set groups for the offline KB."""
        include_all = (domain or "").strip().lower() == "all"
        params: list = [] if include_all else [domain]
        where_clause = "" if include_all else "WHERE LOWER(mg.domain) = LOWER(?)"
        if search:
            cond, search_params = SearchQuery(search).sql("mg.group_id", "mg.name", "mg.aliases")
            where_clause += (" WHERE " if not where_clause else " AND ") + cond
            params.extend(search_params)

        with self.get_shared_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    mg.group_id,
                    COALESCE(MAX(NULLIF(mg.name, mg.group_id)), MAX(mg.name), mg.group_id) AS name,
                    COALESCE(MAX(NULLIF(mg.aliases, '')), '') AS aliases,
                    COALESCE(MAX(NULLIF(mg.description, '')), '') AS group_description,
                    COUNT(DISTINCT mgt.technique_stix_id) AS technique_count,
                    COUNT(DISTINCT mga.associated_group_stix_id) AS associated_count
                FROM mitre_groups mg
                                LEFT JOIN mitre_group_techniques mgt
                                    ON mgt.group_stix_id = mg.stix_id
                                 AND LOWER(mgt.domain) = LOWER(mg.domain)
                                LEFT JOIN mitre_group_associations mga
                                    ON mga.group_stix_id = mg.stix_id
                                 AND LOWER(mga.domain) = LOWER(mg.domain)
                {where_clause}
                GROUP BY mg.group_id
                ORDER BY name
                """,
                params,
            ).fetchall()

            source_map = self._mitre_sources_map(conn, "mitre_groups", "group_id", [r[0] for r in rows if r[0]])

        return [
            {
                "id": r[0],
                "name": r[1],
                "aliases": r[2],
                "description": r[3],
                "technique_count": int(r[4] or 0),
                "associated_count": int(r[5] or 0),
                "url": f"/mitre/groups/{r[0]}",
                "sources": source_map.get((r[0] or "").upper(), self._default_mitre_sources(domain)),
            }
            for r in rows
            if r[0]
        ]

    # kind -> (object table, its ATT&CK id column, object->technique edge table, edge's object column)
    _MITRE_TECHNIQUE_EDGES = {
        "group": ("mitre_groups", "group_id", "mitre_group_techniques", "group_stix_id"),
        "software": ("mitre_software", "software_id", "mitre_software_techniques", "software_stix_id"),
        "campaign": ("mitre_campaigns", "campaign_id", "mitre_campaign_techniques", "campaign_stix_id"),
        "mitigation": ("mitre_mitigations", "mitigation_id", "mitre_technique_mitigations", "mitigation_stix_id"),
        "tactic": ("mitre_tactics", "tactic_id", "mitre_technique_tactics", "tactic_stix_id"),
    }

    def get_mitre_technique_ids_by(self, kind: str, domain: str = "enterprise") -> Dict[str, Set[str]]:
        """Every group's (software's, campaign's, mitigation's, tactic's) ATT&CK technique ids, upper-case and
        sub-techniques included, in one query, so a list of them can be scored against the client's
        covered techniques."""
        table, id_col, edges, edge_col = self._MITRE_TECHNIQUE_EDGES[kind]
        include_all = (domain or "").strip().lower() == "all"
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT DISTINCT UPPER(o.{id_col}), UPPER(mt.id)
                FROM {table} o
                JOIN {edges} e
                  ON e.{edge_col} = o.stix_id AND LOWER(e.domain) = LOWER(o.domain)
                JOIN mitre_techniques mt
                  ON mt.stix_id = e.technique_stix_id AND LOWER(mt.domain) = LOWER(e.domain)
                {"" if include_all else "WHERE LOWER(o.domain) = LOWER(?)"}
                """,
                [] if include_all else [domain],
            ).fetchall()
        out: Dict[str, Set[str]] = {}
        for oid, tid in rows:
            if oid and tid:
                out.setdefault(oid, set()).add(tid)
        return out

    def get_mitre_campaign_groups(self, domain: str = "enterprise") -> Dict[str, List[Tuple[str, str]]]:
        """Every campaign's attributed groups, {campaign id: [(group id, name), ...]}, in one query."""
        include_all = (domain or "").strip().lower() == "all"
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT DISTINCT UPPER(mc.campaign_id), mg.group_id, mg.name
                FROM mitre_campaigns mc
                JOIN mitre_campaign_groups mcg
                  ON mcg.campaign_stix_id = mc.stix_id AND LOWER(mcg.domain) = LOWER(mc.domain)
                JOIN mitre_groups mg
                  ON mg.stix_id = mcg.group_stix_id AND LOWER(mg.domain) = LOWER(mcg.domain)
                {"" if include_all else "WHERE LOWER(mc.domain) = LOWER(?)"}
                ORDER BY mg.name
                """,
                [] if include_all else [domain],
            ).fetchall()
        out: Dict[str, List[Tuple[str, str]]] = {}
        for cid, gid, name in rows:
            if cid and gid and all(g != gid for g, _ in out.get(cid, [])):
                out.setdefault(cid, []).append((gid, name or gid))
        return out

    def get_mitre_group_detail(self, group_id: str, domain: str = "enterprise") -> Dict[str, Any]:
        """Return one group plus ATT&CK techniques it uses."""
        gid = (group_id or "").strip().upper()
        if not gid:
            return {}
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(mg.domain) = LOWER(?)"
        params = [gid] if include_all else [gid, domain]

        with self.get_shared_connection() as conn:
            row = conn.execute(
                f"""
                SELECT group_id, name, COALESCE(aliases, ''), COALESCE(description, '')
                FROM mitre_groups
                WHERE UPPER(group_id) = ?{"" if include_all else " AND LOWER(domain) = LOWER(?)"}
                ORDER BY CASE LOWER(domain)
                    WHEN 'enterprise' THEN 0
                    WHEN 'ics' THEN 1
                    WHEN 'mobile' THEN 2
                    ELSE 9
                END
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not row:
                return {}

            techniques = conn.execute(
                f"""
                SELECT
                    mt.id,
                    COALESCE(MAX(NULLIF(mt.name, mt.id)), MAX(mt.name), mt.id) AS name,
                    COALESCE(MAX(NULLIF(mt.description, '')), ''),
                    COALESCE(MAX(NULLIF(mt.tactic, '')), ''),
                    COALESCE(MAX(NULLIF(mgt.use_description, '')), '')
                FROM mitre_group_techniques mgt
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mgt.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mgt.domain)
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mgt.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mgt.domain)
                WHERE UPPER(mg.group_id) = ?{where_domain}
                GROUP BY mt.id
                ORDER BY mt.id
                """,
                params,
            ).fetchall()

            associated = conn.execute(
                f"""
                SELECT g2.group_id, g2.name, COALESCE(MAX(NULLIF(mga.description, '')), '')
                FROM mitre_group_associations mga
                                JOIN mitre_groups g1
                                    ON g1.stix_id = mga.group_stix_id
                                 AND LOWER(g1.domain) = LOWER(mga.domain)
                                JOIN mitre_groups g2
                                    ON g2.stix_id = mga.associated_group_stix_id
                                 AND LOWER(g2.domain) = LOWER(mga.domain)
                WHERE UPPER(g1.group_id) = ?{"" if include_all else " AND LOWER(g1.domain) = LOWER(?)"}
                GROUP BY g2.group_id, g2.name
                ORDER BY g2.name
                """,
                params,
            ).fetchall()

            campaigns = conn.execute(
                f"""
                SELECT
                    mc.campaign_id,
                    COALESCE(MAX(NULLIF(mc.name, mc.campaign_id)), MAX(mc.name), mc.campaign_id) AS name,
                    COALESCE(MAX(NULLIF(mcg.description, '')), '')
                FROM mitre_campaign_groups mcg
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mcg.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mcg.domain)
                                JOIN mitre_campaigns mc
                                    ON mc.stix_id = mcg.campaign_stix_id
                                 AND LOWER(mc.domain) = LOWER(mcg.domain)
                WHERE UPPER(mg.group_id) = ?{where_domain}
                GROUP BY mc.campaign_id
                ORDER BY name
                """,
                params,
            ).fetchall()

            software = conn.execute(
                f"""
                SELECT
                    ms.software_id,
                    COALESCE(MAX(NULLIF(ms.name, ms.software_id)), MAX(ms.name), ms.software_id) AS name,
                    COALESCE(MAX(NULLIF(ms.software_type, '')), ''),
                    COALESCE(MAX(NULLIF(mgs.use_description, '')), '')
                FROM mitre_group_software mgs
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mgs.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mgs.domain)
                                JOIN mitre_software ms
                                    ON ms.stix_id = mgs.software_stix_id
                                 AND LOWER(ms.domain) = LOWER(mgs.domain)
                WHERE UPPER(mg.group_id) = ?{where_domain}
                GROUP BY ms.software_id
                ORDER BY name
                """,
                params,
            ).fetchall()

            tactics = conn.execute(
                f"""
                SELECT t.tactic_id, COALESCE(MAX(NULLIF(t.name, '')), t.tactic_id)
                FROM mitre_group_techniques mgt
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mgt.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mgt.domain)
                                JOIN mitre_technique_tactics mtt
                                    ON mtt.technique_stix_id = mgt.technique_stix_id
                                 AND LOWER(mtt.domain) = LOWER(mgt.domain)
                                JOIN mitre_tactics t
                                    ON t.stix_id = mtt.tactic_stix_id
                                 AND LOWER(t.domain) = LOWER(mtt.domain)
                WHERE UPPER(mg.group_id) = ?{where_domain}
                GROUP BY t.tactic_id
                ORDER BY t.tactic_id
                """,
                params,
            ).fetchall()

            mitigations = conn.execute(
                f"""
                SELECT mm.mitigation_id, mm.name, COALESCE(MAX(NULLIF(mm.description, '')), '')
                FROM mitre_group_techniques mgt
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mgt.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mgt.domain)
                                JOIN mitre_technique_mitigations mtm
                                    ON mtm.technique_stix_id = mgt.technique_stix_id
                                 AND LOWER(mtm.domain) = LOWER(mgt.domain)
                                JOIN mitre_mitigations mm
                                    ON mm.stix_id = mtm.mitigation_stix_id
                                 AND LOWER(mm.domain) = LOWER(mtm.domain)
                WHERE UPPER(mg.group_id) = ?{where_domain}
                GROUP BY mm.mitigation_id, mm.name
                ORDER BY mm.mitigation_id
                """,
                params,
            ).fetchall()

            group_sources = self._mitre_sources_for_id(conn, "mitre_groups", "group_id", gid)
            tech_source_map = self._mitre_sources_map(conn, "mitre_techniques", "id", [r[0] for r in techniques if r[0]])
            assoc_source_map = self._mitre_sources_map(conn, "mitre_groups", "group_id", [r[0] for r in associated if r[0]])
            camp_source_map = self._mitre_sources_map(conn, "mitre_campaigns", "campaign_id", [r[0] for r in campaigns if r[0]])
            sw_source_map = self._mitre_sources_map(conn, "mitre_software", "software_id", [r[0] for r in software if r[0]])
            tactic_source_map = self._mitre_sources_map(conn, "mitre_tactics", "tactic_id", [r[0] for r in tactics if r[0]])
            mit_source_map = self._mitre_sources_map(conn, "mitre_mitigations", "mitigation_id", [r[0] for r in mitigations if r[0]])

        return {
            "id": row[0],
            "name": row[1],
            "aliases": row[2],
            "description": row[3],
            "sources": group_sources,
            "url": f"/mitre/groups/{row[0]}",
            "techniques": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "tactic": r[3],
                    "use": r[4],
                    "url": f"/mitre/technique/{r[0]}",
                    "sources": tech_source_map.get((r[0] or "").upper(), []),
                }
                for r in techniques
            ],
            "associated_groups": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "url": f"/mitre/groups/{r[0]}",
                    "sources": assoc_source_map.get((r[0] or "").upper(), []),
                }
                for r in associated
            ],
            "campaigns": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "url": f"/mitre/campaigns/{r[0]}",
                    "sources": camp_source_map.get((r[0] or "").upper(), []),
                }
                for r in campaigns
            ],
            "software": [
                {
                    "id": r[0],
                    "name": r[1],
                    "software_type": r[2],
                    "use": r[3],
                    "url": f"/mitre/software/{r[0]}",
                    "sources": sw_source_map.get((r[0] or "").upper(), []),
                }
                for r in software
            ],
            "tactics": [
                {
                    "id": r[0],
                    "name": r[1],
                    "url": f"/mitre/tactic/{r[0]}",
                    "sources": tactic_source_map.get((r[0] or "").upper(), []),
                }
                for r in tactics
            ],
            "mitigations": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "url": f"/mitre/mitigations/{r[0]}",
                    "sources": mit_source_map.get((r[0] or "").upper(), []),
                }
                for r in mitigations
            ],
        }

    def list_mitre_software(self, search: Optional[str] = None, domain: str = "enterprise") -> List[Dict[str, Any]]:
        """List MITRE software (malware/tool) for offline ATT&CK pages."""
        include_all = (domain or "").strip().lower() == "all"
        params: list = [] if include_all else [domain]
        where_clause = "" if include_all else "WHERE LOWER(ms.domain) = LOWER(?)"
        if search:
            cond, search_params = SearchQuery(search).sql("ms.software_id", "ms.name", "ms.software_type", "ms.platforms", "ms.description")
            where_clause += (" WHERE " if not where_clause else " AND ") + cond
            params.extend(search_params)

        with self.get_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    ms.software_id,
                    ms.name,
                    COALESCE(ms.description, '') AS description,
                    COALESCE(ms.software_type, '') AS software_type,
                    COALESCE(ms.platforms, '') AS platforms,
                    COUNT(DISTINCT mst.technique_stix_id) AS technique_count,
                    COUNT(DISTINCT mgs.group_stix_id) AS group_count
                FROM mitre_software ms
                                LEFT JOIN mitre_software_techniques mst
                                    ON mst.software_stix_id = ms.stix_id
                                 AND LOWER(mst.domain) = LOWER(ms.domain)
                                LEFT JOIN mitre_group_software mgs
                                    ON mgs.software_stix_id = ms.stix_id
                                 AND LOWER(mgs.domain) = LOWER(ms.domain)
                {where_clause}
                GROUP BY ms.software_id, ms.name, ms.description, ms.software_type, ms.platforms
                ORDER BY ms.name
                """,
                params,
            ).fetchall()

            source_map = self._mitre_sources_map(conn, "mitre_software", "software_id", [r[0] for r in rows if r[0]])

        return [
            {
                "id": r[0],
                "name": r[1],
                "description": r[2],
                "software_type": r[3],
                "platforms": r[4],
                "technique_count": int(r[5] or 0),
                "group_count": int(r[6] or 0),
                "url": f"/mitre/software/{r[0]}",
                "sources": source_map.get((r[0] or "").upper(), self._default_mitre_sources(domain)),
            }
            for r in rows
            if r[0]
        ]

    def get_mitre_software_detail(self, software_id: str, domain: str = "enterprise") -> Dict[str, Any]:
        """Return one software object plus related techniques and groups."""
        sid = (software_id or "").strip().upper()
        if not sid:
            return {}
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(ms.domain) = LOWER(?)"
        params = [sid] if include_all else [sid, domain]

        with self.get_connection() as conn:
            row = conn.execute(
                f"""
                SELECT software_id, name, COALESCE(description, ''), COALESCE(software_type, ''), COALESCE(platforms, '')
                FROM mitre_software
                WHERE UPPER(software_id) = ?{"" if include_all else " AND LOWER(domain) = LOWER(?)"}
                ORDER BY CASE LOWER(domain)
                    WHEN 'enterprise' THEN 0
                    WHEN 'ics' THEN 1
                    WHEN 'mobile' THEN 2
                    ELSE 9
                END
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not row:
                return {}

            techniques = conn.execute(
                f"""
                SELECT mt.id, mt.name, COALESCE(MAX(NULLIF(mt.description, '')), ''), COALESCE(MAX(NULLIF(mst.use_description, '')), '')
                FROM mitre_software_techniques mst
                                JOIN mitre_software ms
                                    ON ms.stix_id = mst.software_stix_id
                                 AND LOWER(ms.domain) = LOWER(mst.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mst.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mst.domain)
                WHERE UPPER(ms.software_id) = ?{where_domain}
                GROUP BY mt.id, mt.name
                ORDER BY mt.id
                """,
                params,
            ).fetchall()

            groups = conn.execute(
                f"""
                SELECT mg.group_id, mg.name, COALESCE(MAX(NULLIF(mgs.use_description, '')), '')
                FROM mitre_group_software mgs
                                JOIN mitre_software ms
                                    ON ms.stix_id = mgs.software_stix_id
                                 AND LOWER(ms.domain) = LOWER(mgs.domain)
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mgs.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mgs.domain)
                WHERE UPPER(ms.software_id) = ?{where_domain}
                GROUP BY mg.group_id, mg.name
                ORDER BY mg.name
                """,
                params,
            ).fetchall()

            campaigns = conn.execute(
                f"""
                SELECT mc.campaign_id, mc.name, COALESCE(MAX(NULLIF(mcs.use_description, '')), '')
                FROM mitre_campaign_software mcs
                                JOIN mitre_software ms
                                    ON ms.stix_id = mcs.software_stix_id
                                 AND LOWER(ms.domain) = LOWER(mcs.domain)
                                JOIN mitre_campaigns mc
                                    ON mc.stix_id = mcs.campaign_stix_id
                                 AND LOWER(mc.domain) = LOWER(mcs.domain)
                WHERE UPPER(ms.software_id) = ?{where_domain}
                GROUP BY mc.campaign_id, mc.name
                ORDER BY mc.name
                """,
                params,
            ).fetchall()

            software_sources = self._mitre_sources_for_id(conn, "mitre_software", "software_id", sid)
            tech_source_map = self._mitre_sources_map(conn, "mitre_techniques", "id", [r[0] for r in techniques if r[0]])
            group_source_map = self._mitre_sources_map(conn, "mitre_groups", "group_id", [r[0] for r in groups if r[0]])

        return {
            "id": row[0],
            "name": row[1],
            "description": row[2],
            "software_type": row[3],
            "platforms": row[4],
            "sources": software_sources,
            "url": f"/mitre/software/{row[0]}",
            "techniques": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "use": r[3],
                    "url": f"/mitre/technique/{r[0]}",
                    "sources": tech_source_map.get((r[0] or "").upper(), []),
                }
                for r in techniques
            ],
            "groups": [
                {
                    "id": r[0],
                    "name": r[1],
                    "use": r[2],
                    "url": f"/mitre/groups/{r[0]}",
                    "sources": group_source_map.get((r[0] or "").upper(), []),
                }
                for r in groups
            ],
            "campaigns": [
                {"id": r[0], "name": r[1], "use": r[2], "url": f"/mitre/campaigns/{r[0]}"}
                for r in campaigns
            ],
        }

    def list_mitre_campaigns(self, search: Optional[str] = None, domain: str = "enterprise") -> List[Dict[str, Any]]:
        """List MITRE campaign objects for offline ATT&CK pages."""
        include_all = (domain or "").strip().lower() == "all"
        params: list = [] if include_all else [domain]
        where_clause = "" if include_all else "WHERE LOWER(mc.domain) = LOWER(?)"
        if search:
            cond, search_params = SearchQuery(search).sql("mc.campaign_id", "mc.name", "mc.description")
            where_clause += (" WHERE " if not where_clause else " AND ") + cond
            params.extend(search_params)

        with self.get_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    mc.campaign_id,
                    mc.name,
                    COALESCE(mc.description, '') AS description,
                    COALESCE(mc.first_seen, '') AS first_seen,
                    COALESCE(mc.last_seen, '') AS last_seen,
                    COUNT(DISTINCT mcg.group_stix_id) AS group_count,
                    COUNT(DISTINCT mct.technique_stix_id) AS technique_count
                FROM mitre_campaigns mc
                                LEFT JOIN mitre_campaign_groups mcg
                                    ON mcg.campaign_stix_id = mc.stix_id
                                 AND LOWER(mcg.domain) = LOWER(mc.domain)
                                LEFT JOIN mitre_campaign_techniques mct
                                    ON mct.campaign_stix_id = mc.stix_id
                                 AND LOWER(mct.domain) = LOWER(mc.domain)
                {where_clause}
                GROUP BY mc.campaign_id, mc.name, mc.description, mc.first_seen, mc.last_seen
                ORDER BY mc.name
                """,
                params,
            ).fetchall()

            source_map = self._mitre_sources_map(conn, "mitre_campaigns", "campaign_id", [r[0] for r in rows if r[0]])

        return [
            {
                "id": r[0],
                "name": r[1],
                "description": r[2],
                "first_seen": r[3],
                "last_seen": r[4],
                "group_count": int(r[5] or 0),
                "technique_count": int(r[6] or 0),
                "url": f"/mitre/campaigns/{r[0]}",
                "sources": source_map.get((r[0] or "").upper(), self._default_mitre_sources(domain)),
            }
            for r in rows
            if r[0]
        ]

    def get_mitre_campaign_detail(self, campaign_id: str, domain: str = "enterprise") -> Dict[str, Any]:
        """Return one campaign plus related groups, techniques, and software."""
        cid = (campaign_id or "").strip().upper()
        if not cid:
            return {}
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(mc.domain) = LOWER(?)"
        params = [cid] if include_all else [cid, domain]

        with self.get_connection() as conn:
            row = conn.execute(
                f"""
                SELECT campaign_id, name, COALESCE(description, ''), COALESCE(first_seen, ''), COALESCE(last_seen, '')
                FROM mitre_campaigns
                WHERE UPPER(campaign_id) = ?{"" if include_all else " AND LOWER(domain) = LOWER(?)"}
                ORDER BY CASE LOWER(domain)
                    WHEN 'enterprise' THEN 0
                    WHEN 'ics' THEN 1
                    WHEN 'mobile' THEN 2
                    ELSE 9
                END
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not row:
                return {}

            groups = conn.execute(
                f"""
                SELECT mg.group_id, mg.name, COALESCE(MAX(NULLIF(mcg.description, '')), '')
                FROM mitre_campaign_groups mcg
                                JOIN mitre_campaigns mc
                                    ON mc.stix_id = mcg.campaign_stix_id
                                 AND LOWER(mc.domain) = LOWER(mcg.domain)
                                JOIN mitre_groups mg
                                    ON mg.stix_id = mcg.group_stix_id
                                 AND LOWER(mg.domain) = LOWER(mcg.domain)
                WHERE UPPER(mc.campaign_id) = ?{where_domain}
                GROUP BY mg.group_id, mg.name
                ORDER BY mg.name
                """,
                params,
            ).fetchall()

            techniques = conn.execute(
                f"""
                SELECT
                    mt.id,
                    COALESCE(MAX(NULLIF(mt.name, mt.id)), MAX(mt.name), mt.id) AS name,
                    COALESCE(MAX(NULLIF(mct.use_description, '')), '')
                FROM mitre_campaign_techniques mct
                                JOIN mitre_campaigns mc
                                    ON mc.stix_id = mct.campaign_stix_id
                                 AND LOWER(mc.domain) = LOWER(mct.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mct.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mct.domain)
                WHERE UPPER(mc.campaign_id) = ?{where_domain}
                GROUP BY mt.id
                ORDER BY mt.id
                """,
                params,
            ).fetchall()

            software = conn.execute(
                f"""
                SELECT
                    ms.software_id,
                    COALESCE(MAX(NULLIF(ms.name, ms.software_id)), MAX(ms.name), ms.software_id) AS name,
                    COALESCE(MAX(NULLIF(ms.software_type, '')), ''),
                    COALESCE(MAX(NULLIF(mcs.use_description, '')), '')
                FROM mitre_campaign_software mcs
                                JOIN mitre_campaigns mc
                                    ON mc.stix_id = mcs.campaign_stix_id
                                 AND LOWER(mc.domain) = LOWER(mcs.domain)
                                JOIN mitre_software ms
                                    ON ms.stix_id = mcs.software_stix_id
                                 AND LOWER(ms.domain) = LOWER(mcs.domain)
                WHERE UPPER(mc.campaign_id) = ?{where_domain}
                GROUP BY ms.software_id
                ORDER BY name
                """,
                params,
            ).fetchall()

            campaign_sources = self._mitre_sources_for_id(conn, "mitre_campaigns", "campaign_id", cid)
            group_source_map = self._mitre_sources_map(conn, "mitre_groups", "group_id", [r[0] for r in groups if r[0]])
            tech_source_map = self._mitre_sources_map(conn, "mitre_techniques", "id", [r[0] for r in techniques if r[0]])
            sw_source_map = self._mitre_sources_map(conn, "mitre_software", "software_id", [r[0] for r in software if r[0]])

        return {
            "id": row[0],
            "name": row[1],
            "description": row[2],
            "first_seen": row[3],
            "last_seen": row[4],
            "sources": campaign_sources,
            "url": f"/mitre/campaigns/{row[0]}",
            "groups": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "url": f"/mitre/groups/{r[0]}",
                    "sources": group_source_map.get((r[0] or "").upper(), []),
                }
                for r in groups
            ],
            "techniques": [
                {
                    "id": r[0],
                    "name": r[1],
                    "use": r[2],
                    "url": f"/mitre/technique/{r[0]}",
                    "sources": tech_source_map.get((r[0] or "").upper(), []),
                }
                for r in techniques
            ],
            "software": [
                {
                    "id": r[0],
                    "name": r[1],
                    "software_type": r[2],
                    "use": r[3],
                    "url": f"/mitre/software/{r[0]}",
                    "sources": sw_source_map.get((r[0] or "").upper(), []),
                }
                for r in software
            ],
        }

    def list_mitre_mitigations(self, search: Optional[str] = None, domain: str = "enterprise") -> List[Dict[str, Any]]:
        """List MITRE mitigations and linked technique counts."""
        include_all = (domain or "").strip().lower() == "all"
        params: list = [] if include_all else [domain]
        where_clause = "" if include_all else "WHERE LOWER(mm.domain) = LOWER(?)"
        if search:
            cond, search_params = SearchQuery(search).sql("mm.mitigation_id", "mm.name", "mm.description")
            where_clause += (" WHERE " if not where_clause else " AND ") + cond
            params.extend(search_params)

        with self.get_connection() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    mm.mitigation_id,
                    mm.name,
                    COALESCE(mm.description, '') AS description,
                    COUNT(DISTINCT mtm.technique_stix_id) AS technique_count
                FROM mitre_mitigations mm
                                LEFT JOIN mitre_technique_mitigations mtm
                                    ON mtm.mitigation_stix_id = mm.stix_id
                                 AND LOWER(mtm.domain) = LOWER(mm.domain)
                {where_clause}
                GROUP BY mm.mitigation_id, mm.name, mm.description
                ORDER BY mm.mitigation_id
                """,
                params,
            ).fetchall()

            source_map = self._mitre_sources_map(conn, "mitre_mitigations", "mitigation_id", [r[0] for r in rows if r[0]])

        return [
            {
                "id": r[0],
                "name": r[1],
                "description": r[2],
                "technique_count": int(r[3] or 0),
                "url": f"/mitre/mitigations/{r[0]}",
                "sources": source_map.get((r[0] or "").upper(), self._default_mitre_sources(domain)),
            }
            for r in rows
            if r[0]
        ]

    def get_mitre_mitigation_detail(self, mitigation_id: str, domain: str = "enterprise") -> Dict[str, Any]:
        """Return one mitigation plus linked techniques."""
        mid = (mitigation_id or "").strip().upper()
        if not mid:
            return {}
        include_all = (domain or "").strip().lower() == "all"
        where_domain = "" if include_all else " AND LOWER(mm.domain) = LOWER(?)"
        params = [mid] if include_all else [mid, domain]

        with self.get_connection() as conn:
            row = conn.execute(
                f"""
                SELECT mitigation_id, name, COALESCE(description, ''), COALESCE(url, '')
                FROM mitre_mitigations
                WHERE UPPER(mitigation_id) = ?{"" if include_all else " AND LOWER(domain) = LOWER(?)"}
                ORDER BY CASE LOWER(domain)
                    WHEN 'enterprise' THEN 0
                    WHEN 'ics' THEN 1
                    WHEN 'mobile' THEN 2
                    ELSE 9
                END
                LIMIT 1
                """,
                params,
            ).fetchone()
            if not row:
                return {}

            techniques = conn.execute(
                f"""
                SELECT mt.id, mt.name, COALESCE(MAX(NULLIF(mt.description, '')), '')
                FROM mitre_technique_mitigations mtm
                                JOIN mitre_mitigations mm
                                    ON mm.stix_id = mtm.mitigation_stix_id
                                 AND LOWER(mm.domain) = LOWER(mtm.domain)
                                JOIN mitre_techniques mt
                                    ON mt.stix_id = mtm.technique_stix_id
                                 AND LOWER(mt.domain) = LOWER(mtm.domain)
                WHERE UPPER(mm.mitigation_id) = ?{where_domain}
                GROUP BY mt.id, mt.name
                ORDER BY mt.id
                """,
                params,
            ).fetchall()

            mitigation_sources = self._mitre_sources_for_id(conn, "mitre_mitigations", "mitigation_id", mid)
            tech_source_map = self._mitre_sources_map(conn, "mitre_techniques", "id", [r[0] for r in techniques if r[0]])

        return {
            "id": row[0],
            "name": row[1],
            "description": row[2],
            "reference": row[3],
            "sources": mitigation_sources,
            "url": f"/mitre/mitigations/{row[0]}",
            "techniques": [
                {
                    "id": r[0],
                    "name": r[1],
                    "description": r[2],
                    "url": f"/mitre/technique/{r[0]}",
                    "sources": tech_source_map.get((r[0] or "").upper(), []),
                }
                for r in techniques
            ],
        }
    
    def get_rules_for_technique(self, technique_id: str, enabled_only: bool = True,
                                search: str = None, client_id: str = None) -> List[DetectionRule]:
        """Get all detection rules that cover a specific MITRE technique.

        Args:
            technique_id: MITRE technique ID (e.g., T1059)
            enabled_only: If True, only return enabled rules (default). Matches heatmap coverage logic.
            search: Optional search filter to further restrict rules (matches name, author, rule_id, mitre_ids)
            client_id: If provided, restrict to rules in spaces linked to this client.
        """
        # Pre-fetch client scopes for filtering.
        # Use composite (siem_id, space) to prevent cross-SIEM leakage when
        # multiple SIEMs share the same Kibana space name.
        client_scopes = None
        if client_id:
            client_scopes = self.get_client_siem_scopes(client_id)
            if not client_scopes:
                return []
        # Honour per-tenant validation thresholds when scoped to a client.
        thresholds = (
            self.get_client_validation_thresholds(client_id)
            if client_id else None
        )

        with self.get_connection() as conn:
            # Query rules where the technique ID is in the mitre_ids array
            ttp_upper = technique_id.upper()
            
            # Case-insensitive technique matching: unnest and upper-compare
            # to stay consistent with the count/coverage queries that UPPER() the IDs
            base_conditions = "EXISTS (SELECT 1 FROM (SELECT unnest(mitre_ids) AS mid) WHERE UPPER(mid) = ?)"
            params = [ttp_upper]
            
            if enabled_only:
                base_conditions += " AND enabled = 1"
            
            # Client-SIEM scope filtering (siem_id + space pair).
            if client_scopes:
                scope_frag, scope_params = _scope_predicate(client_scopes)
                base_conditions += f" AND {scope_frag}"
                params.extend(scope_params)
            
            if search:
                # The grid's search, so the side panel shows rules from the grid's result set.
                cond, search_params = SearchQuery(search).sql(*RULE_SEARCH_COLUMNS)
                base_conditions += f" AND {cond}"
                params.extend(search_params)
            
            query = f"""
                SELECT * FROM detection_rules 
                WHERE {base_conditions}
                ORDER BY score DESC
            """
            
            result = conn.execute(query, params).fetchall()
            
            if not result:
                return []
            
            columns = [desc[0] for desc in conn.description]
            validation_data = self._load_validation_data()
            rules = []
            
            for row_tuple in result:
                row = dict(zip(columns, row_tuple))
                rules.append(self._row_to_rule(row, validation_data, thresholds))
            
            return rules
    
    # --- DATA MANAGEMENT ---
    
    # --- APP SETTINGS ---
    
    def get_setting(self, key: str, default: str = None, client_id: str = None) -> str:
        """Get a single app setting by key, optionally scoped to a client."""
        with self.get_connection() as conn:
            if client_id:
                row = conn.execute(
                    "SELECT value FROM app_settings WHERE key = ? AND client_id = ?",
                    [key, client_id],
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT value FROM app_settings WHERE key = ? ORDER BY updated_at DESC LIMIT 1",
                    [key],
                ).fetchone()
            return row[0] if row else default
    
    def get_all_settings(self, client_id: str = None) -> Dict[str, str]:
        """Get all app settings as a dict, optionally scoped to a client."""
        with self.get_connection() as conn:
            if client_id:
                rows = conn.execute(
                    "SELECT key, value FROM app_settings WHERE client_id = ?",
                    [client_id],
                ).fetchall()
            else:
                rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
            return {r[0]: r[1] for r in rows}
    
    def save_setting(self, key: str, value: str, client_id: str = None):
        """Save a single app setting (upsert), optionally scoped to a client."""
        with self.get_connection() as conn:
            if client_id:
                conn.execute("""
                    INSERT INTO app_settings (key, value, client_id, updated_at)
                    VALUES (?, ?, ?, now())
                    ON CONFLICT (key, client_id) DO UPDATE SET
                        value = EXCLUDED.value,
                        updated_at = EXCLUDED.updated_at
                """, [key, value, client_id])
            else:
                # Fallback for global settings — use default client
                default_cid = self._get_default_client_id(conn)
                conn.execute("""
                    INSERT INTO app_settings (key, value, client_id, updated_at)
                    VALUES (?, ?, ?, now())
                    ON CONFLICT (key, client_id) DO UPDATE SET
                        value = EXCLUDED.value,
                        updated_at = EXCLUDED.updated_at
                """, [key, value, default_cid])
    
    def save_settings(self, settings_dict: Dict[str, str], client_id: str = None):
        """Save multiple settings at once, optionally scoped to a client."""
        with self.get_connection() as conn:
            cid = client_id or self._get_default_client_id(conn)
            for key, value in settings_dict.items():
                conn.execute("""
                    INSERT INTO app_settings (key, value, client_id, updated_at)
                    VALUES (?, ?, ?, now())
                    ON CONFLICT (key, client_id) DO UPDATE SET
                        value = EXCLUDED.value,
                        updated_at = EXCLUDED.updated_at
                """, [key, value, cid])
    
    def get_all_rules_for_export(
        self,
        siem_id: Optional[str] = None,
        space: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        """Get detection rules as dicts for JSON log export.

        Since 4.1.13 / Migration 45 `detection_rules` lives only in tenant
        DBs (the shared `detection_rules` table was dropped). This function
        therefore REQUIRES an active tenant context — the caller must wrap
        the invocation in `set_tenant_context(resolve_tenant_db_path(...))`
        first. If no tenant context is active we raise a clear RuntimeError
        instead of letting `self.get_connection()` route to the shared DB
        and crash with `Catalog Error: Table with name detection_rules does
        not exist!` (the 4.1.14 rule_logger regression).

        Args:
            siem_id: When provided, restrict to rows whose
                ``detection_rules.siem_id`` equals this value (4.0.13+ scoping).
            space: When provided, restrict to rows whose ``space`` matches.
                Accepts a single string OR a list/tuple of strings (so a SIEM
                can be configured to log multiple Kibana spaces in one file).
                Empty / falsy entries are dropped; an empty list after
                filtering is treated as 'no space filter'.
        """
        from app.services.tenant_manager import get_tenant_db_path
        if get_tenant_db_path() is None:
            raise RuntimeError(
                "get_all_rules_for_export requires an active tenant context. "
                "Since 4.1.13 (Migration 45) `detection_rules` lives only in "
                "tenant DBs. Wrap the call in `set_tenant_context("
                "resolve_tenant_db_path(client_id, data_dir))` first. See "
                "app/services/rule_logger.py:run_rule_log_export for the "
                "reference per-tenant iteration pattern."
            )

        clauses: List[str] = []
        params: List[Any] = []
        if siem_id:
            clauses.append("siem_id = ?")
            params.append(siem_id)
        if space:
            spaces = [space] if isinstance(space, str) else list(space)
            spaces = [s.strip() for s in spaces if s and str(s).strip()]
            if len(spaces) == 1:
                clauses.append("space = ?")
                params.append(spaces[0])
            elif len(spaces) > 1:
                placeholders = ",".join(["?"] * len(spaces))
                clauses.append(f"space IN ({placeholders})")
                params.extend(spaces)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""

        with self.get_connection() as conn:
            rows = conn.execute(f"""
                SELECT rule_id, name, severity, author, enabled, space,
                       score, quality_score, meta_score,
                       score_mapping, score_field_type, score_search_time, score_language,
                       score_note, score_override, score_tactics, score_techniques,
                       score_author, score_highlights, mitre_ids,
                       {VALIDATION_KEY_SQL} AS validation_key
                FROM detection_rules{where}
                ORDER BY name
            """, params).fetchall()

            columns = ['rule_id', 'name', 'severity', 'author', 'enabled', 'space',
                       'score', 'quality_score', 'meta_score',
                       'score_mapping', 'score_field_type', 'score_search_time', 'score_language',
                       'score_note', 'score_override', 'score_tactics', 'score_techniques',
                       'score_author', 'score_highlights', 'mitre_ids', 'validation_key']

            return [dict(zip(columns, row)) for row in rows]
    
    # --- EXISTING DATA MANAGEMENT ---
    
    def clear_detection_rules(self) -> int:
        """Clear all detection rules. Returns count of deleted rows."""
        with self.get_connection() as conn:
            count = conn.execute("SELECT COUNT(*) FROM detection_rules").fetchone()[0]
            conn.execute("DELETE FROM detection_rules WHERE 1=1")
            conn.execute("CHECKPOINT")
            logger.info(f"Cleared {count} detection rules")
            return count
    
    def save_audit_results(self, audit_list: List[Dict[str, Any]], client_id: Optional[str] = None,
                           checkpoint: bool = True, changed: Optional[List[Tuple[str, str, str]]] = None) -> int:
        """
        Save detection rules from Elastic sync to database.

        A rule is written in full only when it is new or changed: its JSON as it would be stored
        (``rule_facts.content_hash``), its facts version, its MITRE techniques or what a list shows of
        it (name, severity, author, enabled) differ from the row TIDE holds. A rule that is as it was
        keeps its JSON and facts, and gets only the values that change without it: its score, field
        check lines, search time, last run and when it was last synced. So a sync where nothing
        changed writes a few small columns, not every rule's JSON.

        ``checkpoint=False`` skips the full-file checkpoint (seconds on a large database) for
        small writes such as a single-rule sync. ``changed``: a list this fills with the keys
        ``(rule_id, siem_id, space)`` of the rules written in full, for the steps after the save
        that only have work to do on those.
        """
        if not audit_list:
            return 0
        import time as _tm
        _t_last = [_tm.perf_counter()]
        _stages: List[str] = []

        def _mark(name: str) -> None:
            now = _tm.perf_counter()
            _stages.append(f"{name}={(now - _t_last[0]) * 1000:.0f}ms")
            _t_last[0] = now

        
        df = pd.DataFrame(audit_list)

        # TIDE keys detection_rules by Elastic's own portable rule id (raw_data.rule_id — the
        # field Elastic itself enforces as unique per space, and the one that survives a copy
        # across spaces/SIEMs unchanged). Kibana's saved-object id (raw_data.id) is generated
        # fresh every time an object is created and is NOT what this column stores (5.1.2 —
        # storing the saved-object id here was the root cause of rules being duplicated when one
        # was recreated instead of updated in place; see CHANGELOG and rekey_rule_identities for
        # the one-time migration off the old scheme). Falls back to whatever identity the caller
        # already had when raw_data carries no rule_id at all (legacy/imported rows).
        def normalize_rule_id(row):
            raw = row.get("raw_data")
            if isinstance(raw, str):
                try:
                    raw = json.loads(raw)
                except Exception:
                    raw = {}
            return (raw or {}).get("rule_id") or row.get("rule_id")

        if "rule_id" in df.columns:
            df["rule_id"] = df.apply(normalize_rule_id, axis=1)
        
        df['enabled'] = df['enabled'].apply(lambda x: 1 if x else 0)
        
        # Parse author - handle list format like "['jsmith']" -> "jsmith"
        def parse_author(val):
            if not val or val == '-':
                return '-'
            s = str(val).strip()
            if s.startswith('[') and s.endswith(']'):
                inner = s[1:-1]
                authors = [a.strip().strip("'").strip('"') for a in inner.split(',') if a.strip()]
                return ', '.join(authors) if authors else '-'
            return s if s else '-'
        
        df['author'] = df['author_str'].apply(parse_author) if 'author_str' in df.columns else '-'
        df['space'] = df['space_id'].fillna('default') if 'space_id' in df.columns else 'default'
        df['last_updated'] = datetime.now()
        df['mitre_ids'] = df['mitre_ids'].apply(lambda x: x if isinstance(x, list) else [])

        # 4.0.13: every record must carry the originating siem_id so the new
        # composite PK (rule_id, siem_id) is satisfied and so subtractive
        # deletes can be scoped to the SIEM that returned the data. Records
        # missing siem_id are dropped with a warning rather than silently
        # colliding under a NULL key (which would also violate NOT NULL).
        if 'siem_id' not in df.columns:
            df['siem_id'] = None
        missing_siem = df['siem_id'].isna().sum()
        if missing_siem:
            logger.warning(
                "save_audit_results: dropping %d rule rows with no siem_id "
                "(caller must stamp siem_id on every record — see services/sync.py)",
                int(missing_siem),
            )
            df = df.dropna(subset=['siem_id'])
            if df.empty:
                return 0

        # Scope of this write: the (siem_id, space) pairs we are refreshing.
        # Anything matching one of these pairs in the DB will be replaced.
        synced_scopes = (
            df[['siem_id', 'space']]
            .drop_duplicates()
            .itertuples(index=False, name=None)
        )
        synced_scopes = list(synced_scopes)
        logger.info(f"Syncing rules for (SIEM, space) scopes: "
                    f"{', '.join(f'{siem_label(s)}/{sp}' for s, sp in synced_scopes) or 'none'}")
        
        # The rule's JSON as stored: Kibana's rule and its query. Its facts (rule_facts) are worked out from
        # it here, once. What changes though the rule doesn't (the field mapping results, the search time,
        # the score detail, Kibana's run status: rule_facts.KEPT) goes to columns, not into the JSON, and a
        # rule read whole gets them back (rule_facts.whole), so the UI still finds them in raw_data.
        from app.services import rule_facts
        fact_rows: List[Dict[str, Any]] = []

        def build_raw_data(row):
            raw = row.get('raw_data', {})
            if isinstance(raw, str):
                try:
                    raw = json.loads(raw)
                except:
                    raw = {}
            if not isinstance(raw, dict):
                raw = {}
            raw['results'] = row.get('results', [])
            raw['query'] = row.get('query', '')
            raw['search_time'] = row.get('search_time', 0)
            detail = row.get('score_detail')
            held = rule_facts.stored(raw)
            fact_rows.append({**rule_facts.facts(held), "rule_facts_version": rule_facts.FACTS_VERSION,
                              **rule_facts.kept({**raw, 'score_detail': detail} if isinstance(detail, dict) else raw)})
            return json.dumps(held, default=str)

        _keys = [rule_json_keys(r) for r in (df['raw_data'] if 'raw_data' in df.columns else [None] * len(df))]
        df['raw_data'] = [build_raw_data(row) for row in df.to_dict('records')]   # one call per row, in order
        _facts = rule_facts.frame(fact_rows)
        _facts.index = df.index

        target_cols = [
            'rule_id', 'siem_id', 'name', 'severity', 'author', 'enabled', 'space',
            'score', 'quality_score', 'meta_score',
            'score_mapping', 'score_field_type', 'score_search_time', 
            'score_language', 'score_note', 'score_override', 'score_tactics',
            'score_techniques', 'score_author', 'score_highlights',
            'last_updated', 'mitre_ids', 'raw_data', 'deprecated', 'source_rule_id'
        ]
        
        # Ensure all columns exist
        for col in target_cols:
            if col not in df.columns:
                df[col] = None
        
        df_final = df[target_cols].copy()
        df_final['kibana_rule_id'] = [k for k, _, _, _ in _keys]
        df_final['rule_language'] = [lang for _, lang, _, _ in _keys]
        df_final['rule_type'] = [kind for _, _, kind, _ in _keys]
        df_final['rule_updated_at'] = pd.Series([at for _, _, _, at in _keys], index=df_final.index, dtype="datetime64[us]")
        for _name in rule_facts.NAMES:
            df_final[_name] = _facts[_name]
        # Not a detection_rules column: carried along so the score snapshot records the scoring model.
        df_final['scoring_version'] = df['scoring_version'] if 'scoring_version' in df.columns else None

        # (5.1.2: the "cross-space create leaves a stale saved-object id" repair that used to run
        # here is gone — normalize_rule_id above now always derives rule_id from raw_data.rule_id
        # (the portable id), never from raw_data.id, so there is no saved-object-id alias left to
        # repair. The write-time duplicate guard right below (existing_by_key / incoming_portable)
        # covers what this used to: folding a stale row sharing an incoming row's identity.)

        # Check for duplicates within the incoming data. The PK is
        # (rule_id, siem_id, space) since 4.1.12 (Migration 44) — the same
        # rule_id can legitimately appear in multiple Kibana spaces of the
        # SAME SIEM (e.g. cloned base rule promoted to ``one`` and ``two``).
        # Deduping by (rule_id, siem_id) here would silently drop the second
        # space's row before INSERT, causing tenants mapped to multiple
        # spaces of one SIEM to lose half their rules. Must dedupe on the
        # full PK triple to match the storage contract.
        duplicates = df_final[df_final.duplicated(subset=['rule_id', 'siem_id', 'space'], keep='first')]
        if not duplicates.empty:
            dup_names = duplicates['name'].tolist()
            logger.info(f"Skipping {len(dup_names)} duplicate rules (same rule_id + siem_id + space): {dup_names[:5]}{'...' if len(dup_names) > 5 else ''}")
            df_final = df_final.drop_duplicates(subset=['rule_id', 'siem_id', 'space'], keep='first')

        pending_sync_edit_events: List[Dict[str, Any]] = []

        def _fmt_display(value: Any) -> str:
            if value is None:
                return "-"
            if isinstance(value, float) and value != value:
                return "-"
            if isinstance(value, list):
                cleaned = [str(v).strip() for v in value if str(v).strip()]
                return ", ".join(cleaned) if cleaned else "-"
            if isinstance(value, dict):
                try:
                    return json.dumps(value, sort_keys=True)
                except Exception:
                    return str(value)
            text = str(value).strip()
            return text if text else "-"

        def _norm_compare(value: Any) -> Any:
            if value is None:
                return ""
            if isinstance(value, float) and value != value:
                return ""
            if isinstance(value, list):
                # Order is not meaningful for the tracked list fields (MITRE
                # technique IDs) and Elastic returns them in varying order, so
                # compare as a sorted set — otherwise every sync logs bogus
                # "MITRE techniques changed" edits for reordered lists.
                items = sorted(str(v).strip() for v in value if str(v).strip())
                return json.dumps(items)
            if isinstance(value, dict):
                try:
                    return json.dumps(value, sort_keys=True)
                except Exception:
                    return str(value)
            if isinstance(value, str):
                return value.strip()
            return value

        def _parse_raw(raw_val: Any) -> Dict[str, Any]:
            if isinstance(raw_val, dict):
                return raw_val
            if isinstance(raw_val, str) and raw_val.strip():
                try:
                    parsed = json.loads(raw_val)
                    return parsed if isinstance(parsed, dict) else {}
                except Exception:
                    return {}
            return {}

        def _build_sync_field_diffs(old_row: Dict[str, Any], new_row: Dict[str, Any]) -> List[Dict[str, str]]:
            diffs: List[Dict[str, str]] = []
            tracked_cols = [
                ("name", "name"),
                ("severity", "severity"),
                ("author", "author"),
                ("enabled", "enabled"),
                ("mitre_ids", "MITRE techniques"),
            ]
            for col, label in tracked_cols:
                before = _norm_compare(old_row.get(col))
                after = _norm_compare(new_row.get(col))
                if before != after:
                    diffs.append(
                        {
                            "field": label,
                            "before": _fmt_display(old_row.get(col)),
                            "after": _fmt_display(new_row.get(col)),
                        }
                    )

            old_raw = _parse_raw(old_row.get("raw_data"))
            new_raw = _parse_raw(new_row.get("raw_data"))
            tracked_raw = [
                ("description", "description"),
                ("query", "query"),
                ("language", "language"),
                ("index", "index"),
                ("interval", "interval"),
                ("from", "lookback"),
                ("note", "investigation guide"),
                ("timestamp_override", "timestamp override"),
                ("investigation_fields", "custom highlighted fields"),
                ("tags", "tags"),
                ("risk_score", "risk score"),
                ("threat", "threat mapping"),
                # A Wazuh rule's own (app.services.wazuh_sync); Kibana rules have none of these.
                ("level", "level"),
                ("groups", "groups"),
                ("details", "conditions"),
                ("compliance", "compliance"),
            ]
            for key, label in tracked_raw:
                before = _norm_compare(old_raw.get(key))
                after = _norm_compare(new_raw.get(key))
                if before != after:
                    diffs.append(
                        {
                            "field": label,
                            "before": _fmt_display(old_raw.get(key)),
                            "after": _fmt_display(new_raw.get(key)),
                        }
                    )
            return diffs

        def _field_diff_signature(field_diffs: List[Dict[str, Any]]) -> Tuple[Tuple[str, str, str], ...]:
            signature: List[Tuple[str, str, str]] = []
            for diff in field_diffs or []:
                signature.append(
                    (
                        str(diff.get('field') or '').strip().lower(),
                        _fmt_display(diff.get('before')),
                        _fmt_display(diff.get('after')),
                    )
                )
            return tuple(signature)

        def _field_diff_map(field_diffs: List[Dict[str, Any]]) -> Dict[str, Tuple[str, str]]:
            out: Dict[str, Tuple[str, str]] = {}
            for diff in field_diffs or []:
                field_name = str(diff.get('field') or '').strip().lower()
                if not field_name:
                    continue
                out[field_name] = (
                    _fmt_display(diff.get('before')),
                    _fmt_display(diff.get('after')),
                )
            return out

        def _recent_edits(conn, keys: List[Tuple[str, str, str]], since: datetime) -> Dict[Tuple[str, str, str], list]:
            """The rules' 'edited' history since ``since``, newest first: one query for every rule."""
            try:
                rows = conn.execute(
                    """
                    WITH k AS (SELECT unnest(?::VARCHAR[]) AS r, unnest(?::VARCHAR[]) AS s, unnest(?::VARCHAR[]) AS sp)
                    SELECT h.rule_id, h.siem_id, h.space, h.actor_name, h.detail, h.created_at
                    FROM rule_lifecycle_history h
                    JOIN k ON h.rule_id = k.r AND h.siem_id = k.s AND h.space = k.sp
                    WHERE h.action = 'edited' AND h.created_at >= ?
                    ORDER BY h.created_at DESC
                    """,
                    [[k[0] for k in keys], [k[1] for k in keys], [k[2] for k in keys], since],
                ).fetchall()
            except Exception:
                return {}
            out: Dict[Tuple[str, str, str], list] = {}
            for rule_id, siem_id, space, actor_name, detail, created_at in rows:
                out.setdefault((rule_id, siem_id, space), []).append((actor_name, detail, created_at))
            return out

        def _is_recent_local_edit_echo(
            history: list,
            field_diffs: List[Dict[str, str]],
            sync_ts: Optional[datetime],
        ) -> bool:
            """Whether the sync's changes are a TIDE edit coming back: ``history`` is the rule's
            ``_recent_edits``."""
            if not field_diffs:
                return False

            event_ts = sync_ts or datetime.now()
            window_start = event_ts - timedelta(minutes=10)
            signature = _field_diff_signature(field_diffs)
            if not signature:
                return False
            sync_map = _field_diff_map(field_diffs)
            rows = [h for h in history if isinstance(h[2], datetime) and h[2] >= window_start][:20]

            for actor_name, detail_raw, _created_at in rows:
                actor_norm = str(actor_name or '').strip().lower()
                if actor_norm == 'elastic':
                    continue

                # Both in local time: event_ts is Kibana's updated_at moved to it (utc_to_local).
                if isinstance(_created_at, datetime) and abs((event_ts - _created_at).total_seconds()) <= 120:
                    return True

                detail_obj = _parse_raw(detail_raw)
                if str(detail_obj.get('source') or '').strip().lower() == 'elastic_sync':
                    continue

                local_signature = _field_diff_signature(detail_obj.get('field_diffs') or [])
                if local_signature and local_signature == signature:
                    return True

                # Local edits may include additional fields (for example,
                # normalized MITRE payload fields) while sync emits only the
                # subset that changed in Elastic. Treat subset matches as echoes.
                local_map = _field_diff_map(detail_obj.get('field_diffs') or [])
                if sync_map and local_map:
                    if all(local_map.get(field_name) == values for field_name, values in sync_map.items()):
                        return True

            return False

        _mark("prep")
        with self.get_connection() as conn:
            # Before the transaction: its columns and the facts of rules stored before them are a write of
            # their own, and one that fails (it tries again at the next start) must not take the save with it.
            self._ensure_rule_key_columns(conn)
            try:
                conn.execute("BEGIN TRANSACTION")

                existing_by_key: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
                # The stored rows of the incoming rules, by their rule id or by the portable rule id they
                # share: only the few values that say whether a rule changed, never its JSON. A one-rule
                # save reads one or two rows, not every rule in its destination.
                scope_where = " OR ".join(["(siem_id = ? AND space = ?)"] * len(synced_scopes))
                scope_params: List[Any] = []
                for siem_id_v, space_v in synced_scopes:
                    scope_params.extend([siem_id_v, space_v])
                incoming_ids = sorted({str(r) for r in df_final['rule_id'] if r is not None})
                listed = ('name', 'severity', 'author', 'enabled')      # what a list of rules shows of each
                held: Dict[Tuple[str, str, str], Dict[str, Any]] = {
                    (r[0], r[1], r[2]): {"portable": r[3], "hash": r[4], "version": r[5], "mitre": r[6],
                                         **dict(zip(listed, r[7:]))}
                    for r in conn.execute(
                        f"SELECT rule_id, siem_id, space, COALESCE(NULLIF(kibana_rule_id, ''), rule_id), "
                        f"rule_content_hash, rule_facts_version, mitre_ids, {', '.join(listed)} "
                        f"FROM detection_rules WHERE ({scope_where}) "
                        f"AND (list_contains(?::VARCHAR[], rule_id) "
                        f"OR list_contains(?::VARCHAR[], COALESCE(NULLIF(kibana_rule_id, ''), rule_id)))",
                        scope_params + [incoming_ids, incoming_ids],
                    ).fetchall()}

                if client_id:
                    # Prevent duplicate rows accumulating (see "DUPLICATE RULE ROWS" above): if an
                    # existing row in this write's scope shares an incoming row's PORTABLE rule id
                    # (the field Elastic itself enforces uniqueness on) under a DIFFERENT stored
                    # rule_id, that old row is provably stale — this fetch just confirmed the
                    # current saved-object id for that rule, so the one we already had cannot still
                    # be it. Fold it in now rather than leave a second row behind.
                    incoming_portable: Dict[Tuple[str, str, str], str] = {}
                    for r_id, r_siem, r_space, r_portable in zip(df_final['rule_id'], df_final['siem_id'],
                                                               df_final['space'], df_final['kibana_rule_id']):
                        incoming_portable[(str(r_portable or r_id), r_siem, r_space or 'default')] = r_id
                    for (old_rule_id, old_siem_id, old_space), old_row in list(held.items()):
                        portable = str(old_row["portable"] or old_rule_id)
                        fresh_rule_id = incoming_portable.get((portable, old_siem_id, old_space))
                        if not fresh_rule_id or fresh_rule_id == old_rule_id:
                            continue
                        conn.execute(
                            "UPDATE step_detections SET rule_ref = ? WHERE rule_ref = ? AND siem_id = ? "
                            "AND COALESCE(space, 'default') = ?",
                            [fresh_rule_id, old_rule_id, old_siem_id, old_space or "default"],
                        )
                        conn.execute("DELETE FROM checkedRule WHERE rule_id = ?", [old_rule_id])
                        conn.execute(
                            "DELETE FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                            [old_rule_id, old_siem_id, old_space],
                        )
                        logger.info(
                            "save_audit_results: folded stale duplicate of rule %s, rule_id=%s, into %s "
                            "(siem_id=%s space=%s, shared rule_id %s) — the old saved-object id no "
                            "longer exists in Kibana as of this sync.",
                            rule_label(old_row.get("name"), portable), old_rule_id, fresh_rule_id, siem_label(old_siem_id),
                            old_space, portable,
                        )
                        del held[(old_rule_id, old_siem_id, old_space)]

                # Which rules to write in full: new ones, and those whose JSON as it would be stored, facts
                # version, MITRE techniques or listed values differ from the row TIDE holds (the listed values
                # come from the JSON, so they differ only with it; held to it all the same, so the history
                # never misses a change). The rest are as they were.
                def _techniques(value: Any) -> List[str]:
                    return sorted(str(v) for v in (value if isinstance(value, (list, tuple)) else []) if v)

                rewrite: List[bool] = []
                for r_id, r_siem, r_space, r_hash, r_mitre, *r_listed in zip(
                        df_final['rule_id'], df_final['siem_id'], df_final['space'], df_final['rule_content_hash'],
                        df_final['mitre_ids'], *(df_final[c] for c in listed)):
                    old = held.get((r_id, r_siem, r_space))
                    rewrite.append(old is None or old["version"] != rule_facts.FACTS_VERSION or old["hash"] != r_hash
                                   or _techniques(old["mitre"]) != _techniques(r_mitre)
                                   or any(_norm_compare(old[c]) != _norm_compare(v) for c, v in zip(listed, r_listed)))
                df_final['sync_rewrite'] = rewrite
                rewritten = [(r_id, r_siem, r_space) for r_id, r_siem, r_space, again
                             in zip(df_final['rule_id'], df_final['siem_id'], df_final['space'], rewrite) if again]
                if changed is not None:
                    changed.extend(rewritten)

                # The stored rows of the changed rules, as they were, for the history of what changed in each.
                before = [k for k in rewritten if k in held] if client_id else []
                if before:
                    for row in conn.execute(
                            f"SELECT {', '.join('d.' + c for c in target_cols)} FROM detection_rules d JOIN "
                            "(SELECT unnest(?::VARCHAR[]) AS r, unnest(?::VARCHAR[]) AS s, unnest(?::VARCHAR[]) AS sp) k "
                            "ON d.rule_id = k.r AND d.siem_id = k.s AND d.space = k.sp",
                            [[k[0] for k in before], [k[1] for k in before], [k[2] for k in before]]).fetchall():
                        item = dict(zip(target_cols, row))
                        existing_by_key[(item.get("rule_id"), item.get("siem_id"), item.get("space"))] = item

                # Replace the changed rows: delete them and insert the fresh ones. An
                # ON CONFLICT DO UPDATE rewriting every rule's JSON in place took ~20 s for 2,500
                # rules on a compact file, this ~0.3 s. A rule already stored keeps its client_id
                # and source_rule_id (the sync never sets them) and is no longer deprecated.
                conn.register('rules_source', df_final)
                col_list = ', '.join(target_cols + ['kibana_rule_id', 'rule_language', 'rule_type', 'rule_updated_at']
                                     + list(rule_facts.NAMES))
                same_rule = "d.rule_id = s.rule_id AND d.siem_id = s.siem_id AND d.space = s.space"
                if rewritten:
                    conn.execute(f"""
                        CREATE OR REPLACE TEMP TABLE sync_rules AS
                        SELECT s.* REPLACE (
                                   CASE WHEN d.rule_id IS NULL THEN s.source_rule_id ELSE d.source_rule_id END AS source_rule_id,
                                   CASE WHEN d.rule_id IS NULL THEN s.deprecated ELSE false END AS deprecated),
                               d.client_id
                        FROM rules_source s
                        LEFT JOIN detection_rules d ON {same_rule}
                        WHERE s.sync_rewrite
                    """)
                    conn.execute(f"DELETE FROM detection_rules d USING sync_rules s WHERE {same_rule}")
                    conn.execute(f"INSERT INTO detection_rules ({col_list}, client_id) "
                                 f"SELECT {col_list}, client_id FROM sync_rules")
                    conn.execute("DROP TABLE sync_rules")
                # The rules that are as they were keep their JSON and facts: only what changes without the
                # rule is written. Plain columns cost next to nothing to update; the three long ones only
                # where they differ. Never mitre_ids here: updating a list column rewrites the whole row,
                # its JSON with it (a rule whose techniques differ was written in full above).
                if len(rewritten) < len(df_final):
                    score_names = [c for c in target_cols if c == 'score' or c.endswith('_score') or c.startswith('score_')]
                    plain = (*score_names, 'last_updated', 'rule_search_time')
                    conn.execute(f"UPDATE detection_rules d SET {', '.join(f'{c} = s.{c}' for c in plain)}, "
                                 f"deprecated = false FROM rules_source s WHERE {same_rule} AND NOT s.sync_rewrite")
                    longer = ('score_detail', 'rule_field_results', 'rule_last_run')
                    conn.execute(f"UPDATE detection_rules d SET {', '.join(f'{c} = s.{c}' for c in longer)} "
                                 f"FROM rules_source s WHERE {same_rule} AND NOT s.sync_rewrite AND ("
                                 + " OR ".join(f"d.{c} IS DISTINCT FROM s.{c}" for c in longer) + ")")
                conn.unregister('rules_source')

                conn.execute("COMMIT")
                _mark("upsert")

                count = len(df_final)
                logger.info(
                    f"Synced {count} detection rules to database: {len(rewritten)} new or changed, "
                    f"{count - len(rewritten)} as they were (scopes: {synced_scopes})"
                )

                if client_id and existing_by_key:
                    changed_rows = []
                    for new_row in df_final[df_final['sync_rewrite']].to_dict(orient='records'):
                        key = (
                            new_row.get('rule_id'),
                            new_row.get('siem_id'),
                            new_row.get('space') or 'default',
                        )
                        old_row = existing_by_key.get(key)
                        if not old_row:
                            continue

                        field_diffs = _build_sync_field_diffs(old_row, new_row)
                        if not field_diffs:
                            continue

                        raw_data = _parse_raw(new_row.get('raw_data'))
                        sync_utc = kibana_utc(raw_data.get('updated_at'))
                        changed_rows.append((key, field_diffs, sync_utc, utc_to_local(sync_utc),
                                             raw_data.get('type') == 'wazuh'))

                    since = min(((ts or datetime.now()) for _, _, _, ts, _ in changed_rows), default=datetime.now())
                    history = _recent_edits(conn, [c[0] for c in changed_rows], since - timedelta(minutes=10)) if changed_rows else {}
                    for key, field_diffs, sync_utc, sync_ts, from_wazuh in changed_rows:
                        if _is_recent_local_edit_echo(history.get(key, []), field_diffs, sync_ts):
                            continue

                        pending_sync_edit_events.append(
                            {
                                'rule_id': key[0],
                                'siem_id': key[1],
                                'space': key[2],
                                'client_id': client_id,
                                'created_at': sync_ts,
                                'actor': 'Wazuh' if from_wazuh else 'elastic',
                                'detail': {
                                    'source': 'wazuh_sync' if from_wazuh else 'elastic_sync',
                                    'message': ('Changed in Wazuh, seen at a sync.' if from_wazuh
                                                else 'Rule metadata changed during Elastic sync.'),
                                    'changed_fields': ', '.join(diff.get('field') for diff in field_diffs),
                                    'field_diffs': field_diffs,
                                    'elastic_timestamp': sync_utc.isoformat() if sync_utc else '',
                                },
                            }
                        )

                _mark("diff")
                score_cols = [
                    'rule_id', 'siem_id', 'space', 'score', 'quality_score',
                    'meta_score', 'score_mapping', 'score_field_type',
                    'score_search_time', 'score_language', 'score_note',
                    'score_override', 'score_tactics', 'score_techniques',
                    'score_author', 'score_highlights', 'scoring_version',
                ]
                snapshot_df = df_final[[col for col in score_cols if col in df_final.columns]].copy()
                if client_id:
                    try:
                        self.record_rule_score_snapshots_bulk(
                            client_id,
                            snapshot_df.to_dict(orient='records'),
                            conn,
                        )
                    except Exception:
                        logger.exception('Failed to record score snapshots for client %s', client_label(client_id))
                
            except Exception as e:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                logger.error(f"Failed to save rules: {e}")
                raise
        
        _mark("snapshots")
        # Checkpoint outside transaction context to avoid concurrency issues. DuckDB refuses it while another
        # connection's query is still running beside the rows just updated; that isn't a failure: the rules
        # are saved, and DuckDB checkpoints at a later commit. Said in the log, not raised as an error.
        try:
            if checkpoint:
                with self.get_connection() as conn:
                    try:
                        conn.execute("CHECKPOINT")
                    except duckdb.TransactionException as exc:
                        logger.info("The checkpoint after saving rules is put off (another query was running): %s",
                                    str(exc).splitlines()[0])
        except Exception:
            pass  # Auto-checkpoint will handle it

        _mark("checkpoint")
        if pending_sync_edit_events:
            try:
                with self.get_connection() as conn:
                    self._ensure_rule_lifecycle_history_table(conn)
                    self._insert_history_rows(conn, [
                        [str(uuid.uuid4()), e['rule_id'], e['siem_id'], e['space'], e['client_id'], 'edited',
                         None, e.get('actor') or 'elastic', json.dumps(e['detail']), e.get('created_at') or datetime.now()]
                        for e in pending_sync_edit_events])
            except Exception:
                logger.exception('Failed to record the edits Elastic sync found for client %s', client_label(client_id))

        _mark("events")
        logger.info("[perf] save_audit_results stages: " + " ".join(_stages))
        return count

    def delete_rules_for_spaces(self, spaces: List[str],
                                siem_id: Optional[str] = None) -> int:
        """
        Delete all rules belonging to the given spaces (subtractive sync).
        Used to remove ghost rules when a space returns 0 rules from Elastic.

        Since 4.0.13, when ``siem_id`` is supplied the delete is scoped to that
        SIEM only — critical when two SIEMs share a space name and only one
        of them came back empty. When ``siem_id`` is None the call falls back
        to the legacy (space-only) behaviour and logs a WARN, because a
        space-only delete can wipe a healthy SIEM's rules.
        """
        if not spaces:
            return 0
        
        total_deleted = 0
        with self.get_connection() as conn:
            try:
                if siem_id is None:
                    logger.warning(
                        "delete_rules_for_spaces called without siem_id for spaces=%s — "
                        "this can remove rules from unrelated SIEMs that share a space "
                        "name. Update caller to pass siem_id.",
                        spaces,
                    )
                    for space in spaces:
                        before = conn.execute(
                            "SELECT COUNT(*) FROM detection_rules WHERE space = ?",
                            [space],
                        ).fetchone()[0]
                        if before > 0:
                            self.record_rule_removals(conn, "space = ?", [space], _NO_RULES_LEFT)
                            conn.execute(
                                "DELETE FROM detection_rules WHERE space = ?",
                                [space],
                            )
                            logger.info(
                                f"Subtractive sync: deleted {before} ghost rules "
                                f"from space '{space}' (no siem scope)"
                            )
                            total_deleted += before
                else:
                    for space in spaces:
                        before = conn.execute(
                            "SELECT COUNT(*) FROM detection_rules "
                            "WHERE space = ? AND siem_id = ?",
                            [space, siem_id],
                        ).fetchone()[0]
                        if before > 0:
                            self.record_rule_removals(conn, "space = ? AND siem_id = ?", [space, siem_id],
                                                      _NO_RULES_LEFT)
                            conn.execute(
                                "DELETE FROM detection_rules "
                                "WHERE space = ? AND siem_id = ?",
                                [space, siem_id],
                            )
                            logger.info(
                                f"Subtractive sync: deleted {before} ghost rules "
                                f"from SIEM {siem_label(siem_id)} space '{space}'"
                            )
                            total_deleted += before
                conn.execute("CHECKPOINT")
            except Exception as e:
                logger.error(f"Failed to delete ghost rules: {e}")
        
        return total_deleted

    def deprecate_rules_for_scope(
        self,
        siem_id: str,
        space: str,
        keep_rule_ids: Optional[set] = None,
    ) -> int:
        """Mark rules missing from a completed Elastic scope as deprecated."""
        if not siem_id or not space:
            return 0
        with self.get_connection() as conn:
            params: List[Any] = [siem_id, space]
            query = (
                "UPDATE detection_rules SET deprecated = true "
                "WHERE siem_id = ? AND space = ?"
            )
            if keep_rule_ids:
                placeholders = ",".join(["?"] * len(keep_rule_ids))
                query += f" AND rule_id NOT IN ({placeholders})"
                params.extend(keep_rule_ids)
            before = conn.execute(
                query.replace("UPDATE detection_rules SET deprecated = true", "SELECT COUNT(*) FROM detection_rules"),
                params,
            ).fetchone()[0]
            if before:
                conn.execute(query, params)
                logger.info(
                    "Marked %d missing rule(s) deprecated for SIEM %s space '%s'",
                    before, siem_label(siem_id), space,
                )
            return before


    def reconcile_rules_for_siem_space(
        self,
        siem_id: str,
        space: str,
        keep_rule_ids: set,
    ) -> int:
        """Deprecate every rule missing from a clean ``(siem_id, space)`` fetch.

        Used as the second half of mirror-Kibana sync: after a *complete*
        per-space fetch, any DB row in that (siem, space) that did not appear
        in the fetched set is retained for baseline traceability and marked
        deprecated.

        The caller MUST only invoke this for spaces with a clean fetch.
        """
        if not siem_id or not space:
            return 0
        with self.get_connection() as conn:
            try:
                params: List[Any] = [siem_id, space]
                query = (
                    "UPDATE detection_rules SET deprecated = true "
                    "WHERE siem_id = ? AND space = ?"
                )
                if keep_rule_ids:
                    placeholders = ",".join(["?"] * len(keep_rule_ids))
                    query += f" AND rule_id NOT IN ({placeholders})"
                    params.extend(keep_rule_ids)
                missing = conn.execute(
                    query.replace(
                        "UPDATE detection_rules SET deprecated = true",
                        "SELECT COUNT(*) FROM detection_rules",
                    ),
                    params,
                ).fetchone()[0]
                if missing:
                    conn.execute(query, params)
                    logger.info(
                        "Mirror sync: marked %d missing rule(s) deprecated from "
                        "SIEM %s space '%s'",
                        missing, siem_label(siem_id), space,
                    )
                return missing
            except Exception as e:
                logger.error(
                    f"reconcile_rules_for_siem_space failed for "
                    f"SIEM {siem_label(siem_id)} space '{space}': {e}"
                )
                return 0


    # ── External API Key management ──────────────────────────────────────

    def create_api_key(self, label: str, created_by_user_id: Optional[str] = None) -> str:
        """Generate a new API key, store its SHA-256 hash, return the raw key."""
        import secrets, hashlib
        raw_key = secrets.token_urlsafe(32)
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        # API keys belong to users and live in the shared DB, where validation reads them (#57).
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO api_keys (key_hash, label, created_by_user_id) VALUES (?, ?, ?)",
                [key_hash, label, created_by_user_id],
            )
        logger.info(f"API key created: {label}")
        return raw_key

    def list_api_keys(self, created_by_user_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return API key metadata. Non-admin views should pass created_by_user_id."""
        with self.get_shared_connection() as conn:
            if created_by_user_id:
                rows = conn.execute(
                    "SELECT key_hash, label, created_at, last_used_at, created_by_user_id "
                    "FROM api_keys WHERE created_by_user_id = ? ORDER BY created_at DESC",
                    [created_by_user_id],
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT key_hash, label, created_at, last_used_at, created_by_user_id "
                    "FROM api_keys ORDER BY created_at DESC"
                ).fetchall()
        return [
            {
                "key_hash": r[0],
                "label": r[1],
                "created_at": r[2],
                "last_used_at": r[3],
                "created_by_user_id": r[4],
            }
            for r in rows
        ]

    def get_api_key(self, key_hash: str) -> Optional[Dict[str, Any]]:
        """Return API key metadata by hash."""
        with self.get_shared_connection() as conn:
            row = conn.execute(
                "SELECT key_hash, label, created_at, last_used_at, created_by_user_id "
                "FROM api_keys WHERE key_hash = ?",
                [key_hash],
            ).fetchone()
        if not row:
            return None
        return {
            "key_hash": row[0],
            "label": row[1],
            "created_at": row[2],
            "last_used_at": row[3],
            "created_by_user_id": row[4],
        }

    def validate_api_key(self, raw_key: str) -> Optional[str]:
        """Validate an API key. Returns the key_hash if valid, else None."""
        import hashlib
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        with self.get_shared_connection() as conn:
            row = conn.execute(
                "SELECT key_hash FROM api_keys WHERE key_hash = ?", [key_hash]
            ).fetchone()
            if row:
                # last_used_at is best-effort metadata. Under concurrent external-API
                # traffic DuckDB raises 'Constraint Error: Conflict on update' on the
                # shared connection — swallowing it keeps the request succeeding.
                try:
                    conn.execute(
                        "UPDATE api_keys SET last_used_at = now() WHERE key_hash = ?",
                        [key_hash],
                    )
                except Exception as exc:
                    logger.debug(f"validate_api_key: last_used_at update skipped ({exc})")
                return row[0]  # key_hash (truthy when valid)
        return None

    def validate_api_key_full(self, raw_key: str) -> Optional[Dict[str, Any]]:
        """Validate an API key and return the owner's accessible clients.

        Returns dict with 'user_id' and 'client_ids' (list of client_ids the
        owning user can access via user_clients), or None if the key is invalid.
        """
        import hashlib
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        with self.get_shared_connection() as conn:
            # The key works only while its owner exists and is active: deactivating a user (or
            # deleting them) stops their keys too (#30).
            row = conn.execute(
                "SELECT k.key_hash, k.created_by_user_id FROM api_keys k "
                "JOIN users u ON u.id = k.created_by_user_id "
                "WHERE k.key_hash = ? AND COALESCE(u.is_active, true)",
                [key_hash],
            ).fetchone()
            if not row:
                return None
            try:
                conn.execute(
                    "UPDATE api_keys SET last_used_at = now() WHERE key_hash = ?",
                    [key_hash],
                )
            except Exception as exc:
                logger.debug(f"validate_api_key_full: last_used_at update skipped ({exc})")
            user_id = row[1]
            if not user_id:
                return None  # legacy key with no owner — cannot resolve tenants
            # Resolve user's assigned clients
            client_rows = conn.execute(
                "SELECT uc.client_id, c.name, c.slug "
                "FROM user_clients uc JOIN clients c ON c.id = uc.client_id "
                "WHERE uc.user_id = ?",
                [user_id],
            ).fetchall()
            return {
                "user_id": user_id,
                "client_ids": [r[0] for r in client_rows],
                "clients": [
                    {"id": r[0], "name": r[1], "slug": r[2]}
                    for r in client_rows
                ],
            }

    def delete_api_key(self, key_hash: str) -> bool:
        """Revoke an API key by full hash."""
        with self.get_shared_connection() as conn:
            deleted = conn.execute(
                "DELETE FROM api_keys WHERE key_hash = ? RETURNING key_hash",
                [key_hash],
            ).fetchone()
        return deleted is not None

    # --- CLIENT / TENANT MANAGEMENT ---

    def _get_default_client_id(self, conn) -> str:
        """Get the default client id (used internally within open connection)."""
        row = conn.execute("SELECT id FROM clients WHERE is_default = true LIMIT 1").fetchone()
        return row[0] if row else None

    def get_default_client_id(self) -> Optional[str]:
        """Get the default (Primary) client id."""
        with self.get_shared_connection() as conn:
            return self._get_default_client_id(conn)

    def list_clients(self) -> List[Dict]:
        """List all clients."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT id, name, slug, description, is_default, db_filename, "
                "rule_validation_amber_weeks, rule_validation_expired_weeks, "
                "rule_validation_mode, "
                "rule_validation_low_amber_weeks, rule_validation_low_expired_weeks, "
                "rule_validation_medium_amber_weeks, rule_validation_medium_expired_weeks, "
                "rule_validation_high_amber_weeks, rule_validation_high_expired_weeks, "
                "rule_validation_critical_amber_weeks, rule_validation_critical_expired_weeks, "
                "delete_source_after_promotion, "
                "created_at, updated_at "
                "FROM clients ORDER BY is_default DESC, name"
            ).fetchall()
            cols = ["id", "name", "slug", "description", "is_default", "db_filename",
                    "rule_validation_amber_weeks", "rule_validation_expired_weeks",
                    "rule_validation_mode",
                    "rule_validation_low_amber_weeks", "rule_validation_low_expired_weeks",
                    "rule_validation_medium_amber_weeks", "rule_validation_medium_expired_weeks",
                    "rule_validation_high_amber_weeks", "rule_validation_high_expired_weeks",
                    "rule_validation_critical_amber_weeks", "rule_validation_critical_expired_weeks",
                    "delete_source_after_promotion",
                    "created_at", "updated_at"]
            return [dict(zip(cols, r)) for r in rows]

    def get_client(self, client_id: str) -> Optional[Dict]:
        """Get a single client by id."""
        with self.get_shared_connection() as conn:
            row = conn.execute(
                "SELECT id, name, slug, description, is_default, db_filename, "
                "rule_validation_amber_weeks, rule_validation_expired_weeks, "
                "rule_validation_mode, "
                "rule_validation_low_amber_weeks, rule_validation_low_expired_weeks, "
                "rule_validation_medium_amber_weeks, rule_validation_medium_expired_weeks, "
                "rule_validation_high_amber_weeks, rule_validation_high_expired_weeks, "
                "rule_validation_critical_amber_weeks, rule_validation_critical_expired_weeks, "
                "delete_source_after_promotion, data_window_hours, noisy_per_day, noisy_share_pct, silent_enabled_days, silent_days, "
                "upstream_pending_days, validation_stale, exceptions_many, elastic_blocks, alerts_unreviewed, outcome_days, outcome_min, fp_share_pct, bad_data_share_pct, expected_share_pct, duplicate_share_pct, outcome_mapping, "
                "created_at, updated_at "
                "FROM clients WHERE id = ?", [client_id]
            ).fetchone()
            if not row:
                return None
            return dict(zip(
                ["id", "name", "slug", "description", "is_default", "db_filename",
                 "rule_validation_amber_weeks", "rule_validation_expired_weeks",
                 "rule_validation_mode",
                 "rule_validation_low_amber_weeks", "rule_validation_low_expired_weeks",
                 "rule_validation_medium_amber_weeks", "rule_validation_medium_expired_weeks",
                 "rule_validation_high_amber_weeks", "rule_validation_high_expired_weeks",
                 "rule_validation_critical_amber_weeks", "rule_validation_critical_expired_weeks",
                 "delete_source_after_promotion", "data_window_hours", "noisy_per_day", "noisy_share_pct",
                 "silent_enabled_days", "silent_days",
                 "upstream_pending_days", "validation_stale", "exceptions_many", "elastic_blocks", "alerts_unreviewed", "outcome_days", "outcome_min", "fp_share_pct",
                 "bad_data_share_pct", "expected_share_pct", "duplicate_share_pct", "outcome_mapping",
                 "created_at", "updated_at"], row
            ))

    def create_client(self, name: str, slug: str, description: str = None) -> Dict:
        """Create a new client. Returns the full client dict."""
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO clients (name, slug, description) VALUES (?, ?, ?)",
                [name, slug, description],
            )
            row = conn.execute(
                "SELECT id, name, slug, description, is_default, created_at, updated_at "
                "FROM clients WHERE slug = ?", [slug]
            ).fetchone()
            new_client = dict(zip(
                ["id", "name", "slug", "description", "is_default", "created_at", "updated_at"], row
            ))
            # Its Role Templates start as the install-wide defaults (Settings → Management → Role defaults).
            try:
                self.seed_role_access(conn, new_client["id"])
            except Exception as exc:  # pragma: no cover - best effort
                logger.warning(f"Could not seed role templates for client {client_label(new_client)}: {exc}")
            return new_client

    def update_client(self, client_id: str, **fields) -> Optional[Dict]:
        """Update a client. Allowed fields: name, description,
        rule_validation_amber_weeks, rule_validation_expired_weeks,
        rule_validation_mode and per-severity validation thresholds, and
        data_window_hours (how often Rule Monitoring expects new data).

        Pass an empty string / ``None`` for either threshold to clear
        the per-tenant override and fall back to the global default."""
        allowed = {
            "name", "description",
            "rule_validation_mode",
            "delete_source_after_promotion",
            "data_window_hours", "noisy_per_day", "noisy_share_pct", "silent_enabled_days", "silent_days",
            "upstream_pending_days", "validation_stale", "exceptions_many", "elastic_blocks", "alerts_unreviewed",
            "outcome_days", "outcome_min", "fp_share_pct", "bad_data_share_pct", "expected_share_pct", "duplicate_share_pct",
            "outcome_mapping",
            "rule_validation_amber_weeks",
            "rule_validation_expired_weeks",
            "rule_validation_low_amber_weeks",
            "rule_validation_low_expired_weeks",
            "rule_validation_medium_amber_weeks",
            "rule_validation_medium_expired_weeks",
            "rule_validation_high_amber_weeks",
            "rule_validation_high_expired_weeks",
            "rule_validation_critical_amber_weeks",
            "rule_validation_critical_expired_weeks",
        }
        updates: dict = {}
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k == "rule_validation_mode":
                mode = str(v or "master").strip().lower()
                updates[k] = "criticality" if mode == "criticality" else "master"
                continue
            if k.startswith("rule_validation_") or k in ("data_window_hours", "noisy_per_day", "noisy_share_pct",
                                                         "silent_enabled_days", "silent_days"):
                # Empty string → NULL (clear override). Otherwise coerce
                # to int and reject non-positive values.
                if v in (None, "", "null"):
                    updates[k] = None
                    continue
                try:
                    iv = int(v)
                except (TypeError, ValueError):
                    continue
                updates[k] = iv if iv > 0 else None
            else:
                if v is None:
                    continue
                updates[k] = v
        if not updates:
            return self.get_client(client_id)
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [client_id]
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE clients SET {set_clause}, updated_at = now() WHERE id = ?", values
            )
        return self.get_client(client_id)

    def get_client_validation_thresholds(
        self, client_id: Optional[str], severity: Optional[str] = None
    ) -> Tuple[int, int]:
        """Resolve the (amber_weeks, expired_weeks) thresholds for a tenant.

        In ``master`` mode, the legacy ``rule_validation_amber_weeks`` /
        ``rule_validation_expired_weeks`` pair is used. In
        ``criticality`` mode, severity-specific overrides are used when
        available; missing values fall back to the master pair and then
        to the global defaults.
        """
        amber = int(self.settings.rule_validation_amber_weeks)
        expired = int(self.settings.rule_validation_expired_weeks)
        if not client_id:
            return amber, expired
        try:
            row = self.get_client(client_id)
        except Exception:
            return amber, expired
        if not row:
            return amber, expired
        mode = str(row.get("rule_validation_mode") or "master").strip().lower()
        a = row.get("rule_validation_amber_weeks")
        e = row.get("rule_validation_expired_weeks")
        severity_key = (severity or "").strip().lower()
        severity_cols = {
            "low": ("rule_validation_low_amber_weeks", "rule_validation_low_expired_weeks"),
            "medium": ("rule_validation_medium_amber_weeks", "rule_validation_medium_expired_weeks"),
            "high": ("rule_validation_high_amber_weeks", "rule_validation_high_expired_weeks"),
            "critical": ("rule_validation_critical_amber_weeks", "rule_validation_critical_expired_weeks"),
        }
        if mode == "criticality" and severity_key in severity_cols:
            sa, se = severity_cols[severity_key]
            # ``row.get(col, a)`` would return a stored NULL, dropping the master value; only a real
            # per-severity value replaces it.
            if row.get(sa) is not None:
                a = row.get(sa)
            if row.get(se) is not None:
                e = row.get(se)
        if a is not None:
            try:
                amber = int(a)
            except (TypeError, ValueError):
                pass
        if e is not None:
            try:
                expired = int(e)
            except (TypeError, ValueError):
                pass
        return amber, expired

    # Every shared table with rows about one client (a client_id column). Deleting a client deletes
    # them all (#64); test/cicd_client_delete.py fails when a table with a client_id column is missing.
    CLIENT_TABLES = ("user_clients", "user_roles", "role_access", "role_access_upgrade", "role_permissions_legacy",
                     "keycloak_mapping_clients",
                     "client_siem_map", "client_siem_configs",
                     "client_gitlab_projects", "client_gitlab_map", "client_scoring_weights", "app_settings",
                     "api_keys", "sync_history", "diagnostic_runs", "rule_lifecycle_history",
                     "sigma_asset_assignments", "cti_connector_clients", "threat_actors")

    def delete_client(self, client_id: str) -> Optional[Dict[str, int]]:
        """Delete a client and every shared row about it (``CLIENT_TABLES``), in one transaction.
        Returns how many rows went from each table, or None when there is no such client. Cannot
        delete the default client. Its database files are client_deletion's to delete."""
        with self.get_shared_connection() as conn:
            is_default = conn.execute("SELECT is_default FROM clients WHERE id = ?", [client_id]).fetchone()
            if not is_default:
                return None
            if is_default[0]:
                raise ValueError("Cannot delete the default client")
            present = {r[0] for r in conn.execute("SELECT table_name FROM duckdb_tables()").fetchall()}
            gone: Dict[str, int] = {}
            conn.execute("BEGIN TRANSACTION")
            try:
                for table in self.CLIENT_TABLES:
                    if table in present:
                        gone[table] = len(conn.execute(
                            f"DELETE FROM {table} WHERE client_id = ? RETURNING 1", [client_id]).fetchall())  # nosec B608 # table names are this class's own constant
                gone["clients"] = len(conn.execute(
                    "DELETE FROM clients WHERE id = ? AND is_default = false RETURNING 1", [client_id]).fetchall())
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return gone

    def get_user_clients(self, user_id: str) -> List[Dict]:
        """Get all clients assigned to a user."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT c.id, c.name, c.slug, c.is_default AS client_default, "
                "uc.is_default AS user_default "
                "FROM clients c JOIN user_clients uc ON c.id = uc.client_id "
                "WHERE uc.user_id = ? ORDER BY uc.is_default DESC, c.name",
                [user_id],
            ).fetchall()
            return [
                {"id": r[0], "name": r[1], "slug": r[2],
                 "client_default": r[3], "user_default": r[4]}
                for r in rows
            ]

    def get_user_client_ids(self, user_id: str) -> List[str]:
        """Get list of client IDs a user is assigned to."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT client_id FROM user_clients WHERE user_id = ?", [user_id]
            ).fetchall()
            return [r[0] for r in rows]

    def landing_client_id(self, user_id: str, any_client: bool = False) -> Optional[str]:
        """The client a sign-in opens: the person's default client when they hold a role on it, else
        the first of their clients (by name) they do hold one on. With no role anywhere, or
        ``any_client`` (a super admin, who needs none), their default client, else their first."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT uc.client_id, uc.is_default, EXISTS (SELECT 1 FROM user_roles ur "
                "WHERE ur.user_id = uc.user_id AND ur.client_id = uc.client_id) "
                "FROM user_clients uc JOIN clients c ON c.id = uc.client_id "
                "WHERE uc.user_id = ? ORDER BY c.name",
                [user_id],
            ).fetchall()
        usable = [r for r in rows if any_client or r[2]] or rows
        return next((r[0] for r in usable if r[1]), usable[0][0] if usable else None)

    def assign_user_to_client(self, user_id: str, client_id: str, is_default: bool = False):
        """Assign a user to a client."""
        with self.get_shared_connection() as conn:
            if is_default:
                conn.execute(
                    "UPDATE user_clients SET is_default = false WHERE user_id = ?",
                    [user_id],
                )
            conn.execute(
                "INSERT INTO user_clients (user_id, client_id, is_default) "
                "VALUES (?, ?, ?) ON CONFLICT (user_id, client_id) DO UPDATE SET is_default = EXCLUDED.is_default",
                [user_id, client_id, is_default],
            )

    def remove_user_from_client(self, user_id: str, client_id: str):
        """Remove a user from a client, with their roles there: adding them back later starts
        them with no roles rather than restoring what they had."""
        with self.get_shared_connection() as conn:
            conn.execute(
                "DELETE FROM user_clients WHERE user_id = ? AND client_id = ?",
                [user_id, client_id],
            )
            conn.execute(
                "DELETE FROM user_roles WHERE user_id = ? AND client_id = ?",
                [user_id, client_id],
            )

    def get_client_users(self, client_id: str) -> List[Dict]:
        """Get all users assigned to a client."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT u.id, u.username, u.email, u.full_name, uc.is_default, u.auth_provider "
                "FROM users u JOIN user_clients uc ON u.id = uc.user_id "
                "WHERE uc.client_id = ? ORDER BY u.username",
                [client_id],
            ).fetchall()
            return [
                {"id": r[0], "username": r[1], "email": r[2],
                 "full_name": r[3], "is_default": r[4], "auth_provider": r[5]}
                for r in rows
            ]

    # --- CLIENT SIEM CONFIGS ---

    def list_siem_configs(self, client_id: str) -> List[Dict]:
        """List SIEM configs for a client."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT id, client_id, siem_type, label, base_url, space_list, "
                "extra_config, is_active, created_at, updated_at "
                "FROM client_siem_configs WHERE client_id = ? ORDER BY label",
                [client_id],
            ).fetchall()
            cols = ["id", "client_id", "siem_type", "label", "base_url",
                    "space_list", "extra_config", "is_active", "created_at", "updated_at"]
            return [dict(zip(cols, r)) for r in rows]

    def get_siem_config(self, config_id: str) -> Optional[Dict]:
        """Get a single SIEM config by id."""
        with self.get_shared_connection() as conn:
            row = conn.execute(
                "SELECT id, client_id, siem_type, label, base_url, api_token_enc, "
                "space_list, extra_config, is_active, created_at, updated_at "
                "FROM client_siem_configs WHERE id = ?", [config_id]
            ).fetchone()
            if not row:
                return None
            return reveal_fields(dict(zip(
                ["id", "client_id", "siem_type", "label", "base_url", "api_token_enc",
                 "space_list", "extra_config", "is_active", "created_at", "updated_at"], row
            )), "api_token_enc")

    def create_siem_config(self, client_id: str, siem_type: str, label: str,
                           base_url: str = None, api_token_enc: str = None,
                           space_list: str = None, extra_config: dict = None) -> str:
        """Create a SIEM config for a client. Returns the config id."""
        import json as _json
        extra_json = _json.dumps(extra_config) if extra_config else None
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO client_siem_configs "
                "(client_id, siem_type, label, base_url, api_token_enc, space_list, extra_config) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [client_id, siem_type, label, base_url, seal(api_token_enc), space_list, extra_json],
            )
            row = conn.execute(
                "SELECT id FROM client_siem_configs WHERE client_id = ? AND label = ? "
                "ORDER BY created_at DESC LIMIT 1",
                [client_id, label],
            ).fetchone()
            return row[0]

    def update_siem_config(self, config_id: str, **fields) -> bool:
        """Update a SIEM config."""
        allowed = {"label", "base_url", "api_token_enc", "space_list", "extra_config", "is_active"}
        updates = {k: v for k, v in fields.items() if k in allowed and v is not None}
        if not updates:
            return False
        if "api_token_enc" in updates:
            updates["api_token_enc"] = seal(updates["api_token_enc"])
        if "extra_config" in updates and isinstance(updates["extra_config"], dict):
            import json as _json
            updates["extra_config"] = _json.dumps(updates["extra_config"])
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [config_id]
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE client_siem_configs SET {set_clause}, updated_at = now() WHERE id = ?",
                values,
            )
        return True

    def delete_siem_config(self, config_id: str) -> bool:
        """Delete a SIEM config."""
        with self.get_shared_connection() as conn:
            deleted = conn.execute(
                "DELETE FROM client_siem_configs WHERE id = ? RETURNING id",
                [config_id],
            ).fetchone()
        return deleted is not None

    # Where credentials are stored in the shared DB: (table, id column, credential column) (#59).
    CREDENTIAL_COLUMNS = (
        ("siem_inventory", "id", "api_token_enc"),
        ("client_siem_configs", "id", "api_token_enc"),
        ("opencti_inventory", "id", "token_enc"),
        ("gitlab_inventory", "id", "token_enc"),
        ("client_gitlab_projects", "id", "token_enc"),
        ("keycloak_inventory", "id", "client_secret_enc"),
        ("keycloak_inventory", "id", "pg_client_secret_enc"),
        ("cti_connectors", "id", "config_json"),
    )

    def seal_stored_credentials(self) -> int:
        """Encrypt every credential still stored in plain text (from before encryption, #59).
        Idempotent; returns how many values it encrypted."""
        sealed = 0
        with self.get_shared_connection() as conn:
            tables = {r[0] for r in conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
            ).fetchall()}
            for table, key, col in self.CREDENTIAL_COLUMNS:
                if table not in tables:
                    continue
                rows = conn.execute(
                    f"SELECT {key}, {col} FROM {table} WHERE COALESCE({col}, '') <> '' "
                    f"AND NOT starts_with({col}, ?)", [CREDENTIAL_PREFIX]
                ).fetchall()
                for rid, value in rows:
                    conn.execute(f"UPDATE {table} SET {col} = ? WHERE {key} = ?", [seal(value), rid])
                sealed += len(rows)
            if sealed:
                conn.execute("CHECKPOINT")
        return sealed

    def unreadable_credentials(self) -> int:
        """How many stored credentials this install's key can't decrypt (data/credentials.key lost or
        replaced, T461)."""
        from app.services.credentials import CredentialUnreadable, reveal
        unreadable = 0
        with self.get_shared_connection() as conn:
            tables = {r[0] for r in conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
            ).fetchall()}
            for table, _key, col in self.CREDENTIAL_COLUMNS:
                if table not in tables:
                    continue
                for (value,) in conn.execute(
                        f"SELECT {col} FROM {table} WHERE starts_with({col}, ?)", [CREDENTIAL_PREFIX]).fetchall():
                    try:
                        reveal(value)
                    except CredentialUnreadable:
                        unreadable += 1
        return unreadable

    # --- SIEM INVENTORY (centralized, shared across clients) ---

    def list_siem_inventory(self) -> List[Dict]:
        """List all SIEMs in the centralized inventory."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT id, label, siem_type, elasticsearch_url, kibana_url, "
                "extra_config, is_active, "
                "last_test_status, last_test_at, last_test_message, "
                "log_enabled, log_target_space, log_schedule, log_retention_days, "
                "log_destination_path, tls_verify, "
                "created_at, updated_at "
                "FROM siem_inventory ORDER BY label"
            ).fetchall()
            cols = ["id", "label", "siem_type", "elasticsearch_url", "kibana_url",
                    "extra_config", "is_active",
                    "last_test_status", "last_test_at", "last_test_message",
                    "log_enabled", "log_target_space", "log_schedule", "log_retention_days",
                    "log_destination_path", "tls_verify",
                    "created_at", "updated_at"]
            return [dict(zip(cols, r)) for r in rows]

    def get_siem_inventory_item(self, siem_id: str) -> Optional[Dict]:
        """Get a single SIEM from the inventory."""
        with self.get_shared_connection() as conn:
            row = conn.execute(
                "SELECT id, label, siem_type, elasticsearch_url, kibana_url, "
                "api_token_enc, "
                "extra_config, is_active, tls_verify, created_at, updated_at "
                "FROM siem_inventory WHERE id = ?", [siem_id]
            ).fetchone()
            if not row:
                return None
            return reveal_fields(dict(zip(
                ["id", "label", "siem_type", "elasticsearch_url", "kibana_url",
                 "api_token_enc",
                 "extra_config", "is_active", "tls_verify", "created_at", "updated_at"], row
            )), "api_token_enc")

    def create_siem_inventory_item(self, siem_type: str, label: str,
                                   elasticsearch_url: str = None, kibana_url: str = None,
                                   api_token_enc: str = None,
                                   extra_config: dict = None, tls_verify: bool = False) -> Dict:
        """Create a SIEM in the centralized inventory. Returns the full dict."""
        import json as _json
        extra_json = _json.dumps(extra_config) if extra_config else None
        elasticsearch_url, kibana_url = _siem_address(elasticsearch_url), _siem_address(kibana_url)
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO siem_inventory "
                 "(siem_type, label, elasticsearch_url, kibana_url, base_url, "
                 "api_token_enc, extra_config, tls_verify) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                [siem_type, label, elasticsearch_url, kibana_url, kibana_url,
                                 seal(api_token_enc), extra_json, bool(tls_verify)],
            )
            row = conn.execute(
                "SELECT id, label, siem_type, elasticsearch_url, kibana_url, "
                "extra_config, "
                "is_active, created_at, updated_at "
                "FROM siem_inventory WHERE label = ? ORDER BY created_at DESC LIMIT 1",
                [label],
            ).fetchone()
            cols = ["id", "label", "siem_type", "elasticsearch_url", "kibana_url",
                    "extra_config", "is_active", "created_at", "updated_at"]
            return dict(zip(cols, row))

    def update_siem_inventory_item(self, siem_id: str, **fields) -> bool:
        """Update a SIEM in the inventory."""
        allowed = {"label", "elasticsearch_url", "kibana_url", "api_token_enc",
                   "extra_config", "is_active", "tls_verify"}
        updates = {k: v for k, v in fields.items() if k in allowed and v is not None}
        if not updates:
            return False
        for key in ("elasticsearch_url", "kibana_url"):
            if key in updates:
                updates[key] = _siem_address(updates[key])
        if "kibana_url" in updates:
            # Keep legacy base_url aligned for old diagnostics / exports.
            updates["base_url"] = updates["kibana_url"]
        if "api_token_enc" in updates:
            updates["api_token_enc"] = seal(updates["api_token_enc"])
        if "extra_config" in updates and isinstance(updates["extra_config"], dict):
            import json as _json
            updates["extra_config"] = _json.dumps(updates["extra_config"])
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [siem_id]
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE siem_inventory SET {set_clause}, updated_at = now() WHERE id = ?",
                values,
            )
        return True

    def delete_siem_inventory_item(self, siem_id: str) -> bool:
        """Delete a SIEM from the inventory and remove all client mappings."""
        with self.get_shared_connection() as conn:
            conn.execute("DELETE FROM client_siem_map WHERE siem_id = ?", [siem_id])
            deleted = conn.execute(
                "DELETE FROM siem_inventory WHERE id = ? RETURNING id",
                [siem_id],
            ).fetchone()
        return deleted is not None

    def get_siem_clients(self, siem_id: str) -> List[Dict]:
        """Get all clients linked to a SIEM."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT c.id, c.name, c.slug "
                "FROM clients c JOIN client_siem_map m ON c.id = m.client_id "
                "WHERE m.siem_id = ? ORDER BY c.name",
                [siem_id],
            ).fetchall()
            return [{"id": r[0], "name": r[1], "slug": r[2]} for r in rows]

    def get_client_siems(self, client_id: str, name: str = None) -> List[Dict]:
        """Get every SIEM+space destination linked to a client via the inventory.

        Each linked (siem, space) is a freely-named destination, not a staging/production
        role -- ``name`` filters to one destination's exact name when given, matching how it
        used to filter by ``environment_role``.
        """
        with self.get_shared_connection() as conn:
            query = (
                "SELECT s.id, s.label, s.siem_type, s.elasticsearch_url, s.kibana_url, "
                "s.api_token_enc, "
                "m.name, m.space, m.default_index, s.is_active, s.created_at, m.color, "
                "COALESCE(m.all_rules, false), COALESCE(m.color_from_kibana, false), s.extra_config "
                "FROM siem_inventory s JOIN client_siem_map m ON s.id = m.siem_id "
                "WHERE m.client_id = ?"
            )
            params = [client_id]
            if name:
                query += " AND m.name = ?"
                params.append(name)
            query += " ORDER BY m.name, s.label"
            rows = conn.execute(query, params).fetchall()
            cols = ["id", "label", "siem_type", "elasticsearch_url", "kibana_url",
                "api_token_enc",
                "name", "space", "default_index", "is_active", "created_at", "color", "all_rules",
                "color_from_kibana"]
            result = []
            for r in rows:
                d = reveal_fields(dict(zip(cols, r[:-1])), "api_token_enc")
                if d.get("siem_type") == "wazuh":
                    # Its manager's address, for display (its settings, sealed password and all, stay put).
                    from app.services.wazuh import addresses as _wazuh_addresses
                    d["manager_url"] = _wazuh_addresses({"extra_config": r[-1]})["manager_url"]
                # Normalise NULL/empty space to 'default' (Kibana built-in space)
                if not d.get("space") or not str(d["space"]).strip():
                    d["space"] = "default"
                result.append(d)
            return result

    def link_client_siem(self, client_id: str, siem_id: str, name: str, space: str = None,
                         default_index: Optional[str] = None, color: Optional[str] = None,
                         color_from_kibana: bool = False):
        """Link a client to one SIEM+space destination from the inventory, under a chosen name.

        ``color`` identifies this destination on rule cards; when omitted, the next colour in
        ``DESTINATION_COLOR_PALETTE`` this client hasn't already used is assigned automatically.
        ``color_from_kibana``: it takes its colour from its space in Kibana from now on
        (``set_kibana_colors``; #132), ``color`` standing until Kibana gives one.
        """
        # Normalise empty/None space to 'default' (Kibana's built-in space)
        if not space or not str(space).strip():
            space = "default"
        name = (name or "").strip() or space.title()
        default_index_val = (default_index or "").strip() or None
        color_val = (color or "").strip() or None
        with self.get_shared_connection() as conn:
            if not color_val:
                used = {r[0] for r in conn.execute(
                    "SELECT color FROM client_siem_map WHERE client_id = ? AND color IS NOT NULL", [client_id],
                ).fetchall()}
                color_val = next(
                    (c for c in DESTINATION_COLOR_PALETTE if c not in used),
                    DESTINATION_COLOR_PALETTE[len(used) % len(DESTINATION_COLOR_PALETTE)],
                )
            conn.execute(
                "INSERT INTO client_siem_map (client_id, siem_id, space, name, default_index, color, color_from_kibana) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                [client_id, siem_id, space, name, default_index_val, color_val, bool(color_from_kibana)],
            )
            # Bidirectional: also populate legacy client_siem_configs
            siem = conn.execute(
                "SELECT id, label, siem_type, kibana_url, api_token_enc "
                "FROM siem_inventory WHERE id = ?", [siem_id]
            ).fetchone()
            if siem:
                sid, lbl, stype, kurl, token = siem
                conn.execute(
                    "INSERT INTO client_siem_configs "
                    "(id, client_id, siem_type, label, base_url, api_token_enc, space_list) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    [sid, client_id, stype, lbl, kurl, token, space],
                )

    def update_client_siem_default_index(
        self,
        client_id: str,
        siem_id: str,
        space: str,
        default_index: Optional[str],
    ) -> bool:
        """Update the default index pattern for one linked (client, siem, space) row."""
        value = (default_index or "").strip() or None
        with self.get_shared_connection() as conn:
            updated = conn.execute(
                "UPDATE client_siem_map SET default_index = ? "
                "WHERE client_id = ? AND siem_id = ? AND space = ? "
                "RETURNING client_id",
                [value, client_id, siem_id, space],
            ).fetchone()
        return updated is not None

    def unlink_client_siem(self, client_id: str, siem_id: str, space: str = None):
        """Unlink a client from a SIEM (bidirectional).
        If space is provided, only remove that specific destination."""
        with self.get_shared_connection() as conn:
            if space:
                conn.execute(
                    "DELETE FROM client_siem_map "
                    "WHERE client_id = ? AND siem_id = ? AND space = ?",
                    [client_id, siem_id, space],
                )
            else:
                conn.execute(
                    "DELETE FROM client_siem_map WHERE client_id = ? AND siem_id = ?",
                    [client_id, siem_id],
                )
            # Also remove from legacy table
            conn.execute(
                "DELETE FROM client_siem_configs WHERE id = ? AND client_id = ?",
                [siem_id, client_id],
            )

    def unlink_destination(self, client_id: str, siem_id: str, space: Optional[str] = None,
                           actor: Optional[str] = None) -> int:
        """Unlink a client's destination (one space, or every space of the SIEM when ``space`` is None)
        and remove its rules from the client's TIDE, each recorded in its history. Returns how many
        rules went.

        Ghost-rule prevention (4.1.16): sync only visits linked (siem_id, space) pairs, so an unlinked
        pair's detection_rules rows would stay on Rule Health for good. The pairs are captured before
        the link goes, and only they are purged: the same SIEM may still be linked under another space
        as a different destination, whose rules stay. Used by the client's Integrations (Remove) and
        by a simulation's end (#118)."""
        pairs: list = []
        try:
            with self.get_shared_connection() as conn:
                sql = ("SELECT DISTINCT siem_id, LOWER(COALESCE(NULLIF(TRIM(space), ''), 'default')) "
                       "FROM client_siem_map WHERE client_id = ? AND siem_id = ?")
                params: list = [client_id, siem_id]
                if space:
                    sql += " AND LOWER(COALESCE(NULLIF(TRIM(space), ''), 'default')) = LOWER(?)"
                    params.append(space)
                pairs = [(sid, sp) for sid, sp in conn.execute(sql, params).fetchall() if sid and sp]
        except Exception as exc:
            logger.warning(f"could not enumerate (siem_id, space) pairs prior to unlink: {exc}")

        self.unlink_client_siem(client_id, siem_id, space=space)
        logger.info(f"SIEM {siem_label(siem_id)} ({space or 'all spaces'}) unlinked from client {client_label(client_id)} by {actor}")

        purged = 0
        if pairs:
            try:
                from app.services.tenant_manager import tenant_context_for
                with tenant_context_for(client_id), self.get_connection() as conn:
                    for sid, sp in pairs:
                        try:
                            self.record_rule_removals(conn, "siem_id = ? AND LOWER(space) = ?", [sid, sp],
                                                      RULE_REMOVED_UNLINKED, client_id=client_id, actor=actor)
                            row = conn.execute("DELETE FROM detection_rules WHERE siem_id = ? AND LOWER(space) = ?",
                                               [sid, sp]).fetchone()
                            purged += int(row[0]) if row and row[0] is not None else 0
                        except Exception as exc:
                            # Most likely no detection_rules table on a never-synced client: nothing to purge.
                            logger.debug(f"detection_rules purge skipped for client={client_label(client_id)} "
                                         f"siem={siem_label(sid)} space={sp}: {exc}")
                            break
                logger.info(f"ghost-rule purge: removed {purged} detection_rules rows "
                            f"for client={client_label(client_id)} pairs={pairs}")
            except Exception as exc:
                logger.warning(f"ghost-rule purge after SIEM unlink failed for client={client_label(client_id)} "
                               f"siem={siem_label(siem_id)} space={space or 'all'}: {exc}")
        return purged

    def rename_client_siem(self, client_id: str, siem_id: str, space: str, name: str) -> Optional[str]:
        """Rename a linked SIEM+space destination in place. Returns an error message, or None on success.

        Nothing else changes: rules are keyed by (rule_id, siem_id, space), not by name, so the
        client's rules, scores, validations and history are entirely unaffected by a rename.
        """
        name = (name or "").strip()
        if not name:
            return "Name cannot be empty."
        with self.get_shared_connection() as conn:
            updated = conn.execute(
                "UPDATE client_siem_map SET name = ? "
                "WHERE client_id = ? AND siem_id = ? AND space = ? RETURNING client_id",
                [name, client_id, siem_id, space],
            ).fetchone()
        return None if updated else "Linked SIEM destination not found."

    def update_client_siem_destination(
        self, client_id: str, siem_id: str, space: str,
        name: Optional[str] = None, color: Optional[str] = None, default_index: Optional[str] = None,
        all_rules: Optional[bool] = None, color_from_kibana: Optional[bool] = None,
    ) -> Optional[str]:
        """Update a linked destination's name, colour, default index, (a Wazuh destination's)
        whether it holds every Wazuh rule and/or whether it takes its colour from Kibana (#132) in
        one call -- backs the rule window's "..." edit menu. Any argument left ``None`` keeps its
        current value. Returns an error message, or ``None`` on success. Like ``rename_client_siem``,
        none of this touches rules, scores, validation or history -- all keyed by
        (rule_id, siem_id, space), never by name or colour.
        """
        space = space or "default"
        with self.get_shared_connection() as conn:
            existing = conn.execute(
                "SELECT name, color, default_index, COALESCE(all_rules, false), COALESCE(color_from_kibana, false) "
                "FROM client_siem_map WHERE client_id = ? AND siem_id = ? AND space = ?",
                [client_id, siem_id, space],
            ).fetchone()
            if not existing:
                return "Linked SIEM destination not found."
            cur_name, cur_color, cur_default_index, cur_all_rules, cur_from_kibana = existing
            new_name = cur_name
            if name is not None:
                name = name.strip()
                if not name:
                    return "Name cannot be empty."
                new_name = name
            new_color = color.strip() if color is not None and color.strip() else cur_color
            new_default_index = cur_default_index
            if default_index is not None:
                new_default_index = default_index.strip() or None
            conn.execute(
                "UPDATE client_siem_map SET name = ?, color = ?, default_index = ?, all_rules = ?, color_from_kibana = ? "
                "WHERE client_id = ? AND siem_id = ? AND space = ?",
                [new_name, new_color, new_default_index, cur_all_rules if all_rules is None else bool(all_rules),
                 cur_from_kibana if color_from_kibana is None else bool(color_from_kibana),
                 client_id, siem_id, space],
            )
        return None

    def set_kibana_colors(self, client_id: str, siem_id: str, colors: Dict[str, str]) -> int:
        """Each of this client's destinations on ``siem_id`` that takes its colour from Kibana
        (``color_from_kibana``, #132) gets its space's colour from ``colors`` (space id ->
        ``#rrggbb``, as that SIEM's own Kibana draws it; a space not in it keeps the colour it
        has). Keyed by (siem_id, space), never by space alone
        (CLAUDE.md §6). Returns how many changed."""
        if not colors:
            return 0
        changed = 0
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT space, color FROM client_siem_map "
                "WHERE client_id = ? AND siem_id = ? AND COALESCE(color_from_kibana, false)",
                [client_id, siem_id],
            ).fetchall()
            for space, color in rows:
                new = colors.get(space)
                if new and (color or "").lower() != new.lower():
                    conn.execute(
                        "UPDATE client_siem_map SET color = ? WHERE client_id = ? AND siem_id = ? AND space = ?",
                        [new, client_id, siem_id, space],
                    )
                    changed += 1
        return changed

    # --- CTI Connectors (generic per-vendor framework, Migration 47) ---

    _CONNECTOR_COLS = (
        "id", "vendor", "label", "is_active", "kind",
        "duration_period", "confidence_floor", "marking_definition",
        "config_json", "last_run_at", "last_status", "last_message",
        "sync_interval_minutes", "last_sync_started_at",
        "created_at", "updated_at",
    )

    def _row_to_connector(self, row) -> Dict:
        import json as _json
        rec = dict(zip(self._CONNECTOR_COLS, row))
        raw = reveal_or_none(rec.pop("config_json", None)) or "{}"
        try:
            rec["config"] = _json.loads(raw)
        except Exception:
            rec["config"] = {}
        return rec

    def list_cti_connectors(self, *, vendor: Optional[str] = None,
                            only_active: bool = False) -> List[Dict]:
        """List CTI connectors, optionally filtered by vendor / active."""
        where = []
        params: list = []
        if vendor:
            where.append("vendor = ?")
            params.append(vendor)
        if only_active:
            where.append("is_active = true")
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        cols = ", ".join(self._CONNECTOR_COLS)
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                f"SELECT {cols} FROM cti_connectors {clause} "
                "ORDER BY vendor, label", params,
            ).fetchall()
        return [self._row_to_connector(r) for r in rows]

    def get_cti_connector(self, connector_id: str) -> Optional[Dict]:
        cols = ", ".join(self._CONNECTOR_COLS)
        with self.get_shared_connection() as conn:
            row = conn.execute(
                f"SELECT {cols} FROM cti_connectors WHERE id = ?",
                [connector_id],
            ).fetchone()
        return self._row_to_connector(row) if row else None

    def create_cti_connector(
        self, *, vendor: str, label: str,
        kind: str = "cti",
        is_active: bool = True,
        duration_period: Optional[str] = None,
        confidence_floor: Optional[int] = None,
        marking_definition: Optional[str] = None,
        config: Optional[Dict] = None,
    ) -> Dict:
        """Create a connector row. ``config`` is the vendor-specific blob."""
        import json as _json
        if kind not in ("actors", "cti", "both"):
            kind = "cti"
        cfg = seal(_json.dumps(config or {}))
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO cti_connectors "
                "(vendor, label, is_active, kind, duration_period, "
                "confidence_floor, marking_definition, config_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [vendor, label, bool(is_active), kind, duration_period,
                 confidence_floor, marking_definition, cfg],
            )
            cols = ", ".join(self._CONNECTOR_COLS)
            row = conn.execute(
                f"SELECT {cols} FROM cti_connectors "
                "WHERE vendor = ? AND label = ? "
                "ORDER BY created_at DESC LIMIT 1",
                [vendor, label],
            ).fetchone()
        return self._row_to_connector(row)

    def update_cti_connector(self, connector_id: str, **fields) -> bool:
        """Update a connector. ``config`` (dict) is serialised to ``config_json``."""
        import json as _json
        allowed = {"label", "is_active", "kind", "duration_period",
                   "confidence_floor", "marking_definition",
                   "last_run_at", "last_status", "last_message",
                   "sync_interval_minutes", "last_sync_started_at"}
        # ``sync_interval_minutes`` is the one allow-listed column where
        # callers legitimately mean "set this back to NULL" (operator
        # turning auto-sync off in the modal). Skip the None-filter for
        # those keys so an explicit None survives to the UPDATE.
        nullable = {"sync_interval_minutes"}
        updates = {k: v for k, v in fields.items()
                   if k in allowed and (v is not None or k in nullable)}
        if "kind" in updates and updates["kind"] not in ("actors", "cti", "both"):
            updates["kind"] = "cti"
        if "config" in fields and fields["config"] is not None:
            updates["config_json"] = seal(_json.dumps(fields["config"]))
        if not updates:
            return False
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        params = list(updates.values()) + [connector_id]
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE cti_connectors SET {set_clause}, "
                "updated_at = now() WHERE id = ?", params,
            )
        return True

    def delete_cti_connector(self, connector_id: str) -> bool:
        with self.get_shared_connection() as conn:
            conn.execute(
                "DELETE FROM cti_connector_clients WHERE connector_id = ?",
                [connector_id],
            )
            deleted = conn.execute(
                "DELETE FROM cti_connectors WHERE id = ? RETURNING id",
                [connector_id],
            ).fetchone()
        return deleted is not None

    def get_cti_connector_clients(self, connector_id: str) -> List[Dict]:
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT c.id, c.name, c.slug FROM clients c "
                "JOIN cti_connector_clients m ON c.id = m.client_id "
                "WHERE m.connector_id = ? ORDER BY c.name",
                [connector_id],
            ).fetchall()
        return [{"id": r[0], "name": r[1], "slug": r[2]} for r in rows]

    def link_cti_connector_client(self, connector_id: str, client_id: str):
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO cti_connector_clients "
                "(connector_id, client_id) VALUES (?, ?) "
                "ON CONFLICT DO NOTHING",
                [connector_id, client_id],
            )

    def unlink_cti_connector_client(self, connector_id: str, client_id: str):
        with self.get_shared_connection() as conn:
            conn.execute(
                "DELETE FROM cti_connector_clients "
                "WHERE connector_id = ? AND client_id = ?",
                [connector_id, client_id],
            )

    # --- GitLab Inventory ---

    def list_gitlab_inventory(self) -> List[Dict]:
        """List all GitLab instances in the centralized inventory."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT id, label, url, default_group, is_active, tls_verify, "
                "last_test_status, last_test_at, last_test_message, "
                "created_at, updated_at, COALESCE(token_enc, '') <> '' "
                "FROM gitlab_inventory ORDER BY label"
            ).fetchall()
            cols = ["id", "label", "url", "default_group", "is_active", "tls_verify",
                    "last_test_status", "last_test_at", "last_test_message",
                    "created_at", "updated_at", "token_set"]
            return [dict(zip(cols, r)) for r in rows]

    def create_gitlab_inventory_item(self, label: str, url: str, tls_verify: bool = False) -> Dict:
        """Create a GitLab instance in the inventory: its address and TLS setting. It holds no token
        and no group: those are its projects' (``create_client_gitlab_project``)."""
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO gitlab_inventory (label, url, tls_verify) VALUES (?, ?, ?)",
                [label, url, bool(tls_verify)],
            )
            row = conn.execute(
                "SELECT id, label, url, default_group, is_active, created_at, updated_at "
                "FROM gitlab_inventory WHERE label = ? ORDER BY created_at DESC LIMIT 1",
                [label],
            ).fetchone()
            cols = ["id", "label", "url", "default_group", "is_active", "created_at", "updated_at"]
            return dict(zip(cols, row))

    def update_gitlab_inventory_item(self, gitlab_id: str, **fields) -> bool:
        """Update a GitLab instance in the inventory."""
        allowed = {"label", "url", "is_active", "tls_verify"}
        updates = {k: v for k, v in fields.items() if k in allowed and v is not None}
        if not updates:
            return False
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [gitlab_id]
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE gitlab_inventory SET {set_clause}, updated_at = now() WHERE id = ?",
                values,
            )
        return True

    def delete_gitlab_inventory_item(self, gitlab_id: str) -> bool:
        """Delete a GitLab instance from the inventory and remove all client mappings and projects."""
        with self.get_shared_connection() as conn:
            conn.execute("DELETE FROM client_gitlab_projects WHERE gitlab_id = ?", [gitlab_id])
            conn.execute("DELETE FROM client_gitlab_map WHERE gitlab_id = ?", [gitlab_id])
            deleted = conn.execute(
                "DELETE FROM gitlab_inventory WHERE id = ? RETURNING id", [gitlab_id]
            ).fetchone()
        return deleted is not None

    def get_gitlab_clients(self, gitlab_id: str) -> List[Dict]:
        """Get all clients linked to a GitLab instance."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT c.id, c.name, c.slug FROM clients c "
                "JOIN client_gitlab_map m ON c.id = m.client_id "
                "WHERE m.gitlab_id = ? ORDER BY c.name",
                [gitlab_id],
            ).fetchall()
            return [{"id": r[0], "name": r[1], "slug": r[2]} for r in rows]

    def get_client_gitlab_instances(self, client_id: str) -> List[Dict]:
        """Get all GitLab instances linked to a client."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT g.id, g.label, g.url, g.default_group, g.is_active "
                "FROM gitlab_inventory g JOIN client_gitlab_map m ON g.id = m.gitlab_id "
                "WHERE m.client_id = ? ORDER BY g.label",
                [client_id],
            ).fetchall()
            cols = ["id", "label", "url", "default_group", "is_active"]
            return [dict(zip(cols, r)) for r in rows]

    def link_client_gitlab(self, client_id: str, gitlab_id: str):
        """Link a client to a GitLab instance."""
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO client_gitlab_map (client_id, gitlab_id) "
                "VALUES (?, ?) ON CONFLICT DO NOTHING",
                [client_id, gitlab_id],
            )

    def unlink_client_gitlab(self, client_id: str, gitlab_id: str):
        """Unlink a client from a GitLab instance."""
        with self.get_shared_connection() as conn:
            conn.execute(
                "DELETE FROM client_gitlab_map WHERE client_id = ? AND gitlab_id = ?",
                [client_id, gitlab_id],
            )

    # --- A client's GitLab projects (app.services.gitlab) ---

    _GITLAB_PROJECT_COLS = ("id", "client_id", "gitlab_id", "purpose", "project", "name", "branch", "folder",
                            "project_id", "project_url", "token_expires_at", "last_status", "last_message",
                            "last_checked_at", "created_at", "backup_paused", "backup_skip")

    def list_client_gitlab_projects(self, client_id: str) -> List[Dict]:
        """The client's GitLab projects, rule backup first, each with its instance's label, address and
        TLS setting and ``token_set``; never the token itself. ``uses`` is what it is used for
        (gitlab.uses), ``backup`` and ``issues`` say whether each is one of them, and ``skip`` is
        the set of ``(siem_id, space)`` destinations it doesn't back up."""
        from app.services.gitlab import uses
        cols = ", ".join(f"p.{c}" for c in self._GITLAB_PROJECT_COLS)
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                f"SELECT {cols}, COALESCE(p.token_enc, '') <> '', g.label, g.url, g.tls_verify "
                "FROM client_gitlab_projects p LEFT JOIN gitlab_inventory g ON g.id = p.gitlab_id "
                "WHERE p.client_id = ? ORDER BY NOT contains(p.purpose, 'backup'), lower(COALESCE(p.name, p.project))",
                [client_id],
            ).fetchall()
        keys = self._GITLAB_PROJECT_COLS + ("token_set", "gitlab_label", "gitlab_url", "tls_verify")
        out = []
        for r in rows:
            row = dict(zip(keys, r))
            row["uses"] = uses(row)
            row["backup"], row["issues"] = "backup" in row["uses"], "issues" in row["uses"]
            row["backup_paused"] = bool(row["backup_paused"])
            try:
                row["skip"] = {(str(s), str(sp)) for s, sp in json.loads(row["backup_skip"] or "[]")}
            except (TypeError, ValueError):
                row["skip"] = set()
            out.append(row)
        return out

    def get_client_gitlab_project(self, client_id: str, link_id: str, with_token: bool = False) -> Optional[Dict]:
        """One of the client's GitLab projects (None when ``link_id`` is another client's); with
        ``with_token``, its access token as ``token``."""
        row = next((p for p in self.list_client_gitlab_projects(client_id) if p["id"] == link_id), None)
        if row and with_token:
            with self.get_shared_connection() as conn:
                sealed = conn.execute("SELECT token_enc FROM client_gitlab_projects WHERE id = ?",
                                      [link_id]).fetchone()
            row["token"] = reveal_or_none(sealed[0] if sealed else None) or ""
        return row

    def create_client_gitlab_project(self, client_id: str, gitlab_id: str, purpose: str, project: str,
                                     token: str, name: str = None, branch: str = None,
                                     folder: str = None) -> str:
        """Link a GitLab project to the client; the client then uses that instance. Returns its id."""
        with self.get_shared_connection() as conn:
            link_id = conn.execute(
                "INSERT INTO client_gitlab_projects (client_id, gitlab_id, purpose, project, name, branch, folder, "
                "token_enc) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                [client_id, gitlab_id, purpose, project, name or None, branch or None, folder or None, seal(token)],
            ).fetchone()[0]
            conn.execute("INSERT INTO client_gitlab_map (client_id, gitlab_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
                         [client_id, gitlab_id])
        return link_id

    def update_client_gitlab_project(self, link_id: str, **fields) -> None:
        """Change a project link: ``purpose``, ``name``, ``branch``, ``folder`` ('' clears them),
        ``backup_paused``, ``backup_skip`` (JSON), ``token`` (only when given) and what the last Test
        found (``project``, ``project_id``, ``project_url``, ``token_expires_at``, ``last_status``,
        ``last_message``, ``last_checked_at``)."""
        allowed = {"purpose", "name", "branch", "folder", "backup_paused", "backup_skip", "project", "project_id",
                   "project_url", "token_expires_at", "last_status", "last_message", "last_checked_at"}
        updates = {k: (v if v != "" else None) for k, v in fields.items() if k in allowed}
        if fields.get("token"):
            updates["token_enc"] = seal(fields["token"])
        if not updates:
            return
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE client_gitlab_projects SET {', '.join(f'{k} = ?' for k in updates)}, updated_at = now() "
                "WHERE id = ?", [*updates.values(), link_id])

    def delete_client_gitlab_project(self, client_id: str, link_id: str) -> bool:
        """Unlink one of the client's GitLab projects; the client stops using an instance it has no
        other project on."""
        with self.get_shared_connection() as conn:
            gone = conn.execute("DELETE FROM client_gitlab_projects WHERE id = ? AND client_id = ? RETURNING gitlab_id",
                                [link_id, client_id]).fetchone()
            if gone:
                conn.execute(
                    "DELETE FROM client_gitlab_map WHERE client_id = ? AND gitlab_id = ? AND NOT EXISTS "
                    "(SELECT 1 FROM client_gitlab_projects WHERE client_id = ? AND gitlab_id = ?)",
                    [client_id, gone[0], client_id, gone[0]])
        return gone is not None

    # --- Keycloak Inventory ---

    _KEYCLOAK_COLS = ("id", "label", "url", "realm", "client_id_enc", "client_secret_enc",
                      "is_active", "tls_verify", "last_test_status", "last_test_at", "last_test_message",
                      "created_at", "updated_at", "internal_url", "pg_client_id", "pg_client_secret_enc",
                      "used_for_signin")

    def list_keycloak_inventory(self) -> List[Dict]:
        """List all Keycloak instances in the centralized inventory, the one TIDE signs in with first."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                f"SELECT {', '.join(self._KEYCLOAK_COLS)} FROM keycloak_inventory "
                "ORDER BY COALESCE(used_for_signin, false) DESC, label"
            ).fetchall()
            return [reveal_fields(dict(zip(self._KEYCLOAK_COLS, r)), "client_secret_enc", "pg_client_secret_enc")
                    for r in rows]

    def get_signin_keycloak(self) -> Optional[Dict]:
        """The Keycloak integration TIDE signs people in with (app.services.keycloak_config), or None."""
        with self.get_shared_connection() as conn:
            row = conn.execute(
                f"SELECT {', '.join(self._KEYCLOAK_COLS)} FROM keycloak_inventory "
                "WHERE used_for_signin ORDER BY created_at LIMIT 1"
            ).fetchone()
        return reveal_fields(dict(zip(self._KEYCLOAK_COLS, row)), "client_secret_enc", "pg_client_secret_enc") if row else None

    def create_keycloak_inventory_item(self, label: str, url: str, realm: str = "master",
                                       client_id_enc: str = None,
                                       client_secret_enc: str = None, tls_verify: bool = False,
                                       internal_url: str = None, pg_client_id: str = None,
                                       pg_client_secret: str = None, used_for_signin: bool = False) -> Dict:
        """Create a Keycloak instance in the inventory."""
        with self.get_shared_connection() as conn:
            conn.execute(
                "INSERT INTO keycloak_inventory (label, url, realm, client_id_enc, client_secret_enc, tls_verify, "
                "internal_url, pg_client_id, pg_client_secret_enc, used_for_signin) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [label, url, realm, client_id_enc, seal(client_secret_enc), bool(tls_verify),
                 internal_url, pg_client_id, seal(pg_client_secret), bool(used_for_signin)],
            )
            row = conn.execute(
                "SELECT id, label, url, realm, client_id_enc, client_secret_enc, is_active, "
                "created_at, updated_at FROM keycloak_inventory "
                "WHERE label = ? ORDER BY created_at DESC LIMIT 1",
                [label],
            ).fetchone()
            cols = ["id", "label", "url", "realm", "client_id_enc", "client_secret_enc",
                    "is_active", "created_at", "updated_at"]
            return reveal_fields(dict(zip(cols, row)), "client_secret_enc")

    def update_keycloak_inventory_item(self, keycloak_id: str, **fields) -> bool:
        """Update a Keycloak instance in the inventory."""
        allowed = {"label", "url", "realm", "client_id_enc", "client_secret_enc", "is_active", "tls_verify",
                   "internal_url", "pg_client_id", "pg_client_secret_enc", "used_for_signin"}
        updates = {k: v for k, v in fields.items() if k in allowed and v is not None}
        if not updates:
            return False
        for secret in ("client_secret_enc", "pg_client_secret_enc"):
            if secret in updates:
                updates[secret] = seal(updates[secret])
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [keycloak_id]
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE keycloak_inventory SET {set_clause}, updated_at = now() WHERE id = ?",
                values,
            )
        return True

    def delete_keycloak_inventory_item(self, keycloak_id: str) -> bool:
        """Delete a Keycloak instance from the inventory."""
        with self.get_shared_connection() as conn:
            deleted = conn.execute(
                "DELETE FROM keycloak_inventory WHERE id = ? RETURNING id", [keycloak_id]
            ).fetchone()
        return deleted is not None

    # --- Inventory test-status persistence (Migration 33) ---

    _INVENTORY_TABLE_BY_KIND = {
        "siems":    "siem_inventory",
        "siem":     "siem_inventory",
        "opencti":  "opencti_inventory",
        "gitlab":   "gitlab_inventory",
        "keycloak": "keycloak_inventory",
    }

    def update_inventory_test_status(self, kind: str, item_id: str,
                                     status: str, message: str = None) -> bool:
        """Persist the result of a Test-Connection click on an inventory item.

        ``kind`` is one of: 'siems' | 'opencti' | 'gitlab' | 'keycloak'.
        ``status`` is one of: 'pass' | 'fail' (legacy 'success' is mapped to
        'pass' so older callers keep working).
        """
        table = self._INVENTORY_TABLE_BY_KIND.get(kind)
        if not table:
            return False
        # Normalise legacy "success" → "pass" (pill renderer expects pass/fail).
        if status == "success":
            status = "pass"
        if status not in ("pass", "fail"):
            return False
        # A SIEM's per-check JSON (already shortened check by check) is kept whole: cut, it can't be
        # read back for the card's result panel.
        msg = (message or "")[:4000 if (message or "").startswith("{") else 500]
        with self.get_shared_connection() as conn:
            conn.execute(
                f"UPDATE {table} SET last_test_status = ?, last_test_at = now(), "
                f"last_test_message = ? WHERE id = ?",
                [status, msg, item_id],
            )
        return True

    def update_siem_logging_config(self, siem_id: str, *, enabled: bool,
                                   target_space: str = None,
                                   schedule: str = "00:00",
                                   retention_days: int = 7,
                                   destination_path: str = None) -> bool:
        """Persist rule-score logging configuration on a SIEM inventory item.

        ``destination_path`` is an optional per-SIEM override for the output
        directory. ``None`` (or empty) keeps the container default.
        """
        with self.get_shared_connection() as conn:
            conn.execute(
                "UPDATE siem_inventory SET log_enabled = ?, log_target_space = ?, "
                "log_schedule = ?, log_retention_days = ?, log_destination_path = ?, "
                "updated_at = now() WHERE id = ?",
                [bool(enabled), target_space or None,
                 (schedule or "00:00").strip() or "00:00",
                 int(retention_days or 7),
                 (destination_path or "").strip() or None,
                 siem_id],
            )
        return True

    def list_logging_enabled_siems(self) -> List[Dict]:
        """Return every SIEM with ``log_enabled = TRUE``.

        Used by ``services/rule_logger.py`` to drive per-SIEM rule-score export.
        """
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT id, label, siem_type, kibana_url, elasticsearch_url, "
                "api_token_enc, log_target_space, log_schedule, log_retention_days, "
                "log_destination_path "
                "FROM siem_inventory WHERE log_enabled = TRUE ORDER BY label"
            ).fetchall()
            cols = ["id", "label", "siem_type", "kibana_url", "elasticsearch_url",
                    "api_token_enc", "log_target_space", "log_schedule",
                    "log_retention_days", "log_destination_path"]
            return [dict(zip(cols, r)) for r in rows]

    # --- Sigma asset (pipeline / template) tenant assignments (Migration 33) ---

    def list_sigma_asset_assignments(self, asset_type: str) -> Dict[str, List[Dict]]:
        """Return ``{filename: [{id, name}, ...]}`` for every assigned filename.

        ``asset_type`` is 'pipeline' or 'template'.
        """
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT a.filename, c.id, c.name FROM sigma_asset_assignments a "
                "JOIN clients c ON c.id = a.client_id "
                "WHERE a.asset_type = ? ORDER BY a.filename, c.name",
                [asset_type],
            ).fetchall()
        out: Dict[str, List[Dict]] = {}
        for fname, cid, cname in rows:
            out.setdefault(fname, []).append({"id": cid, "name": cname})
        return out

    def get_sigma_asset_clients(self, asset_type: str, filename: str) -> List[Dict]:
        """Return tenants assigned to a single sigma asset file."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT c.id, c.name FROM sigma_asset_assignments a "
                "JOIN clients c ON c.id = a.client_id "
                "WHERE a.asset_type = ? AND a.filename = ? ORDER BY c.name",
                [asset_type, filename],
            ).fetchall()
        return [{"id": r[0], "name": r[1]} for r in rows]

    def set_sigma_asset_assignments(self, asset_type: str, filename: str,
                                    client_ids: List[str]) -> int:
        """Replace the tenant assignment set for a sigma asset.

        Returns the number of assignment rows after the update.  Caller MUST
        validate that ``client_ids`` is non-empty (force-assign-on-save rule).
        """
        with self.get_shared_connection() as conn:
            conn.execute(
                "DELETE FROM sigma_asset_assignments WHERE asset_type = ? AND filename = ?",
                [asset_type, filename],
            )
            for cid in client_ids:
                conn.execute(
                    "INSERT INTO sigma_asset_assignments (asset_type, filename, client_id) "
                    "VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                    [asset_type, filename, cid],
                )
            count = conn.execute(
                "SELECT count(*) FROM sigma_asset_assignments "
                "WHERE asset_type = ? AND filename = ?",
                [asset_type, filename],
            ).fetchone()[0]
        return int(count)

    def delete_sigma_asset_assignments(self, asset_type: str, filename: str) -> int:
        """Remove all assignments for a sigma asset (called when the file is deleted)."""
        with self.get_shared_connection() as conn:
            removed = conn.execute(
                "DELETE FROM sigma_asset_assignments WHERE asset_type = ? AND filename = ? "
                "RETURNING client_id",
                [asset_type, filename],
            ).fetchall()
        return len(removed)

    def list_sigma_assets_for_client(self, asset_type: str, client_id: str) -> List[str]:
        """Return filenames of sigma assets assigned to a client."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT filename FROM sigma_asset_assignments "
                "WHERE asset_type = ? AND client_id = ? ORDER BY filename",
                [asset_type, client_id],
            ).fetchall()
        return [r[0] for r in rows]

    def get_siem_spaces(self, siem_id: str) -> List[str]:
        """Get every distinct Kibana space mapped to a single SIEM via client_siem_map.
        NULL/empty values are normalised to 'default'."""
        with self.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT DISTINCT COALESCE(NULLIF(TRIM(space), ''), 'default') "
                "FROM client_siem_map WHERE siem_id = ?",
                [siem_id],
            ).fetchall()
            return [r[0] for r in rows if r[0]]

    def save_siem_spaces(self, siem_id: str, spaces: List[str]) -> int:
        """Replace the cached Kibana space set for a SIEM (Migration 41).

        Called by Management → SIEMs → Test Connection on success so the
        link-form spaces dropdown is populated immediately and survives an
        app restart. Returns the number of rows after the update.
        """
        clean = sorted({(s or "").strip() for s in (spaces or []) if s and s.strip()})
        with self.get_shared_connection() as conn:
            conn.execute("DELETE FROM siem_kibana_spaces WHERE siem_id = ?", [siem_id])
            for sp in clean:
                conn.execute(
                    "INSERT INTO siem_kibana_spaces (siem_id, space) VALUES (?, ?) "
                    "ON CONFLICT DO NOTHING",
                    [siem_id, sp],
                )
        return len(clean)

    def get_siem_spaces_cached(self, siem_id: str) -> List[str]:
        """Return persisted Kibana spaces for a SIEM (Migration 41).

        Used as a fallback when the live ``/api/spaces/space`` call fails so
        the link form is not silently empty after a Kibana hiccup.
        """
        with self.get_shared_connection() as conn:
            try:
                rows = conn.execute(
                    "SELECT space FROM siem_kibana_spaces WHERE siem_id = ? ORDER BY space",
                    [siem_id],
                ).fetchall()
            except Exception:
                return []
            return [r[0] for r in rows if r[0]]

    def record_sync_run(
        self,
        sync_kind: str,
        status: str,
        *,
        total_count: int = 0,
        duration_ms: int = 0,
        detail: dict = None,
        error: str = None,
    ) -> str:
        """Persist a single sync run into ``sync_history`` (Migration 42).

        Best-effort: on any DB failure the call swallows the exception and
        returns ``""`` so it can never break the sync that just happened.
        Returns the row id (uuid4 hex) on success.
        """
        import uuid as _uuid
        import json as _json
        run_id = _uuid.uuid4().hex
        try:
            payload = _json.dumps(detail or {}, default=str)[:8000]
        except Exception:
            payload = "{}"
        try:
            with self.get_shared_connection() as conn:
                conn.execute(
                    "INSERT INTO sync_history "
                    "(id, sync_kind, status, duration_ms, total_count, "
                    " detail_json, error) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [run_id, sync_kind, status, int(duration_ms),
                     int(total_count or 0), payload,
                     (str(error)[:2000] if error else None)],
                )
            return run_id
        except Exception as exc:
            logger.warning(f"record_sync_run({sync_kind}) failed: {exc!r}")
            return ""

    def list_sync_history(self, sync_kind: str = None, limit: int = 50) -> List[dict]:
        """Return recent ``sync_history`` rows, newest first. Used by the
        Query tab predefined searches and by ``diag_sync``."""
        sql = (
            "SELECT id, sync_kind, status, started_at, duration_ms, "
            "total_count, error FROM sync_history "
        )
        params: list = []
        if sync_kind:
            sql += "WHERE sync_kind = ? "
            params.append(sync_kind)
        sql += "ORDER BY started_at DESC LIMIT ?"
        params.append(int(limit))
        with self.get_shared_connection() as conn:
            try:
                rows = conn.execute(sql, params).fetchall()
            except Exception:
                return []
        return [
            {
                "id": r[0], "sync_kind": r[1], "status": r[2],
                "started_at": r[3], "duration_ms": r[4],
                "total_count": r[5], "error": r[6],
            }
            for r in rows
        ]

    def list_query_templates(self) -> List[dict]:
        """Return saved Management Query tab templates (shared DB)."""
        with self.get_shared_connection() as conn:
            try:
                rows = conn.execute(
                    "SELECT id, name, sql_text, target_key, created_by_user_id, "
                    "created_at, updated_at "
                    "FROM query_templates ORDER BY lower(name), created_at"
                ).fetchall()
            except Exception:
                return []
        return [
            {
                "id": r[0],
                "name": r[1],
                "sql_text": r[2],
                "target_key": r[3],
                "created_by_user_id": r[4],
                "created_at": r[5],
                "updated_at": r[6],
            }
            for r in rows
        ]

    def save_query_template(
        self,
        name: str,
        sql_text: str,
        target_key: str = "shared",
        created_by_user_id: str = None,
    ) -> tuple[dict, bool]:
        """Create or update a saved query template by name.

        Returns ``(row, created)``.
        """
        n = (name or "").strip()
        s = (sql_text or "").strip()
        t = (target_key or "shared").strip() or "shared"
        if not n:
            raise ValueError("Template name is required.")
        if not s:
            raise ValueError("SQL is required.")

        with self.get_shared_connection() as conn:
            existing = conn.execute(
                "SELECT id FROM query_templates WHERE lower(name) = lower(?) "
                "ORDER BY created_at DESC LIMIT 1",
                [n],
            ).fetchone()
            created = existing is None
            if created:
                conn.execute(
                    "INSERT INTO query_templates "
                    "(name, sql_text, target_key, created_by_user_id) "
                    "VALUES (?, ?, ?, ?)",
                    [n, s, t, created_by_user_id],
                )
            else:
                conn.execute(
                    "UPDATE query_templates "
                    "SET name = ?, sql_text = ?, target_key = ?, "
                    "created_by_user_id = ?, updated_at = now() "
                    "WHERE id = ?",
                    [n, s, t, created_by_user_id, existing[0]],
                )

            row = conn.execute(
                "SELECT id, name, sql_text, target_key, created_by_user_id, "
                "created_at, updated_at "
                "FROM query_templates WHERE lower(name) = lower(?) "
                "ORDER BY created_at DESC LIMIT 1",
                [n],
            ).fetchone()
        return ({
            "id": row[0],
            "name": row[1],
            "sql_text": row[2],
            "target_key": row[3],
            "created_by_user_id": row[4],
            "created_at": row[5],
            "updated_at": row[6],
        }, created)

    def delete_query_template(self, template_id: str) -> bool:
        """Delete a saved query template by id."""
        tid = (template_id or "").strip()
        if not tid:
            return False
        with self.get_shared_connection() as conn:
            deleted = conn.execute(
                "DELETE FROM query_templates WHERE id = ? RETURNING id",
                [tid],
            ).fetchone()
        return deleted is not None

    def get_client_siem_spaces(self, client_id: str, name: str = None) -> List[str]:
        """Get the list of Kibana space names visible to a client.
        If ``name`` is specified, filter to just that one named destination.
        NULL/empty spaces are normalised to 'default' (Kibana's built-in space).

        .. warning::
           This method returns space names ONLY — it is NOT safe for filtering
           ``detection_rules`` rows when two SIEMs (different tenants) share a
           Kibana space name (e.g. both expose ``two``). Use
           :py:meth:`get_client_siem_scopes` for any query that selects from
           ``detection_rules``; that method returns ``(siem_id, space)`` tuples
           so the per-row ``siem_id`` can be matched too. The legacy
           space-only callers retained here are for display lookups
           (e.g. building the space dropdown).
        """
        with self.get_shared_connection() as conn:
            query = (
                "SELECT DISTINCT COALESCE(NULLIF(TRIM(m.space), ''), 'default') "
                "FROM client_siem_map m "
                "WHERE m.client_id = ?"
            )
            params = [client_id]
            if name:
                query += " AND m.name = ?"
                params.append(name)
            rows = conn.execute(query, params).fetchall()
            return [r[0] for r in rows if r[0]]

    def get_client_siem_scopes(self, client_id: str, name: str = None) -> List[Tuple[str, str]]:
        """Get the list of ``(siem_id, space)`` tuples a client is entitled to see.

        This is the tenant-isolation primitive for any query that pulls from
        ``detection_rules`` (whose PK is ``(rule_id, siem_id)`` since
        Migration 37). Filtering by space-name alone is insufficient when two
        SIEMs share a Kibana space name — every detection_rules row scoped to
        that space would surface for every client mapped to either SIEM,
        leaking rules across tenants. This method preserves the (siem_id,
        space) pairing so callers can build a ``(siem_id = ? AND
        LOWER(space) = ?)`` predicate with no cross-tenant bleed.

        Spaces are returned lower-cased for case-insensitive matching against
        DuckDB ``LOWER(space)``. NULL/empty spaces are normalised to
        ``'default'`` to match the Kibana built-in space. ``name`` restricts
        to one named destination when a caller needs exactly that one.
        """
        with self.get_shared_connection() as conn:
            query = (
                "SELECT DISTINCT m.siem_id, "
                "LOWER(COALESCE(NULLIF(TRIM(m.space), ''), 'default')) "
                "FROM client_siem_map m "
                "WHERE m.client_id = ? AND m.siem_id IS NOT NULL"
            )
            params = [client_id]
            if name:
                query += " AND m.name = ?"
                params.append(name)
            rows = conn.execute(query, params).fetchall()
            return [(sid, sp) for sid, sp in rows if sid and sp]

    def get_covered_ttps_for_client(self, client_id: str) -> Set[str]:
        """Get TTPs covered by enabled detection rules across every destination linked to a
        client. Composite key is mandatory — a space-only filter would leak TTP coverage from a
        SIEM the tenant does not map (CLAUDE.md §8.2 g4).

        There is no more "production only" default: named destinations replace the old
        staging/production role, so every linked, enabled rule counts toward coverage."""
        scopes = self.get_client_siem_scopes(client_id)
        if not scopes:
            return set()
        frag, params = _scope_predicate(scopes)
        with self.get_connection() as conn:
            result = conn.execute(f"""
                SELECT DISTINCT unnest(mitre_ids)
                FROM detection_rules
                WHERE enabled = 1 AND {frag}
            """, params).fetchall()
            return {row[0].upper() for row in result if row[0]}

    def get_technique_rule_counts_for_client(self, client_id: str) -> Dict[str, int]:
        """Get count of enabled rules per MITRE technique across every destination linked to a
        client. Composite key is mandatory (CLAUDE.md §8.2 g4). See
        :py:meth:`get_covered_ttps_for_client` on why there is no role filter any more."""
        scopes = self.get_client_siem_scopes(client_id)
        if not scopes:
            return {}
        frag, params = _scope_predicate(scopes)
        with self.get_connection() as conn:
            result = conn.execute(f"""
                WITH unnested AS (
                    SELECT UPPER(unnest(mitre_ids)) as technique
                    FROM detection_rules
                    WHERE enabled = 1 AND {frag}
                )
                SELECT technique, COUNT(*) as rule_count
                FROM unnested
                WHERE technique IS NOT NULL
                GROUP BY technique
            """, params).fetchall()
            return {row[0]: row[1] for row in result if row[0]}

    def get_rules_for_client(self, client_id: str, name: str = None) -> List[Dict]:
        """Get all detection rules visible to a client via linked SIEMs.
        Filtered by composite ``(siem_id, space)`` so two SIEMs sharing a
        Kibana space name never bleed into each other (CLAUDE.md §8.2 g4).
        If ``name`` is specified, restrict to that one named destination."""
        scopes = self.get_client_siem_scopes(client_id, name)
        if not scopes:
            return []
        frag, params = _scope_predicate(scopes)
        with self.get_connection() as conn:
            rows = conn.execute(f"""
                SELECT * FROM detection_rules
                WHERE {frag}
                ORDER BY name
            """, params).fetchall()
            if not rows:
                return []
            columns = [desc[0] for desc in conn.description]
            return [dict(zip(columns, r)) for r in rows]


# Singleton accessor
def get_database_service() -> DatabaseService:
    """Get the database service singleton."""
    return DatabaseService()
