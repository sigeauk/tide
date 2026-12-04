"""
Sync service for TIDE - handles synchronization with Elastic and MITRE.
"""

import duckdb
import logging
import os
import sys

from app.services import errors, tls
from app.services import rule_facts as _rule_facts

from app.log import siem_label, client_label

logger = logging.getLogger(__name__)


# Canonical column list for the tenant ``detection_rules`` table. Order
# matches the SELECT in ``_distribute_rules_to_tenants``. Anything in this
# list that's missing from a given tenant DB will be added by
# ``_ensure_tenant_detection_rules_schema`` below as a nullable column.
_TENANT_DETECTION_RULES_COLUMNS: tuple = (
    ("rule_id",            "VARCHAR"),
    ("siem_id",            "VARCHAR"),
    ("name",               "VARCHAR"),
    ("severity",           "VARCHAR"),
    ("author",             "VARCHAR"),
    ("enabled",            "INTEGER"),
    ("space",              "VARCHAR"),
    ("score",              "INTEGER"),
    ("quality_score",      "INTEGER"),
    ("meta_score",         "INTEGER"),
    ("score_mapping",      "INTEGER"),
    ("score_field_type",   "INTEGER"),
    ("score_search_time",  "INTEGER"),
    ("score_language",     "INTEGER"),
    ("score_note",         "INTEGER"),
    ("score_override",     "INTEGER"),
    ("score_tactics",      "INTEGER"),
    ("score_techniques",   "INTEGER"),
    ("score_author",       "INTEGER"),
    ("score_highlights",   "INTEGER"),
    ("last_updated",       "TIMESTAMP"),
    ("mitre_ids",          "VARCHAR[]"),
    ("raw_data",           "JSON"),
    ("client_id",          "VARCHAR"),
    ("deprecated",         "BOOLEAN"),
    ("source_rule_id",     "VARCHAR"),
    # Values of raw_data kept as columns so lists of rules don't have to load the JSON
    # (database.rule_json_keys): Kibana's own rule_id (the validation key), the query language,
    # the rule type and when Kibana last changed the rule.
    ("kibana_rule_id",     "VARCHAR"),
    ("rule_language",      "VARCHAR"),
    ("rule_type",          "VARCHAR"),
    ("rule_updated_at",    "TIMESTAMP"),
    # What TIDE works out about each rule from its JSON, and its score detail (app.services.rule_facts).
    *((_name, _ddl) for _name, _ddl, _dtype in _rule_facts.COLUMNS),
)


def _ensure_tenant_detection_rules_schema(
    conn,
    table_ref: str = "detection_rules",
    label: str = "tenant",
) -> None:
    """Ensure ``table_ref`` (``detection_rules`` on the tenant DB, or an
    ``<alias>.detection_rules`` reference when called via an ATTACHed
    shared connection) has every column listed in
    ``_TENANT_DETECTION_RULES_COLUMNS``.

    Two distinct legacy states this repairs:

    * **Pre-4.0.13 tenant DB** \u2014 missing ``siem_id`` entirely. We can't
      ``ADD COLUMN siem_id NOT NULL`` non-destructively, and the table is
      pure cache (no operator state), so when ``siem_id`` is absent we
      drop and recreate the whole table from the canonical column list.
      ``_distribute_rules_to_tenants`` repopulates it on the same call.

    * **Post-4.0.13 tenant DB created before ``client_id`` was added**
      (the production failure mode behind "table detection_rules has 23
      columns but 24 values were supplied"). The table already has
      ``siem_id`` and the operator state we'd lose by recreating it is
      still purely cached rule rows, but additive ALTERs are cheaper and
      preserve any in-flight rows so we prefer ``ADD COLUMN IF NOT EXISTS``
      for every missing column other than ``siem_id``.

    Idempotent: a tenant DB already at the canonical schema is a no-op
    (one DESCRIBE, no DDL).
    """
    try:
        cols = conn.execute(f"DESCRIBE {table_ref}").fetchall()
        existing = {c[0] for c in cols}
    except Exception:
        # Table doesn't exist on this tenant \u2014 create it from scratch.
        existing = set()

    canonical_names = {name for name, _ in _TENANT_DETECTION_RULES_COLUMNS}
    pk_not_null = ("rule_id", "siem_id", "space")

    if not existing:
        logger.info(
            "%s DB: creating detection_rules table from canonical schema "
            "(%d columns)", label, len(_TENANT_DETECTION_RULES_COLUMNS),
        )
        col_defs = ",\n            ".join(
            f"{n} {t}" + (" NOT NULL" if n in pk_not_null else "")
            for n, t in _TENANT_DETECTION_RULES_COLUMNS
        )
        conn.execute(f"""
            CREATE TABLE {table_ref} (
                {col_defs},
                PRIMARY KEY (rule_id, siem_id, space)
            )
        """)
        return

    # Pre-4.0.13 schema \u2014 no siem_id column at all. Cannot ALTER in a
    # NOT NULL PK column on a non-empty table; cache-only data, safe to drop.
    # Pre-4.1.12 PK was (rule_id, siem_id) which collides when the same
    # SIEM exposes the same rule in two spaces. If we detect the legacy
    # 2-column PK (or no siem_id at all), drop and recreate — cache only,
    # next sync repopulates.
    needs_pk_rebuild = False
    if "siem_id" not in existing:
        needs_pk_rebuild = True
        legacy_reason = "missing siem_id (pre-4.0.13 schema)"
    else:
        try:
            # DuckDB PRAGMA table_info columns:
            #   row[0]=cid (int), row[1]=name, row[2]=type,
            #   row[3]=notnull, row[4]=dflt_value, row[5]=pk
            # row[5] is the 1-based PK ordinal position (0 = not in PK).
            pk_cols = [
                row[1] for row in conn.execute(
                    f"PRAGMA table_info({table_ref})"
                ).fetchall() if row[5]
            ]
        except Exception:
            pk_cols = []
        if pk_cols and "space" not in pk_cols:
            needs_pk_rebuild = True
            legacy_reason = (
                f"PK {pk_cols} predates 4.1.12 (Migration 44 needs space in PK)"
            )

    if needs_pk_rebuild:
        logger.warning(
            "%s DB: detection_rules %s — dropping and recreating from "
            "canonical schema. The next sync will repopulate.",
            label, legacy_reason,
        )
        conn.execute(f"DROP TABLE IF EXISTS {table_ref}")
        col_defs = ",\n            ".join(
            f"{n} {t}" + (" NOT NULL" if n in pk_not_null else "")
            for n, t in _TENANT_DETECTION_RULES_COLUMNS
        )
        conn.execute(f"""
            CREATE TABLE {table_ref} (
                {col_defs},
                PRIMARY KEY (rule_id, siem_id, space)
            )
        """)
        return

    # Post-4.0.13 schema with one or more newer columns missing
    # (the production "23 columns but 24 values supplied" failure mode).
    missing = [
        (n, t) for n, t in _TENANT_DETECTION_RULES_COLUMNS
        if n not in existing
    ]
    if not missing:
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS rule_migrations (
                    id VARCHAR PRIMARY KEY DEFAULT (uuid()),
                    source_rule_id VARCHAR NOT NULL,
                    source_siem_id VARCHAR NOT NULL,
                    source_space VARCHAR NOT NULL,
                    target_rule_id VARCHAR NOT NULL,
                    target_siem_id VARCHAR NOT NULL,
                    target_space VARCHAR NOT NULL,
                    master_rule_id VARCHAR NOT NULL,
                    master_siem_id VARCHAR NOT NULL,
                    master_space VARCHAR NOT NULL,
                    source_retained BOOLEAN DEFAULT false,
                    actor_user_id VARCHAR,
                    actor_name VARCHAR,
                    created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now()
                )
            """)
        except Exception:
            logger.debug("Tenant rule_migrations table creation deferred", exc_info=True)
        return
    for name, ddl_type in missing:
        try:
            conn.execute(
                f"ALTER TABLE {table_ref} ADD COLUMN IF NOT EXISTS "
                f"{name} {ddl_type}"
            )
        except Exception as exc:
            logger.error(
                "%s DB: failed to add detection_rules column %s %s: %s",
                label, name, ddl_type, exc,
            )
            raise
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rule_migrations (
            id VARCHAR PRIMARY KEY DEFAULT (uuid()),
            source_rule_id VARCHAR NOT NULL,
            source_siem_id VARCHAR NOT NULL,
            source_space VARCHAR NOT NULL,
            target_rule_id VARCHAR NOT NULL,
            target_siem_id VARCHAR NOT NULL,
            target_space VARCHAR NOT NULL,
            master_rule_id VARCHAR NOT NULL,
            master_siem_id VARCHAR NOT NULL,
            master_space VARCHAR NOT NULL,
            source_retained BOOLEAN DEFAULT false,
            actor_user_id VARCHAR,
            actor_name VARCHAR,
            created_at TIMESTAMP DEFAULT now(),
            updated_at TIMESTAMP DEFAULT now()
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS logical_rule_identities (
            id VARCHAR PRIMARY KEY DEFAULT (uuid()),
            canonical_rule_id VARCHAR NOT NULL,
            master_rule_id VARCHAR,
            master_siem_id VARCHAR,
            master_space VARCHAR,
            state VARCHAR DEFAULT 'deprecated',
            created_at TIMESTAMP DEFAULT now(),
            updated_at TIMESTAMP DEFAULT now()
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS logical_rule_members (
            logical_rule_id VARCHAR NOT NULL,
            rule_id VARCHAR NOT NULL,
            siem_id VARCHAR NOT NULL,
            space VARCHAR NOT NULL,
            relation VARCHAR DEFAULT 'associated',
            created_at TIMESTAMP DEFAULT now(),
            PRIMARY KEY (logical_rule_id, rule_id, siem_id, space)
        )
    """)
    try:
        conn.execute(
            f"ALTER TABLE {table_ref.replace('.detection_rules', '')}.step_detections "
            "ADD COLUMN IF NOT EXISTS logical_rule_id VARCHAR"
        )
    except Exception:
        logger.debug("step_detections logical identity column repair deferred", exc_info=True)
    # Surface stray columns as a warning \u2014 they're harmless for INSERT
    # (we name every column explicitly) but indicate schema drift the
    # operator should know about.
    stray = sorted(existing - canonical_names)
    if stray:
        logger.info(
            "%s DB: detection_rules has %d extra column(s) not in canonical "
            "schema: %s (left in place)", label, len(stray), stray,
        )
    logger.warning(
        "%s DB: detection_rules schema repaired \u2014 added %d missing column(s): %s",
        label, len(missing), [n for n, _ in missing],
    )


def ensure_all_tenant_detection_rules_schemas() -> None:
    """Walk every registered tenant DB and bring its ``detection_rules``
    schema in line with the canonical column list. Called from the app
    lifespan on startup so an operator-triggered Sync from the UI works
    on the very first click after upgrade \u2014 no separate script needed
    on the standalone / air-gapped box.
    """
    from app.config import get_settings
    from app.services.database import get_database_service
    from app.services.connection_pool import get_pool

    settings = get_settings()
    data_dir = settings.data_dir

    try:
        with get_database_service().get_shared_connection() as shared_conn:
            try:
                clients = shared_conn.execute(
                    "SELECT id, db_filename FROM clients "
                    "WHERE db_filename IS NOT NULL"
                ).fetchall()
            except Exception as exc:
                logger.info(
                    "Tenant detection_rules schema check skipped: %s "
                    "(clients table not yet migrated)", exc,
                )
                return

            for client_id, db_filename in clients:
                tenant_path = os.path.join(data_dir, db_filename)
                if not os.path.exists(tenant_path):
                    continue
                tenant_alias = f"t_{client_id.replace('-', '_')}"
                try:
                    get_pool().evict(tenant_path)
                except Exception:  # pragma: no cover - eviction best effort
                    pass
                try:
                    shared_conn.execute(
                        f"ATTACH '{tenant_path}' AS {tenant_alias}"
                    )
                    try:
                        _ensure_tenant_detection_rules_schema(
                            shared_conn,
                            table_ref=f"{tenant_alias}.detection_rules",
                            label=f"tenant {client_id[:8]}",
                        )
                    finally:
                        shared_conn.execute(f"DETACH {tenant_alias}")
                except Exception as exc:
                    logger.error(
                        "Tenant detection_rules schema check failed for "
                        "%s (%s): %s", client_label(client_id), db_filename, exc,
                    )
                    continue
                _fill_rule_facts(client_id)
    except Exception as exc:
        logger.error(
            "Tenant detection_rules schema sweep failed: %s", exc,
        )


def _fill_rule_facts(client_id: str) -> None:
    """At start-up: work out the facts of the client's stored rules that are behind rule_facts.FACTS_VERSION
    (written before them, or by an older TIDE), from their JSON. Once after an upgrade; a count after that.
    Never stops start-up: readers have the JSON meanwhile, and the next start tries again."""
    import time as _time
    from app.services.database import get_database_service
    from app.services.tenant_manager import tenant_context_for
    started = _time.perf_counter()
    try:
        with tenant_context_for(client_id), get_database_service().get_connection() as conn:
            filled = _rule_facts.fill(conn)
        if filled:
            logger.info("Rule facts worked out for %d stored rule(s) of client %s in %.1f s",
                        filled, client_label(client_id), _time.perf_counter() - started)
    except Exception:  # noqa: BLE001 - see above
        logger.warning("Could not work out the rule facts of client %s", client_label(client_id), exc_info=True)


# Back-compat alias \u2014 some external callers / tests imported the old name.
_ensure_tenant_detection_rules_v37 = _ensure_tenant_detection_rules_schema


def _distribute_rules_to_tenants():
    """REMOVED in 4.1.13.

    Detection rules now live ONLY in per-tenant DuckDB files. Sync writes
    directly to the tenant's DB via ``tenant_context_for(client_id)``, so
    there is no shared → tenant copy step any more. Stub kept for backward
    import compatibility; logs a one-line deprecation warning if anything
    still calls it."""
    logger.warning(
        "_distribute_rules_to_tenants() called but is a no-op since 4.1.13 — "
        "sync now writes directly to the tenant DB. Update the caller to "
        "stop invoking this helper."
    )
    return


MITRE_DIR = "/opt/repos/mitre"     # ATT&CK's STIX bundles (*-attack.json), built into the image


def _load_mitre_files(cti_helper, result: dict) -> tuple:
    """Load every ATT&CK bundle's intrusion sets and their techniques into the shared actors, which
    every client sees. Returns ``(actors, files)``; a bad file is an error in ``result`` and the
    others still load."""
    from app.database import save_threat_data
    actors = files = 0
    if not os.path.exists(MITRE_DIR):
        msg = f"MITRE directory not found: {MITRE_DIR}"
        logger.warning(msg)
        result["warnings"].append(msg)
        return 0, 0
    for file in sorted(os.listdir(MITRE_DIR)):
        if not file.endswith('-attack.json'):
            continue
        short_name = file.replace('-attack.json', '')
        try:
            json_data = cti_helper.fetch_stix_data(os.path.join(MITRE_DIR, file))
            if not json_data:
                result["warnings"].append(f"MITRE source '{short_name}' returned no data.")
                continue
            df_actors = cti_helper.process_stix_bundle(json_data, source_name=short_name)
            if not df_actors.empty:
                count = save_threat_data(df_actors)
                actors += count
                logger.info(f"   Loaded {count} actors from {short_name}")
            files += 1
        except Exception as exc:
            msg = f"MITRE source '{short_name}' failed: {exc}"
            logger.error(msg, exc_info=True)
            result["errors"].append(msg)
    return actors, files


def _sync_opencti_actors(db, client_id: str, cti_helper, result: dict) -> int:
    """The intrusion sets of each active OpenCTI connector linked to the client, read over GraphQL,
    into the client's own database: never the shared actors, which every client sees.

    OpenCTI is the truth. When every connector answered, what they hold now replaces the client's
    OpenCTI actors, so one deleted in OpenCTI goes, and with no connector linked there are none.
    When one didn't answer, the client keeps the actors it had and gains those that came in.
    Returns how many were saved."""
    import pandas as pd
    from app.services.cti_connectors.opencti_taxii import graphql_base
    from app.services.tenant_manager import tenant_context_for

    frames, linked, failed = [], 0, 0
    for connector in db.list_cti_connectors(only_active=True) or []:
        if str(connector.get("vendor") or "").strip().lower() != "opencti_taxii":
            continue
        if not any(c.get("id") == client_id for c in db.get_cti_connector_clients(connector.get("id")) or []):
            continue
        linked += 1
        label = connector.get("label") or connector.get("id")
        cfg = connector.get("config") or {}
        token = (cfg.get("token") or "").strip()
        base = graphql_base(cfg.get("taxii_root") or "")
        if not (base and token):
            failed += 1
            result["warnings"].append(f"OpenCTI connector '{label}' is missing its address or token.")
            continue
        try:
            df = cti_helper.get_threat_landscape(base, token, verify=tls.verify_arg(cfg.get("verify_tls")))
        except Exception as exc:
            failed += 1
            result["errors"].append(f"OpenCTI connector '{label}' intrusion-set sync failed: {exc}")
            continue
        if df is None or df.empty:
            result["warnings"].append(f"OpenCTI connector '{label}' returned no intrusion sets.")
            continue
        frames.append(df)
    if not linked:
        result["warnings"].append("No active OpenCTI connector linked to the active client.")

    with tenant_context_for(client_id):
        if failed:
            result["warnings"].append("The client keeps the OpenCTI actors it had, as not every OpenCTI connector "
                                      "answered.")
        else:
            db.clear_octi_threat_actors_in_active_db()
        if not frames:
            return 0
        return int(db.save_octi_threat_actors_to_active_db(pd.concat(frames, ignore_index=True)) or 0)


def rebuild_shared_actors_if_mixed() -> int:
    """At start: the shared actors are MITRE's alone. Before 6.3.1 the threat sync merged a client's
    OpenCTI actors into them, where every client saw them; when any shared actor still carries a
    source that isn't MITRE's, clear them and load MITRE's files again (each client's OpenCTI actors
    come back into its own database at its next Sync Threats). Returns how many were loaded, 0 when
    there was nothing to do."""
    from app.services.database import get_database_service
    db = get_database_service()
    with db.get_shared_connection() as conn:
        sources = [r[0] for r in conn.execute("SELECT source FROM threat_actors").fetchall()]
    if all(s and all(db._row_is_mitre([tag]) for tag in (s.tolist() if hasattr(s, "tolist") else s))
           for s in sources):
        return 0
    app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if app_dir not in sys.path:
        sys.path.insert(0, app_dir)
    import cti_helper
    from app.database import clear_threat_actors
    cleared = clear_threat_actors()
    loaded, _files = _load_mitre_files(cti_helper, {"warnings": [], "errors": []})
    logger.info("Shared threat actors held OpenCTI data: rebuilt %d MITRE actor(s) in place of %d.", loaded, cleared)
    return loaded


def run_mitre_sync(client_id: str | None = None):
    """Run the MITRE + OpenCTI threat-actor sync.

    Returns a structured dict (4.1.7 Phase C) with stable keys so the API
    layer can render success / partial-success / failure toasts without
    string-parsing log lines:

    ``{ "status": "success"|"partial"|"failed",
        "total": int,                 # mitre_count + octi_count
        "mitre_count": int,           # actors loaded from local STIX files
        "octi_count": int,            # actors loaded from linked CTI connectors
        "mitre_files": int,           # *-attack.json files processed (>=0)
        "warnings": [str, ...],       # non-fatal: missing dir, empty source, etc
        "errors":   [str, ...],       # fatal-per-instance OpenCTI / STIX failures
        "duration_ms": int,
        "error": str | None }         # top-level fatal (status=='failed' only)

    ``status`` is computed last:
      * ``failed``  → top-level exception OR (errors and total == 0)
      * ``partial`` → errors present but at least one source produced rows
      * ``success`` → no errors
    """
    import time as _time
    _t0 = _time.perf_counter()
    result: dict = {
        "status": "failed",
        "total": 0,
        "mitre_count": 0,
        "octi_count": 0,
        "mitre_files": 0,
        "warnings": [],
        "errors": [],
        "duration_ms": 0,
        "error": None,
    }

    services_dir = os.path.dirname(os.path.abspath(__file__))
    app_dir = os.path.dirname(services_dir)

    if app_dir not in sys.path:
        sys.path.insert(0, app_dir)

    try:
        original_cwd = os.getcwd()
        os.chdir(app_dir)
        
        try:
            import cti_helper
            from app.services.database import get_database_service
            from app.config import get_settings
            
            db = get_database_service()
            settings = get_settings()

            # Clear threat_actors table for a fresh sync (live data)
            from app.database import clear_threat_actors
            cleared = clear_threat_actors()
            logger.info(f"Cleared {cleared} stale threat actors for fresh sync.")

            # --- Phase 1: Sync from local MITRE JSON files (the shared actors) ---
            logger.info("Starting MITRE file sync...")
            mitre_actors, mitre_files = _load_mitre_files(cti_helper, result)
            result["mitre_count"] = mitre_actors
            result["mitre_files"] = mitre_files
            logger.info(f"MITRE file sync complete. Updated {mitre_actors} actors across {mitre_files} file(s).")

            # --- Phase 2: the client's OpenCTI intrusion sets (GraphQL), into its own database ---
            octi_actors = 0
            if client_id:
                try:
                    octi_actors = _sync_opencti_actors(db, client_id, cti_helper, result)
                except Exception as exc:
                    result["errors"].append(
                        f"OpenCTI intrusion-set sync phase failed: {exc}"
                    )
            else:
                result["warnings"].append(
                    "Threat sync ran without active client context; skipped OpenCTI intrusion-set refresh."
                )

            result["octi_count"] = octi_actors
            total = mitre_actors + octi_actors
            result["total"] = total
            logger.info(f"Total threat sync complete. {mitre_actors} MITRE + {octi_actors} OCTI = {total} actors.")
            
            # Sync shared reference data (threat actors, MITRE) to tenant DBs
            try:
                from app.services.tenant_manager import sync_shared_data, is_multi_db_mode
                if is_multi_db_mode():
                    sync_shared_data(settings.data_dir if hasattr(settings, 'data_dir') else '/app/data',
                                     settings.db_path)
            except Exception as e:
                msg = f"Shared data sync to tenants failed: {e}"
                logger.warning(msg)
                result["warnings"].append(msg)

            # Status classification (4.1.7 Phase C):
            #   * any errors AND nothing loaded -> failed
            #   * any errors AND something loaded -> partial
            #   * no errors -> success
            if result["errors"] and total == 0:
                result["status"] = "failed"
            elif result["errors"]:
                result["status"] = "partial"
            else:
                result["status"] = "success"
            return result
        finally:
            os.chdir(original_cwd)

    except Exception as e:
        logger.error(f"MITRE sync failed: {e}", exc_info=True)
        result["status"] = "failed"
        result["error"] = str(e)
        return result
    finally:
        result["duration_ms"] = int((_time.perf_counter() - _t0) * 1000)
        # Recorded in sync_history by app.services.cti_jobs, which runs it (app.services.sync_runs).


# Not reached, or its certificate refused: the whole host, so every space would fail the same way.
_HOST_DOWN = (errors.S503, errors.S495)


def _reachable_spaces(db, elastic_helper, siem: dict, kibana_url: str, token: str, spaces: list,
                      reads=None) -> tuple:
    """Ping each linked space of ``siem`` before pulling it: ``(the spaces to read, {space: reason} of
    those only slow to answer)``.

    The first space says whether the host is there at all; once it is, the others are pinged side by
    side (``reads``), so three spaces slow to answer cost one wait, not three. What each said is kept
    in the spaces' order, as it always was.

    Each result is stored per (siem_id, space) so the Rules page can show that destination's
    rules as "SIEM offline" (kept from TIDE's last copy, never deprecated for it) until a later
    sync reaches it again. Once the host itself is down, its other spaces are not pinged again.

    A space that took the connection but didn't answer in time (S504) is read anyway (#116): the
    host is up, the read has its own time per page and retries, and an incomplete read deprecates
    nothing (fetch_detection_rules). Skipping it left a large space's rules out of the sync, and out
    of TIDE altogether until a sync caught it fast. Its reachability is stored after the read
    (``_record_slow_spaces``)."""
    from app.services import side_by_side
    reads = reads or side_by_side.ONE_AT_A_TIME
    reachable, slow = [], {}
    host_down = ""
    pings: dict = {}

    def pinged(sp):
        if sp not in pings:
            pings[sp] = reads.submit(elastic_helper.ping_detection_space, kibana_url, token, sp)
        return pings[sp]

    for n, space in enumerate(spaces):
        ok, reason = (False, host_down) if host_down else pinged(space).result()
        if not ok and getattr(reason, "code", None) in _HOST_DOWN:
            host_down = reason
        elif n == 0:
            for other in spaces[1:]:
                pinged(other)           # the host is there: its other spaces, side by side
        if not ok and getattr(reason, "code", None) == errors.S504:
            logger.warning("SIEM '%s' space '%s' didn't answer the check before sync in time (%s); reading it anyway.",
                           siem.get("label"), space, reason)
            slow[space] = reason
            reachable.append(space)
            continue
        try:
            db.record_siem_space_status(siem["id"], space, ok, reason)
        except Exception:
            logger.warning("Could not store reachability for SIEM '%s' space '%s'", siem.get("label"), space, exc_info=True)
        if ok:
            reachable.append(space)
        else:
            logger.warning("SIEM '%s' space '%s' unreachable before sync: %s; keeping its rules as they are.",
                           siem.get("label"), space, reason)
    return reachable, slow


def _read_exception_lists(db, client_id: str, siem: dict, siem_id: str, spaces: list, siem_df, kurl: str,
                          token: str, reads=None) -> None:
    """The exception lists the rules use (Rule Monitoring, #75): what changed since the last read goes
    into the history of each rule using the list. The rules just read (``siem_df``) say which lists they
    use: they aren't stored until later. Each space on its own (#116): one Kibana won't give doesn't stop
    the next, and is a failed step of the sync, with why and its code, and which lists with the rules
    using each; one Kibana says doesn't exist is Rule Monitoring's, not a failed step. Kibana is asked
    about the spaces side by side (``reads``); what it says of each is kept in turn."""
    import time as _time
    from app.services import rule_exceptions, side_by_side, sync_runs
    reads = reads or side_by_side.ONE_AT_A_TIME
    try:
        users, names = rule_exceptions.list_users(siem_df), rule_exceptions.rule_names(siem_df)
        with db.get_connection() as conn:
            wanted = {sp: rule_exceptions.space_lists(conn, siem_id, sp) | {key for key in users.get(sp, {})}
                      for sp in spaces}
    except Exception as exc:
        logger.warning("Could not read the exception lists of SIEM '%s'", siem.get("label"), exc_info=True)
        sync_runs.step_failed("Exceptions", exc)
        return
    asked = {sp: reads.submit(rule_exceptions.fetch, kurl, token, sp, lists) for sp, lists in wanted.items()}
    for sp, lists in wanted.items():
        kept_ms = 0.0
        try:
            try:
                fetched = asked[sp].result()
                started = _time.perf_counter()
                try:
                    rule_exceptions.keep(db, client_id, siem_id, sp, fetched,
                                         {lid: ids for (lid, _ns), ids in users.get(sp, {}).items()}, names.get(sp))
                finally:
                    kept_ms = (_time.perf_counter() - started) * 1000
            finally:
                sync_runs.timed(f"Exception lists: {sp}", asked[sp].ms + kept_ms, f"{len(lists)} list(s)")
        except Exception as exc:
            logger.warning("Could not read the exception lists of SIEM '%s' space '%s': %s", siem.get("label"), sp, exc,
                           extra={"code": errors.classify(exc)})
            sync_runs.step_failed("Exceptions", exc)


def _record_slow_spaces(db, siem: dict, slow: dict, diagnostics: dict) -> None:
    """The reachability of the spaces read although their check got no answer in time: reached when the
    read brought their rules back (or found the space has none), else not reached, for the check's
    reason (``diagnostics``: fetch_detection_rules' per space)."""
    for space, reason in slow.items():
        read = diagnostics.get(space) or {}
        reached = bool(read.get("complete") or read.get("returned"))
        try:
            db.record_siem_space_status(siem["id"], space, reached, "" if reached else reason)
        except Exception:
            logger.warning("Could not store reachability for SIEM '%s' space '%s'", siem.get("label"), space, exc_info=True)
        if not reached:
            logger.warning("SIEM '%s' space '%s' couldn't be read either: %s; keeping its rules as they are.",
                           siem.get("label"), space, reason)


def _fetch_wazuh(db, client_id: str, siem: dict, spaces: list, weights, frames: list, attempted: dict,
                 synced: dict, diagnostics: dict) -> None:
    """A Wazuh SIEM's part of a sync (app.services.wazuh_sync): its destinations' rules as a frame like
    Kibana's, their diagnostics, whether the manager answered, and each destination's alert counts."""
    import pandas as _pd
    from app.elastic_helper import ALERT_DAYS
    from app.services import rule_alerts, sync_runs, wazuh_sync
    siem_id = siem["id"]
    full = db.get_siem_inventory_item(siem_id) or {}
    all_rules = {d["space"] for d in db.get_client_siems(client_id) or [] if d.get("id") == siem_id and d.get("all_rules")}
    with db.get_shared_connection() as conn:
        techniques = conn.execute("SELECT id, name, tactic FROM mitre_techniques").fetchall()
    tactic_of = {t[0]: t[2] for t in techniques if t[0] and t[2]}
    name_of = {t[0]: t[1] for t in techniques if t[0] and t[1]}
    attempted[siem_id] = set(spaces)
    result = wazuh_sync.fetch(full, spaces, all_rules, weights, tactic_of, name_of, ALERT_DAYS,
                              db.get_technique_revisions())
    diagnostics[siem_id] = result["diagnostics"]
    for space in spaces:
        try:
            db.record_siem_space_status(siem_id, space, not result["error"], result["error"])
        except Exception:
            logger.warning("Could not store reachability for SIEM '%s' space '%s'", siem.get("label"), space, exc_info=True)
    if result["error"]:
        logger.warning("Could not read the rules of Wazuh SIEM '%s': %s; keeping its rules as they are.",
                       siem.get("label"), result["error"])
        sync_runs.step_failed(f"Wazuh rules of {siem.get('label')}", result["error"])
    try:
        with db.get_connection() as conn:
            for space, read in result["alerts"].items():
                rule_alerts.store(conn, siem_id, space, read)
    except Exception as exc:
        logger.warning("Could not store the alert counts of Wazuh SIEM '%s'", siem.get("label"), exc_info=True)
        sync_runs.step_failed("Alert counts", exc)
    # Rules Wazuh still has that a destination no longer holds (Include every Wazuh rule turned off):
    # removed, not marked deprecated, which says a rule is gone from its SIEM.
    from app.services.database import RULE_REMOVED_NOT_HELD
    try:
        with db.get_connection() as conn:
            for space, ids in result["dropped"].items():
                where = "siem_id = ? AND space = ? AND list_contains(?::VARCHAR[], rule_id)"
                params = [siem_id, space, sorted(ids)]
                if ids and conn.execute(f"SELECT count(*) FROM detection_rules WHERE {where}", params).fetchone()[0]:
                    db.record_rule_removals(conn, where, params, RULE_REMOVED_NOT_HELD, client_id=client_id)
                    conn.execute(f"DELETE FROM detection_rules WHERE {where}", params)
    except Exception as exc:
        logger.warning("Could not remove the rules a Wazuh destination no longer holds", exc_info=True)
        sync_runs.step_failed("Wazuh rules no longer held", exc)
    # The destinations' agents as the systems' devices, with their vulnerabilities and alerts.
    if not result["error"]:
        from app.services import wazuh, wazuh_assets
        s = wazuh.settings(full)
        manager, indexer = wazuh.Manager.from_settings(s), wazuh.Indexer.from_settings(s)
        for space in spaces:
            try:
                assets = wazuh_assets.refresh_destination(db, client_id, siem_id, space, manager, indexer)
            except Exception as exc:  # noqa: BLE001 - the sync carries on
                logger.warning("Could not refresh the devices of Wazuh destination %s", space, exc_info=True)
                sync_runs.step_failed(f"Wazuh devices of {space}", exc)
                continue
            if assets["error"]:    # kept on the destination: Rule Monitoring's Wazuh read incomplete
                logger.warning("Wazuh destination %s: %s", space, assets["error"])
            elif assets["hosts"]:
                logger.info("Wazuh destination %s: %d device(s), %d vulnerabilit%s, %d removed.", space, assets["hosts"],
                            assets["vulnerabilities"], "y" if assets["vulnerabilities"] == 1 else "ies", assets["removed"])
    if result["records"]:
        df = _pd.DataFrame(result["records"])
        df["siem_id"] = siem_id
        synced[siem_id] = set(df["space_id"].dropna().unique())
        frames.append(df)
    else:
        synced[siem_id] = set()
    logger.info("Read %d rule(s) from Wazuh SIEM '%s' for %d destination(s).", len(result["records"]),
                siem.get("label"), len(spaces))


def _alerts_of(kurl: str, token: str, space: str, chosen) -> dict:
    """One space's alert counts and, where they could be read and the client's outcome mapping is known
    (``chosen``), its closed cases and what its alerts turned out to be: ``{"counts", "cases", "outcomes"}``
    with each one's time (``…_ms``), or its exception (``…_error``) in place of the answer. It only asks
    Kibana, so the spaces are asked side by side and none waits for the rules to be read (side_by_side);
    ``run_elastic_sync`` keeps what came back, in the order and with the checks it always had."""
    import time as _time
    import elastic_helper
    from app.services import rule_outcomes
    out: dict = {}

    def ask(name, fn, *args):
        started = _time.perf_counter()
        try:
            out[name] = fn(*args)
        except Exception as exc:  # noqa: BLE001 - raised where it is kept, as it was when asked there
            out[f"{name}_error"] = exc
        out[f"{name}_ms"] = (_time.perf_counter() - started) * 1000
        return name in out

    if not ask("counts", elastic_helper.fetch_alert_counts, kurl, token, space):
        return out
    if chosen is None or not (out["counts"] or {}).get("ok"):
        return out
    if ask("cases", elastic_helper.fetch_closed_cases, kurl, token, space):
        ask("outcomes", lambda: elastic_helper.fetch_alert_outcomes(
            kurl, token, space, rule_outcomes.script_params(chosen, out["cases"])))
    return out


def _check_siem(db, client_id: str, checking: dict, reads) -> None:
    """The second stage's checks of one Elastic SIEM's spaces, once their rules are saved (Rule Monitoring
    and Rule Tuning): each space's alerts, closed cases and outcomes, asked for first so Kibana answers them
    alongside the rest; the newest events, ingest delay and fields with data (``checking["later"]``,
    elastic_helper._process_rules); then the alerts kept, and the exception lists. A check that fails is a
    failed step of the sync; its last answers stand."""
    from app.services import rule_alerts, rule_outcomes, sync_runs
    siem, siem_id, spaces = checking["siem"], checking["siem_id"], checking["spaces"]
    kurl, token = checking["kurl"], checking["token"]
    chosen = mapping_failed = None
    try:
        chosen = rule_outcomes.mapping(db, client_id)
    except Exception as _exc:  # noqa: BLE001 - reported below, with the outcomes
        mapping_failed = _exc
    alerts = {sp: reads.submit(_alerts_of, kurl, token, sp, chosen) for sp in spaces}
    # The newest event in each index pattern, whether recent events fill the fields rules match on, and
    # how late events arrive (Rule Monitoring): their last answers stand when they fail.
    for asking in checking["later"]:
        try:
            asking(reads)
        except Exception as _exc:  # noqa: BLE001 - the other checks go on
            logger.warning("Could not check the data of SIEM '%s'", siem.get("label"), exc_info=True)
            sync_runs.step_failed("Data checks", _exc)
    for step, check in checking["checks"]:
        if check.error:
            sync_runs.step_failed(step, check.error)
    # Each rule's alerts in each space read (Rule Monitoring): a key that can't read them is reported on the
    # destination, not as a failed sync.
    asked: dict = {}
    try:
        read = {}
        for sp in spaces:
            asked[sp] = alerts[sp].result()
            sync_runs.timed(f"Alert counts: {sp}", asked[sp].get("counts_ms", 0))
            if "counts_error" in asked[sp]:
                raise asked[sp]["counts_error"]
            read[sp] = asked[sp]["counts"]
        # Keeping them is a step of its own: a busy space's counts are thousands of rows.
        with sync_runs.step("Saving alert counts") as _s, db.get_connection() as _conn:
            _kept = sum(rule_alerts.store(_conn, siem_id, sp, result) for sp, result in read.items())
            _s["note"] = f"{_kept} alerts in {len(read)} space(s)"
    except Exception as _exc:
        read = {}
        logger.warning("Could not count the alerts of SIEM '%s'", siem.get('label'), exc_info=True)
        sync_runs.step_failed("Alert counts", _exc)
    # What those alerts turned out to be (rule tuning): the space's closed cases, then each alert's outcome
    # by the client's mappings. Only where its alerts could be read; a key without Cases read is reported on
    # the destination, not as a failed sync.
    try:
        if mapping_failed is not None:
            raise mapping_failed
        for sp in spaces:
            if not (read.get(sp) or {}).get("ok"):
                continue
            got = asked[sp]
            sync_runs.timed(f"Closed cases: {sp}", got.get("cases_ms", 0))
            if "cases_error" in got:
                raise got["cases_error"]
            sync_runs.timed(f"Alert outcomes: {sp}", got.get("outcomes_ms", 0))
            if "outcomes_error" in got:
                raise got["outcomes_error"]
            cases, found = got["cases"], got["outcomes"]
            with sync_runs.step(f"Saving alert outcomes: {sp}"), db.get_connection() as _conn:
                rule_outcomes.store(_conn, siem_id, sp, found, cases, chosen)
            if not found.get("ok"):
                sync_runs.step_failed("Alert outcomes", found.get("error") or "no answer")
    except Exception as _exc:
        logger.warning("Could not read the alert outcomes of SIEM '%s'", siem.get('label'), exc_info=True)
        sync_runs.step_failed("Alert outcomes", _exc)
    _read_exception_lists(db, client_id, siem, siem_id, spaces, checking["rules"], kurl, token, reads)


def _record_space_fetch(db, siem_id: str, space: str, diag: dict) -> None:
    """``record_space_fetch`` for Diagnostics; never fails the sync."""
    try:
        db.record_space_fetch(siem_id, space, diag)
    except Exception:
        logger.warning("Could not record how the fetch of space '%s' went", space, exc_info=True)


def run_elastic_sync(client_id: str, force_mapping: bool = False, only_siem_id: str | None = None,
                     only_space: str | None = None, on_rules=None, checks: bool = True):
    """Per-tenant Elastic detection-rule sync.

    ``client_id`` is **required**. Detection rules live in the tenant's own
    DuckDB file (one per client) since 4.1.13 — there is no shared
    ``detection_rules`` table any more, so a sync MUST be scoped to a single
    tenant. Triggers: manual ``Sync`` button, ``promote-rule`` post-action
    refresh, ``deploy-sigma`` post-action refresh, the opt-in maintenance window (#82, app.services.maintenance),
    and a simulation's start and the end of its replay, for its own destination only (#118,
    app.services.sim.client). There is no other scheduled or background sync.

    Flow:
      1. Resolve ``client_siem_map`` rows for this client → ``{siem_id: {spaces}}``.
      2. Enter ``tenant_context_for(client_id)`` so every ``db.get_connection()``
         call routes to that client's DuckDB file.
      3. For each mapped SIEM, hit ``{base_url}/s/{space}`` (one call per
         space — ``elastic_helper.fetch_detection_rules`` already does this).
      4. ``save_audit_results`` / ``reconcile_rules_for_siem_space`` /
         ``delete_rules_for_spaces`` all write to the tenant DB because the
         context is active.

    ``force_mapping=True`` clears the per-pattern mapping cache so a
    re-check actually re-hits Elastic.

    ``only_siem_id``/``only_space`` (both required together): narrow the
    sync to this one linked destination instead of every (siem, space) pair
    the client maps to. For a slow or heavily-loaded Elastic, syncing one
    destination at a time avoids paying the cost of every other linked
    destination just to refresh one.

    One sync of a client runs at a time (``sync_gate``): asked for while another is running, this one
    waits for it to end and then runs, and the wait is a step of its own.

    Two stages, one run (decided 2026-11-27, D1): the rules first (read, scored, saved, their history and
    origins), so Rule Health is up to date as soon as they are, then the checks of them (Rule Monitoring
    and Rule Tuning: Elasticsearch's data, the alerts, the exception lists, GitLab, Elastic's validator).
    ``on_rules(count)`` is called between the two, for whoever watches the sync (its tracker). It returns
    once both are done, as before.

    ``checks=False`` runs the first stage only (decided 2026-12-04, 7.2.0): Rule Health's Sync, which people
    press to get a rule made in Kibana into TIDE. The rules are read, mapped, scored and saved, backed up to
    GitLab, and Rule Monitoring worked out again from what the last checks found; nothing asks Elasticsearch
    for its data, the alerts, the exception lists, GitLab's issues or Elastic's validator. Run checks
    (Rule Monitoring, Rule Tuning), the maintenance window and a simulation run both stages.
    """
    from app.services import sync_gate, sync_runs
    with sync_gate.turn(client_id) as waited:
        if waited >= sync_gate.NOTED_S:
            sync_runs.timed("Waiting for another sync of this client", waited * 1000)
        return _sync_rules(client_id, force_mapping, only_siem_id, only_space, on_rules, checks)


def _sync_rules(client_id: str, force_mapping: bool = False, only_siem_id: str | None = None,
                only_space: str | None = None, on_rules=None, checks: bool = True):
    """``run_elastic_sync``'s work, once it is this sync's turn."""
    if not client_id:
        raise ValueError(
            "run_elastic_sync requires client_id — detection rules are "
            "per-tenant since 4.1.13. Pass the active tenant's client_id."
        )
    # Determine the app directory (where elastic_helper.py lives)
    # sync.py is at: app/services/sync.py
    # So: dirname(sync.py) -> app/services, dirname again -> app
    services_dir = os.path.dirname(os.path.abspath(__file__))
    app_dir = os.path.dirname(services_dir)  # This is 'app'
    project_root = os.path.dirname(app_dir)   # This is the project root
    
    # Add app directory to path so 'import log' and 'import elastic_helper' work
    if app_dir not in sys.path:
        sys.path.insert(0, app_dir)
    
    try:
        # Change to app dir so relative imports in elastic_helper work
        original_cwd = os.getcwd()
        os.chdir(app_dir)
        reads = None        # the sync's side-by-side reads, once it starts asking; closed in the finally

        try:
            import time as _time
            import elastic_helper
            from app.services import sync_runs
            from app.services.database import RULE_REMOVED_NOT_LINKED, get_database_service
            from app.services.tenant_manager import (
                resolve_tenant_db_path, set_tenant_context, get_tenant_db_path,
            )

            db = get_database_service()

            # Resolve this client's mapped (siem_id, space) pairs FIRST so we
            # fail fast with a clear message if the tenant has no SIEMs
            # linked. Done outside the tenant context because
            # ``client_siem_map`` is shared catalog data.
            pairs = db.get_client_siem_scopes(client_id) or []
            if not pairs:
                logger.warning(
                    f"Per-client sync: client {client_label(client_id)} has no "
                    f"client_siem_map rows — nothing to sync."
                )
                return 0
            client_scope: dict[str, set[str]] = {}
            for sid, sp in pairs:
                client_scope.setdefault(sid, set()).add(sp)
            # The client's full set of linked (siem, space) pairs, independent of
            # ``only_siem_id``/``only_space`` below — the orphan sweep further down
            # MUST compare against every pair the client actually has linked, not
            # just the one being fetched this run, or it deletes every other
            # destination's rules as "no longer mapped".
            full_client_scope = {sid: set(spset) for sid, spset in client_scope.items()}

            if only_siem_id and only_space:
                if only_siem_id in client_scope and only_space in client_scope[only_siem_id]:
                    client_scope = {only_siem_id: {only_space}}
                else:
                    logger.warning(
                        f"Per-client sync: requested scope SIEM {siem_label(only_siem_id)} "
                        f"space={only_space!r} is not linked to client {client_label(client_id)} — nothing to sync."
                    )
                    return 0

            # Resolve the tenant's DB file and pin it as the current
            # contextvar so every subsequent ``db.get_connection()`` call
            # inside this function (and inside ``elastic_helper`` callbacks)
            # routes to the tenant's DuckDB file. There is no shared
            # ``detection_rules`` table any more (4.1.13) — every read /
            # write below MUST hit the tenant DB.
            from app.config import get_settings as _get_settings
            _tenant_path = resolve_tenant_db_path(client_id, _get_settings().data_dir)
            if not _tenant_path:
                logger.error(
                    f"Per-client sync: client {client_label(client_id)} has no tenant "
                    f"DB file registered (clients.db_filename is NULL or "
                    f"file missing). Re-create the tenant via the "
                    f"Management page."
                )
                return 0
            _prev_tenant_path = get_tenant_db_path()
            set_tenant_context(_tenant_path)
            logger.info(f"Starting Elastic sync for client {client_label(client_id)} → {_tenant_path}")
            _t_start = _time.perf_counter()
            with sync_runs.step("Getting ready", "baseline rule references, search times, scoring points"):
                try:
                    result = db.normalize_baseline_rule_refs(client_id=client_id)
                    if result.get("changed") or result.get("ambiguous"):
                        logger.info("Baseline rule identity normalization: %s", result)
                except Exception:
                    logger.warning("Baseline rule identity normalization failed", exc_info=True)

                # Recent search durations per rule, for the search-time median. Field mappings come from the
                # per-SIEM field catalogue; ``force_mapping`` refreshes it instead of re-asking for every rule.
                search_history = db.get_search_time_history()
                scoring_weights = db.get_client_scoring(client_id)["weights"]
            if force_mapping:
                logger.info("[perf] Force mapping enabled — refreshing the field catalogue for every index pattern")

            # Active SIEMs filtered to this tenant's mappings: Elastic ones read through Kibana, Wazuh
            # ones through their manager and indexer (_fetch_wazuh). Nothing reads the other kinds yet.
            from app.services.siem_kinds import is_elastic, is_wazuh
            siems = [
                s for s in db.list_siem_inventory()
                if s.get("is_active") and s.get("id") in client_scope and (is_elastic(s) or is_wazuh(s))
            ]
            if not siems:
                logger.warning(
                    f"Per-client sync: client {client_label(client_id)} maps to "
                    f"{len(client_scope)} SIEM(s), but none are active "
                    f"in siem_inventory — nothing to sync."
                )
                return 0
            logger.info(
                f"Per-client sync: client {client_label(client_id)} → "
                f"{len(siems)} SIEM(s), "
                f"{sum(len(v) for v in client_scope.values())} "
                f"(siem,space) pair(s)."
            )

            _t_fetch = _time.perf_counter()
            import pandas as _pd
            from app.services import side_by_side
            # What the sync asks Kibana and Elasticsearch that needs no other answer first is asked side by
            # side (TIDE_SYNC_PARALLEL at once; 1 is one after another, as before). Closed in the finally below.
            reads = side_by_side.Reads()
            frames = []
            # Track per-SIEM the spaces we attempted to sync, so the
            # subtractive-delete pass can be scoped per-SIEM. Two SIEMs
            # can share a space name so a global "this space is empty"
            # check is unsafe — it would delete the other SIEM's rules.
            siem_spaces_attempted: dict = {}
            siem_spaces_synced: dict = {}
            # Per-SIEM per-space diagnostics from elastic_helper. Used by
            # the mirror-sync passes below to skip rule deletion in any
            # (siem, space) where the fetch was incomplete (Kibana
            # outage, transient 5xx, network drop). Clean fetch ==
            # authoritative source of truth; partial fetch == preserve.
            siem_diagnostics: dict = {}
            to_check: list = []     # each Elastic SIEM read, for the second stage's checks (_check_siem)
            for siem in siems:
                if is_wazuh(siem):
                    if client_scope.get(siem["id"]):
                        with sync_runs.step(f"Wazuh: {siem.get('label')}", f"{len(client_scope[siem['id']])} destination(s)"):
                            _fetch_wazuh(db, client_id, siem, sorted(client_scope[siem["id"]]), scoring_weights, frames,
                                         siem_spaces_attempted, siem_spaces_synced, siem_diagnostics)
                    continue
                # Re-read to get the encrypted/raw token (list_siem_inventory omits it)
                full = db.get_siem_inventory_item(siem["id"]) or {}
                kurl = full.get("kibana_url") or siem.get("kibana_url")
                token = full.get("api_token_enc")
                es_url = full.get("elasticsearch_url") or siem.get("elasticsearch_url")
                # Only the spaces this client has linked for this SIEM,
                # sorted for stable log output.
                spaces = sorted(client_scope.get(siem["id"], set()))
                if not spaces:
                    # No client_siem_map row yet — bootstrap the picker
                    # cache via space_resolver and skip rule fetch.
                    try:
                        from app.services.space_resolver import (
                            resolve_discoverable_spaces, REASON_LIVE, REASON_PERSISTED,
                        )
                        discovered, reason = resolve_discoverable_spaces(
                            db, siem["id"],
                            kibana_url=kurl, api_token=token,
                            allow_live=True,
                        )
                    except Exception as _exc:  # noqa: BLE001
                        discovered, reason = set(), f"resolver_error:{_exc!r}"
                    if discovered:
                        logger.info(
                            "Skipping rule fetch for SIEM '%s' — no "
                            "client_siem_map rows. Bootstrapped %d Kibana "
                            "space(s) via %s.",
                            siem.get("label"), len(discovered), reason,
                        )
                    else:
                        logger.info(
                            "Skipping SIEM '%s' — no client_siem_map rows "
                            "and space discovery returned nothing (reason=%s).",
                            siem.get("label"), reason,
                        )
                    continue
                if not (kurl and token and spaces):
                    logger.info(f"Skipping SIEM '{siem.get('label')}' \u2014 missing url/token/spaces")
                    continue
                siem_id = siem["id"]
                with sync_runs.step("Checking the spaces answer", f"{len(spaces)} space(s) of {siem.get('label')}"):
                    spaces, slow = _reachable_spaces(db, elastic_helper, siem, kurl, token, spaces, reads)
                if not spaces:
                    continue
                # Which of Elastic's per-version builds of its rules this SIEM gets (Rule Health's
                # Upstream column compares its rules with those).
                version = None
                with sync_runs.step("Elastic version"):
                    try:
                        version = elastic_helper.kibana_version(kurl, token)
                        db.record_siem_version(siem_id, version)
                    except Exception:
                        logger.warning("Could not read the Elastic version of SIEM '%s'", siem.get("label"), exc_info=True)
                # A destination here that takes its colour from Kibana (#132) gets it again.
                with sync_runs.step("Kibana space colours"):
                    try:
                        from app.services.space_resolver import refresh_kibana_colors
                        refresh_kibana_colors(db, client_id, siem_id, kibana_url=kurl, api_token=token, version=version)
                    except Exception:
                        logger.warning("Could not read the space colours of SIEM '%s'", siem.get("label"), exc_info=True)
                siem_spaces_attempted[siem_id] = set(spaces)
                siem_search_history = {
                    (rid, sp): samples for (rid, sid, sp), samples in search_history.items() if sid == siem_id
                }
                logger.info(
                    f"Fetching from SIEM '{siem.get('label')}' (siem_id={siem_id}) "
                    f"@ {kurl} spaces={spaces}"
                )
                try:
                    from app.services.data_freshness import DataFreshness, FieldData, IngestDelay, client_hours
                    from app.services.mapping_catalogue import MappingCatalogue
                    # The newest events only where a verdict could have changed since, unless forced. They,
                    # the ingest delay and the fields with data are the checks' (``later``), after the save.
                    freshness = DataFreshness(db, siem_id, hours_for=client_hours(db, client_id, siem_id), force=force_mapping)
                    field_data, delay = FieldData(db, siem_id), IngestDelay(db, siem_id)
                    later: list = []
                    siem_df = elastic_helper.fetch_detection_rules(
                        kibana_url=kurl,
                        api_key=token,
                        spaces=spaces,
                        check_mappings=True,
                        catalogue=MappingCatalogue(db, siem_id),
                        elasticsearch_url=es_url,
                        force_catalogue=force_mapping,
                        search_time_history=siem_search_history,
                        weights=scoring_weights,
                        siem_label=siem.get('label') or '',
                        freshness=freshness,
                        field_data=field_data,
                        ingest_delay=delay,
                        reads=reads,
                        later=later,
                    )
                    to_check.append({"siem": siem, "siem_id": siem_id, "kurl": kurl, "token": token, "spaces": spaces,
                                     "rules": siem_df, "later": later,
                                     "checks": (("Newest events", freshness), ("Fields with data", field_data),
                                                ("Ingest delay", delay))})
                    # Pull per-space drift diagnostics so the subtractive
                    # passes below can be skipped for any (siem, space) where
                    # the fetch was incomplete (e.g. Kibana outage mid-sync).
                    diag = {}
                    try:
                        diag = elastic_helper.last_sync_diagnostics.get(
                            id(siem_df), {}
                        ) or elastic_helper.last_sync_diagnostics.get(
                            (kurl.rstrip('/'), tuple(sorted(spaces))), {}
                        )
                    except Exception:
                        diag = {}
                    siem_diagnostics[siem_id] = diag
                    if siem_df is not None and not siem_df.empty:
                        # Stamp every row with its originating siem_id BEFORE
                        # frames get concatenated. save_audit_results requires
                        # this to satisfy the (rule_id, siem_id, space) PK.
                        siem_df = siem_df.copy()
                        siem_df['siem_id'] = siem_id
                        siem_spaces_synced[siem_id] = set(
                            siem_df['space_id'].dropna().unique()
                        ) if 'space_id' in siem_df.columns else set()
                        frames.append(siem_df)
                    else:
                        siem_spaces_synced[siem_id] = set()
                except Exception as e:
                    logger.error(f"Fetch failed for SIEM '{siem.get('label')}': {e}")
                    siem_diagnostics[siem_id] = {}
                _record_slow_spaces(db, siem, slow, siem_diagnostics.get(siem_id) or {})

            df = _pd.concat(frames, ignore_index=True) if frames else _pd.DataFrame()

            if df is not None and not df.empty:
                _t_save = _time.perf_counter()
                logger.info(f"[perf] fetch_detection_rules (per-SIEM) completed in {(_t_save - _t_fetch)*1000:.0f}ms")
                audit_records = df.to_dict('records')

                # Changes Kibana made but TIDE couldn't record (pending_actions, #83, #88): a new rule id
                # or a restore is finished before saving, which would otherwise add the rule as new and
                # deprecate the old row; a move after, since linking needs the target's row.
                from app.services import pending_actions
                # Only the rules that are new or changed are written in full; the rest keep their JSON and get
                # the values that change without them (database.save_audit_results).
                written: list = []
                with sync_runs.step("Saving rules", f"{len(audit_records)} rules") as _s:
                    pending_actions.finish_for_sync(db, client_id, audit_records, "before_save")
                    count = db.save_audit_results(audit_records, client_id=client_id, changed=written)
                    pending_actions.finish_for_sync(db, client_id, audit_records, "after_save")
                    _s["note"] = f"{len(audit_records)} rules, {len(written)} new or changed"
                with sync_runs.step("Search times"):
                    try:
                        db.record_search_time_samples([
                            {**rec["search_sample"], "siem_id": rec.get("siem_id")}
                            for rec in audit_records if isinstance(rec.get("search_sample"), dict)
                        ])
                    except Exception as _exc:
                        logger.warning("Failed to record rule search-time samples", exc_info=True)
                        sync_runs.step_failed("Search times", _exc)
                logger.info(f"[perf] save_audit_results completed in {(_time.perf_counter() - _t_save)*1000:.0f}ms")
                logger.info(f"[perf] Total sync time: {(_time.perf_counter() - _t_start)*1000:.0f}ms")

                # Bootstrap lifecycle history for newly synced rules
                with sync_runs.step("Rule history"):
                    try:
                        db.bootstrap_rule_history_bulk(audit_records, client_id)
                        logger.info("Bootstrapped rule lifecycle history from Elastic metadata")
                    except Exception as _exc:
                        logger.warning(f"Failed to bootstrap rule history: {_exc!r}")
                        sync_runs.step_failed("Rule history", _exc)
                
                # --- Mirror-Kibana sync (drift-aware) ---
                # For each (siem_id, space):
                #   * Clean fetch (advertised total == fetched count):
                #       - Empty space → delete all rows for that (siem, space)
                #         via delete_rules_for_spaces (existing helper).
                #       - Non-empty space → reconcile_rules_for_siem_space()
                #         removes any DB row whose rule_id was not in the
                #         fetched set (rule deleted in Kibana since last sync).
                #   * Incomplete fetch (drift > 0, or page-fetch error):
                #       - Preserve existing rows, log WARN. Per Consideration 2
                #         in the plan: a Kibana outage must not cascade into
                #         row deletions on the TIDE side.
                _t_step = _time.perf_counter()
                for siem_id, attempted in siem_spaces_attempted.items():
                    diag = siem_diagnostics.get(siem_id, {}) or {}
                    synced = siem_spaces_synced.get(siem_id, set())
                    siem_name = next(
                        (s.get('label', '?') for s in siems if s.get('id') == siem_id),
                        '?',
                    )
                    for space in attempted:
                        space_diag = diag.get(space)
                        # Missing diagnostic = the fetch never produced one
                        # (exception during fetch, network failure before page
                        # 1, etc.). Treat as incomplete — preserve.
                        if not space_diag:
                            logger.warning(
                                f"WARN sync incomplete for SIEM '{siem_name}' "
                                f"(siem_id={siem_id}) space '{space}' — no "
                                f"diagnostics returned; preserving existing rows."
                            )
                            continue
                        if not space_diag.get("complete"):
                            logger.warning(
                                f"WARN sync incomplete for SIEM '{siem_name}' "
                                f"(siem_id={siem_id}) space '{space}' — "
                                f"{space_diag.get('returned', space_diag.get('fetched', 0))}/"
                                f"{space_diag.get('total', '?')} rules; "
                                f"preserving existing rows."
                            )
                            _record_space_fetch(db, siem_id, space, space_diag)
                            continue
                        # Clean fetch — authoritative reconcile.
                        keep_ids = space_diag.get("rule_ids") or set()
                        # Cross-space creates can return a source rule_id in
                        # the fetch bookkeeping while the payload carries
                        # Elastic's generated destination id. Reconcile on
                        # the payload identity so the new production copy is
                        # not immediately marked deprecated.
                        for fetched in audit_records:
                            fetched_space = fetched.get("space") or fetched.get("space_id") or "default"
                            if fetched.get("siem_id") != siem_id or fetched_space != space:
                                continue
                            raw = fetched.get("raw_data") or {}
                            if isinstance(raw, str):
                                try:
                                    import json as _json
                                    raw = _json.loads(raw)
                                except Exception:
                                    raw = {}
                            if isinstance(raw, dict) and raw.get("id"):
                                keep_ids = set(keep_ids)
                                keep_ids.add(raw["id"])
                        if space in synced and keep_ids:
                            removed = db.reconcile_rules_for_siem_space(
                                siem_id=siem_id,
                                space=space,
                                keep_rule_ids=keep_ids,
                            )
                            if removed:
                                logger.info(
                                    f"Mirror sync: SIEM '{siem_name}' space "
                                    f"'{space}' removed {removed} orphan(s)."
                                )
                        else:
                            # Confirmed empty by Kibana — retain rows for
                            # baseline traceability and mark them deprecated.
                            logger.info(
                                f"Mirror sync: SIEM '{siem_name}' space "
                                f"'{space}' returned 0 rules (clean fetch); "
                                f"marking TIDE rows deprecated for that (siem, space)."
                            )
                            db.reconcile_rules_for_siem_space(
                                siem_id=siem_id,
                                space=space,
                                keep_rule_ids=set(),
                            )
                        _record_space_fetch(db, siem_id, space, space_diag)
                sync_runs.timed("Rules Kibana no longer has", (_time.perf_counter() - _t_step) * 1000)
                _t_step = _time.perf_counter()

                # ── Orphan-mapping sweep ────────────────────────────────
                # The mirror reconcile above only visits (siem_id, space)
                # pairs the operator currently has mapped in
                # ``client_siem_map``. When a mapping is removed (or a SIEM
                # is repointed at a different space), the rows previously
                # written under the OLD (siem_id, space) pair are NEVER
                # touched again — the per-pair fetch never runs, so neither
                # ``save_audit_results`` nor ``reconcile_rules_for_siem_space``
                # ever revisits them. They linger forever as ghost rules in
                # the tenant DB (the customer-reported "14 rules in DB but
                # only 7 in Kibana" symptom).
                #
                # This pass cleans them up: query DISTINCT (siem_id, space)
                # in the tenant's ``detection_rules`` and delete every pair
                # that is NOT in ``full_client_scope`` (this client's
                # complete current mappings — NOT ``client_scope``, which a
                # scoped sync narrows to just the destination being fetched;
                # comparing against that would delete every other
                # destination's rules as "no longer mapped"). Safe because:
                #   * The operator deliberately removed the mapping — these
                #     rows can never be refreshed by sync.
                #   * ``step_detections.rule_ref`` and
                #     ``applied_detections.detection_id`` are loose VARCHAR
                #     columns (no FK), so deleting from ``detection_rules``
                #     does NOT cascade and operator baseline mappings
                #     survive. A subsequent UI render shows the mapping as
                #     "Detached" via ``_resolve_rule_ref`` (see
                #     ``app/inventory_engine.py``).
                #   * Runs INSIDE the tenant context already pinned at the
                #     top of this function — no shared-DB writes possible.
                try:
                    with db.get_connection() as _ocon:
                        present_pairs = {
                            (sid, sp) for sid, sp in _ocon.execute(
                                "SELECT DISTINCT siem_id, space FROM detection_rules "
                                "WHERE siem_id IS NOT NULL AND space IS NOT NULL"
                            ).fetchall()
                        }
                        active_pairs = {
                            (sid, sp) for sid, spset in full_client_scope.items() for sp in spset
                        }
                        orphan_pairs = present_pairs - active_pairs
                        for o_sid, o_sp in orphan_pairs:
                            before = _ocon.execute(
                                "SELECT COUNT(*) FROM detection_rules "
                                "WHERE siem_id = ? AND space = ?",
                                [o_sid, o_sp],
                            ).fetchone()[0]
                            if not before:
                                continue
                            db.record_rule_removals(_ocon, "siem_id = ? AND space = ?", [o_sid, o_sp],
                                                    RULE_REMOVED_NOT_LINKED, client_id=client_id)
                            _ocon.execute(
                                "DELETE FROM detection_rules "
                                "WHERE siem_id = ? AND space = ?",
                                [o_sid, o_sp],
                            )
                            siem_name = next(
                                (s.get('label', '?') for s in siems if s.get('id') == o_sid),
                                o_sid[:8] if o_sid else '?',
                            )
                            logger.info(
                                f"Orphan sweep: client {client_label(client_id)} removed "
                                f"{before} rule(s) from siem='{siem_name}' "
                                f"siem_id={o_sid} space='{o_sp}' — pair no longer "
                                f"in client_siem_map. Baseline mappings to these "
                                f"rule_ids are preserved (no FK cascade) and will "
                                f"render as 'Detached' in the UI."
                            )
                        if orphan_pairs:
                            _ocon.execute("CHECKPOINT")
                except Exception as _orphan_exc:  # noqa: BLE001
                    # Never let the orphan sweep break the sync return path.
                    logger.error(
                        f"Orphan sweep failed for client {client_label(client_id)}: "
                        f"{type(_orphan_exc).__name__}: {_orphan_exc}"
                    )
                    sync_runs.step_failed("Removing rules of unlinked destinations", _orphan_exc)
                sync_runs.timed("Rules of unlinked destinations", (_time.perf_counter() - _t_step) * 1000)

                # Score history of rules that are gone (removed above, or deleted/re-created in
                # Kibana) can never be shown again: drop it rather than let the file grow.
                with sync_runs.step("Score history clean-up"):
                    try:
                        pruned = db.prune_orphan_score_history()
                        if pruned:
                            logger.info(f"Removed {pruned} score-history row(s) of deleted rules for client {client_label(client_id)}")
                    except Exception as _prune_exc:  # noqa: BLE001
                        logger.error(f"Score-history prune failed for client {client_label(client_id)}: {_prune_exc}")
                        sync_runs.step_failed("Score history clean-up", _prune_exc)

                # Rules seen for the first time: note the Elastic or Sigma rule each came from.
                from app.services import rule_origins
                with sync_runs.step("Rule origins") as _s:
                    matched = rule_origins.backfill_tenant(db, client_id)
                    _s["note"] = f"{matched} matched" if matched else ""
                if matched:
                    logger.info(f"Matched {matched} rule(s) to their Elastic or Sigma origin for client {client_label(client_id)}")

                # ── The first stage ends: the rules are as Kibana has them, and Rule Health shows them now.
                # The second stage checks them (Rule Monitoring and Rule Tuning): Elasticsearch's data,
                # the alerts, the exception lists, GitLab and Elastic's validator. Still this one run.
                _rules_ms = (_time.perf_counter() - _t_start) * 1000
                logger.info(f"[perf] Rules up to date in {_rules_ms:.0f}ms; checking them")
                sync_runs.timed("Rules up to date", _rules_ms, f"{count} rules; the checks follow" if checks else f"{count} rules")
                if on_rules is not None:
                    try:
                        on_rules(count)
                    except Exception:  # noqa: BLE001 - only what the person watching is told
                        logger.warning("Could not say the rules are up to date", exc_info=True)
                if checks:
                    with sync_runs.checking():
                        for checking in to_check:
                            _check_siem(db, client_id, checking, reads)

                # The client's GitLab backup project, for the destinations this sync covered: before
                # Rule Monitoring's refresh, so a backup file put back to Kibana's version shows now.
                synced_scopes = {(sid, sp) for sid, sps in client_scope.items() for sp in sps}
                with sync_runs.step("GitLab backup"):
                    try:
                        from app.services import gitlab_backup
                        backed = gitlab_backup.after_sync(db, client_id, synced_scopes)
                        if backed and backed["status"] == "failed":
                            sync_runs.step_failed("Backing up rules to GitLab", backed["message"])
                        elif backed:
                            logger.info(f"GitLab backup for client {client_label(client_id)}: "
                                        f"{' '.join([backed['message'], *(backed.get('notes') or [])])}")
                    except Exception as _backup_exc:  # noqa: BLE001 - the sync carries on
                        logger.error(f"GitLab backup failed for client {client_label(client_id)}: {_backup_exc}")
                        sync_runs.step_failed("Backing up rules to GitLab", _backup_exc)

                if checks:
                    with sync_runs.checking():
                        # The GitLab issues raised from Rule Monitoring and still shown there: their state now.
                        # Quiet when GitLab doesn't answer; they keep what TIDE had.
                        with sync_runs.step("GitLab issues"):
                            try:
                                from app.services import gitlab_issues
                                gitlab_issues.after_sync(db, client_id)
                            except Exception:  # noqa: BLE001 - the sync carries on
                                logger.warning(f"GitLab issues not refreshed for client {client_label(client_id)}", exc_info=True)

                        # Elastic's own validator on the custom rules whose query, indexes or fields changed (#7).
                        with sync_runs.step("Elastic's validator") as _s:
                            try:
                                from app.services import elastic_validator
                                elastic_ids = {s["id"] for s in siems if is_elastic(s)}
                                checked = elastic_validator.check_synced(
                                    db, client_id, {(sid, sp) for sid, sp in synced_scopes if sid in elastic_ids})
                                _s["note"] = f"{checked['checked']} of {checked['rules']} custom rules checked"
                                if checked["checked"]:
                                    logger.info(f"Elastic's validator checked {checked['checked']} of {checked['rules']} custom "
                                                f"rules for client {client_label(client_id)}: {checked['problems']} problems")
                            except Exception as _elastic_exc:  # noqa: BLE001 - the sync carries on
                                logger.warning(f"Elastic's validator didn't run for client {client_label(client_id)}", exc_info=True)
                                sync_runs.step_failed("Elastic's validation", _elastic_exc)

                # What needs action in the destinations this sync covered (Rule Monitoring).
                from app.services import rule_issues
                with sync_runs.step("Rule Monitoring") as _s:
                    found = rule_issues.refresh_tenant(db, client_id, scopes=synced_scopes)
                    _s["note"] = f"{found['open']} open findings" if found else ""

                logger.info(f"Synced {count} rules from {len(siems)} SIEM(s) into tenant DB for client {client_label(client_id)}")
                return count
            else:
                # No rules returned from Elastic — this is likely a connectivity or auth issue.
                # DO NOT delete existing rules — preserve the baseline to avoid data loss.
                logger.warning("No rules fetched from any SIEM — preserving existing rules in database. "
                               "Check each SIEM's settings and its destinations in the Management page.")
                return 0
        finally:
            if reads is not None:
                reads.close()       # waits for a read still being made; drops any not yet started
            os.chdir(original_cwd)
            # Restore the previous tenant DB context (None unless this sync
            # was nested inside an existing tenant scope). Always runs even
            # if the body raised — keeps the contextvar from leaking the
            # tenant DB path into the next request handled by this thread.
            try:
                from app.services.tenant_manager import set_tenant_context as _stc
                _stc(_prev_tenant_path) if '_prev_tenant_path' in locals() else _stc(None)
            except Exception:
                pass
            
    except Exception as e:
        logger.error(f"Elastic sync failed: {e}")
        import traceback
        logger.error(traceback.format_exc())
        return -1


async def trigger_sync(client_id: str, force_mapping: bool = False, only_siem_id: str | None = None,
                       only_space: str | None = None, run_id: str | None = None, on_turn=None, on_rules=None,
                       checks: bool = True):
    """Async wrapper around :func:`run_elastic_sync`.

    ``client_id`` is **required** (per-tenant since 4.1.13). Runs the sync
    in a thread pool so the FastAPI event loop stays responsive.
    ``only_siem_id``/``only_space``: see :func:`run_elastic_sync`. ``run_id`` (the run's id in
    sync_history) is stamped on every log line the sync writes on its worker thread. ``on_turn`` is
    called if the sync had to wait for another of its client and its turn has now come (``sync_gate``);
    ``on_rules(count)`` once its rules are up to date and its checks begin; ``checks=False``, the rules only.
    """
    if not client_id:
        raise ValueError(
            "trigger_sync requires client_id — detection rules are "
            "per-tenant since 4.1.13."
        )
    import asyncio
    loop = asyncio.get_event_loop()
    from app.services.log_context import run_context

    def _run():
        from app.services import sync_gate
        with run_context(run_id or "-", client_id), sync_gate.telling(on_turn):
            return run_elastic_sync(client_id=client_id, force_mapping=force_mapping,
                                    only_siem_id=only_siem_id, only_space=only_space, on_rules=on_rules,
                                    checks=checks)
    return await loop.run_in_executor(None, _run)
