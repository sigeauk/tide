"""What TIDE works out about each rule from its Kibana JSON, kept as columns of ``detection_rules``.

A rule's JSON is large (16 KB on average) and most of what TIDE asks of it is a handful of values:
its type, index patterns, schedule, whether Elastic installed it, what it matches. Reading those
from the JSON of every rule, every time, is what ran out of memory and made a sync slow. So they
are worked out once, when a rule is saved, by :func:`facts`, and kept beside the JSON in the
columns :data:`COLUMNS` names, keyed like the rule by ``(rule_id, siem_id, space)``.

- :func:`facts` is the one place they are worked out, and gives exactly what the JSON readers
  give (``rule_issues``, ``rule_origins``): the compare test (``test/cicd_rule_facts.py``) holds
  them to it, rule by rule.
- ``rule_content_hash`` is the hash of the rule's JSON as stored: what Kibana holds of it, and what
  TIDE resolved it searches. When it is the same as last time nothing about the rule changed, and
  the sync's save leaves its JSON as it is (``DatabaseService.save_audit_results``).
- ``rule_match_key`` decides duplicates: enabled rules in one space with the same key match the
  same events (``rule_issues.duplicate_findings``).
- What changes though the rule doesn't (:data:`KEPT`: TIDE's score breakdown, its field check
  lines, the search time it scored, and Kibana's run status) is kept in columns and left out of
  the stored JSON, so the JSON is written only when the rule changes. A rule read whole gets them
  back in its ``raw_data`` (:func:`whole`, by ``DatabaseService._row_to_rule``), where everything
  that reads a rule looks for them.
- Every writer of ``raw_data`` keeps them in step: the sync's save works them out as it writes;
  any other writer calls :func:`refresh` for the rules it wrote.
- ``rule_facts_version`` is :data:`FACTS_VERSION` once a row's facts are worked out. A row behind
  it (written before, or by an older TIDE) is worked out again from its stored JSON by
  :func:`fill`, which runs at start-up for every client, so a release that changes how a fact is
  worked out bumps :data:`FACTS_VERSION` and every rule is put right without a sync.
- Readers (Rule Monitoring, rule origins, alert counts, outcomes, tuning, exception lists, Elastic's
  validator) read facts with :func:`col_sql` and its kin, never the JSON: a row whose facts aren't
  worked out (start-up's fill failed) is read from its JSON instead, as before. :func:`ready` first
  makes sure the columns exist on the database being read.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

# 2: rule_field_results, rule_updated, rule_severity; 3: rule_match_key's index_key; 4: what changes though
# the rule doesn't is kept in its columns only (KEPT), and rule_content_hash is of the JSON as stored;
# 5: a Wazuh rule's rule_severity is the band of its level (its JSON has no severity)
FACTS_VERSION = 5

# (column, DuckDB type, pandas dtype). Lists and objects are kept as JSON text, as the readers had
# them from the JSON.
COLUMNS: Tuple[Tuple[str, str, str], ...] = (
    ("rule_facts_version", "INTEGER", "Int64"),
    ("rule_content_hash", "VARCHAR", "string"),        # the rule's JSON as stored (without the KEPT values), as a hash
    ("rule_object_id", "VARCHAR", "string"),           # $.id, Kibana's saved-object id
    ("rule_prebuilt", "BOOLEAN", "boolean"),           # installed by Kibana as one of Elastic's prebuilt rules
    ("rule_version", "INTEGER", "Int64"),              # $.version, the Elastic version it carries
    ("rule_created", "VARCHAR", "string"),             # $.created_at, as Kibana wrote it
    ("rule_index", "VARCHAR", "string"),               # $.index as JSON: null with none, [] for an empty list
    ("rule_data_view", "VARCHAR", "string"),           # $.data_view_id
    ("rule_interval", "VARCHAR", "string"),            # $.interval
    ("rule_from", "VARCHAR", "string"),                # $.from, its look-back
    ("rule_timestamp_override", "VARCHAR", "string"),  # $.timestamp_override
    ("rule_override_fallback_off", "BOOLEAN", "boolean"),   # $.timestamp_override_fallback_disabled
    ("rule_exceptions", "VARCHAR", "string"),          # $.exceptions_list as JSON
    ("rule_building_block", "BOOLEAN", "boolean"),     # $.building_block_type is set
    ("rule_custom", "BOOLEAN", "boolean"),             # $.custom: a Wazuh rule of the client's own
    ("rule_tags", "VARCHAR", "string"),                # $.tags as JSON
    ("rule_match_key", "VARCHAR", "string"),           # what decides which events it matches, as a hash
    ("rule_last_run", "VARCHAR", "string"),            # $.execution_summary.last_execution as JSON
    ("score_detail", "VARCHAR", "string"),             # TIDE's score breakdown (moved out of raw_data)
    ("rule_field_results", "VARCHAR", "string"),       # $.results as JSON: TIDE's field check lines
    ("rule_updated", "VARCHAR", "string"),             # $.updated_at, as Kibana wrote it
    ("rule_severity", "VARCHAR", "string"),            # $.severity; a Wazuh rule's, the band of its $.level
    ("rule_search_time", "BIGINT", "Int64"),           # $.search_time: the search time (ms) its score was worked out on
)
NAMES = tuple(c for c, _t, _d in COLUMNS)
# What changes though the rule doesn't, as (its key in a rule's JSON read whole, the column it is kept in):
# TIDE's own score breakdown, field check lines and scored search time, and Kibana's run status. The stored
# JSON has none of them, so a sync writes a rule's JSON only when the rule changed; ``whole`` puts them back.
KEPT = (("score_detail", "score_detail"), ("results", "rule_field_results"),
        ("search_time", "rule_search_time"), ("execution_summary", "rule_last_run"))
KEPT_KEYS = tuple(k for k, _c in KEPT)
KEPT_NAMES = tuple(c for _k, c in KEPT)
# What is worked out from the stored JSON alone (``facts``): every column but the version and the KEPT ones.
FACT_NAMES = tuple(n for n in NAMES if n != "rule_facts_version" and n not in KEPT_NAMES)
# The facts version each column was first worked out at: a row behind it reads the JSON instead (col_sql).
SINCE = {**{n: 1 for n in NAMES}, "rule_field_results": 2, "rule_updated": 2, "rule_severity": 2,
         "rule_match_key": 3,        # 3: no index patterns at all isn't an empty list of them (index_key)
         "rule_search_time": 4, "rule_content_hash": 4}

# What decides which events a rule matches, beside its type, language, query and index patterns
# (#78). Exceptions, schedule, severity and name don't. rule_issues' duplicate check reads these too.
MATCH_FIELDS = ("data_view_id", "filters", "saved_id", "threshold", "new_terms_fields", "history_window_start",
                "threat_index", "threat_query", "threat_mapping", "threat_language", "machine_learning_job_id",
                "anomaly_threshold", "event_category_override", "tiebreaker_field", "timestamp_field")
# Values of the JSON kept as columns before the facts (database.rule_json_keys); fill keeps them in step too.
KEY_COLUMNS = ("kibana_rule_id", "rule_language", "rule_type", "rule_updated_at")
BATCH = 250                             # rules worked out at a time by fill


# ── one rule ────────────────────────────────────────────────────────────

def _json(value: Any) -> Optional[str]:
    """A value as the JSON readers had it (DuckDB's ``json_extract``: compact, keys as written); None for none."""
    return None if value is None else json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)


def _text(value: Any) -> Optional[str]:
    """A value as ``json_extract_string`` gave it: a string's text, None for none, anything else as JSON."""
    return value if isinstance(value, str) or value is None else _json(value)


def _flag(value: Any) -> bool:
    """A value as rule_issues read a flag: true only for true or the text "true"."""
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _sql_true(value: Any) -> bool:
    """A value as ``COALESCE(TRY_CAST(json_extract_string(...) AS BOOLEAN), false)`` reads it."""
    text = _text(value)
    return text is not None and text.lower() in ("true", "t", "1", "yes", "y")


def is_prebuilt(raw: Dict[str, Any]) -> bool:
    """Installed by Kibana as one of Elastic's prebuilt rules, as ``rule_origins.PREBUILT_SQL`` reads it:
    ``immutable`` true (before Elastic 8.16), or ``rule_source.type`` external (since)."""
    source = raw.get("rule_source")
    return _sql_true(raw.get("immutable")) or (isinstance(source, dict) and _text(source.get("type")) == "external")


def _version(value: Any) -> Optional[int]:
    """``TRY_CAST(json_extract_string(...) AS INTEGER)``: a whole number (spaces trimmed, a decimal
    rounded half away from zero, as DuckDB does), None when it isn't one or is beyond INTEGER."""
    text = _text(value)
    if text is None:
        return None
    try:
        number = float(text.strip())
    except ValueError:
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    whole = int(abs(number) + 0.5) * (1 if number >= 0 else -1)
    return whole if -2 ** 31 <= whole < 2 ** 31 else None


def _norm(value: Any) -> Optional[str]:
    """A match setting as compared: JSON with objects' keys sorted; None for none (rule_issues._norm_json)."""
    return None if value is None else json.dumps(value, sort_keys=True)


def index_key(index: Any) -> Optional[Tuple[str, ...]]:
    """A rule's index patterns as duplicates compare them: sorted, or None when it has none at all, which
    searches its space's default indexes, unlike an empty list, which searches every index (#129)."""
    return tuple(sorted(str(i) for i in index if i)) if isinstance(index, list) else None


def match_parts(raw: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    """What decides which events a rule matches, as rule_issues.duplicate_findings compares it: (type,
    language, query with its whitespace closed up, index patterns (index_key), the match settings). None
    when it has neither a query nor a setting, which is never compared."""
    query = re.sub(r"\s+", " ", str(_text(raw.get("query")) or "")).strip()
    patterns = index_key(raw.get("index"))
    settings = tuple(_norm(raw.get(f)) for f in MATCH_FIELDS)
    if not query and not any(settings):
        return None
    return (_text(raw.get("type")) or "", _text(raw.get("language")) or "", query, patterns, settings)


def match_key(raw: Dict[str, Any]) -> Optional[str]:
    parts = match_parts(raw)
    return None if parts is None else hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:32]


def content_hash(raw: Dict[str, Any]) -> str:
    """A rule's JSON as stored, as a hash: everything but the KEPT values. That is what Kibana holds of the
    rule (its last change and revision among it) and what TIDE resolved it searches (a data view's index
    patterns and its note, its space's default indexes). The same hash: the stored JSON needs no writing."""
    held = {k: v for k, v in raw.items() if k not in KEPT_KEYS}
    return hashlib.sha256(json.dumps(held, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()[:32]


def _whole_number(value: Any) -> Optional[int]:
    try:
        return None if value is None or isinstance(value, bool) else int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def kept(raw: Dict[str, Any]) -> Dict[str, Any]:
    """The KEPT values of a rule's JSON read whole, by column, as each column holds them (None for none)."""
    detail = raw.get("score_detail")
    summary = raw.get("execution_summary")
    return {
        "score_detail": _json(detail) if isinstance(detail, dict) else None,
        "rule_field_results": _json(raw.get("results")),
        "rule_search_time": _whole_number(raw.get("search_time")),
        "rule_last_run": _json(summary.get("last_execution") if isinstance(summary, dict) else None),
    }


def stored(raw: Dict[str, Any]) -> Dict[str, Any]:
    """A rule's JSON as stored: without the KEPT values (the same dict when it has none)."""
    return {k: v for k, v in raw.items() if k not in KEPT_KEYS} if any(k in raw for k in KEPT_KEYS) else raw


def split(raw: Dict[str, Any], row: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """``(the JSON as stored, the KEPT values by column)`` of a rule's JSON as some writer left it: each
    KEPT value the JSON carries, else the one its column holds (``row``: the stored row's KEPT columns)."""
    carried = kept(raw)
    values = {column: (carried[column] if raw.get(key) is not None else (row or {}).get(column))
              for key, column in KEPT}
    return stored(raw), values


def _missing(value: Any) -> bool:
    """None, or what a DataFrame holds for none (NaN, NA)."""
    if value is None:
        return True
    try:
        return bool(value != value)
    except (TypeError, ValueError):
        return True


def whole(raw: Dict[str, Any], row: Any) -> Dict[str, Any]:
    """A rule's JSON as it is read whole: the stored JSON with the KEPT values back in it, from their columns
    in ``row`` (the rule's detection_rules row, as a mapping). A value the JSON itself still carries (a rule
    stored before they moved out, not yet reached by ``fill``) is left as it is; a column with none adds
    nothing. Whatever reads a rule's field check lines, score breakdown, search time or last run finds them
    here, as before they moved."""
    back: Dict[str, Any] = {}
    for key, column in KEPT:
        value = None if key in raw else row.get(column)
        if _missing(value):
            continue
        try:
            if key == "search_time":
                back[key] = int(value)
                continue
            found = json.loads(value) if isinstance(value, str) else value
        except (TypeError, ValueError):
            continue
        if key == "execution_summary":
            back[key] = {"last_execution": found}
        elif key != "score_detail" or isinstance(found, dict):
            back[key] = found
    return {**raw, **back} if back else raw


def _severity(raw: Dict[str, Any]) -> Optional[str]:
    """A rule's severity: Kibana's, or for a Wazuh rule, whose JSON has a level and no severity, the band
    of that level, as TIDE shows it everywhere else."""
    from app.services import wazuh
    given = _text(raw.get("severity"))
    if given or raw.get("type") != wazuh.RULE_TYPE:
        return given
    return wazuh.severity(raw.get("level"))


def facts(raw: Any) -> Dict[str, Any]:
    """Every fact (:data:`FACT_NAMES`) of one rule, from its JSON (a dict, or its text), stored or whole."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = None
    if not isinstance(raw, dict):
        raw = {}
    return {
        "rule_content_hash": content_hash(raw),
        "rule_object_id": _text(raw.get("id")),
        "rule_prebuilt": is_prebuilt(raw),
        "rule_version": _version(raw.get("version")),
        "rule_created": _text(raw.get("created_at")),
        "rule_index": _json(raw.get("index")),
        "rule_data_view": _text(raw.get("data_view_id")),
        "rule_interval": _text(raw.get("interval")),
        "rule_from": _text(raw.get("from")),
        "rule_timestamp_override": _text(raw.get("timestamp_override")),
        "rule_override_fallback_off": _flag(raw.get("timestamp_override_fallback_disabled")),
        "rule_exceptions": _json(raw.get("exceptions_list")),
        "rule_building_block": bool(_text(raw.get("building_block_type"))),
        "rule_custom": _flag(raw.get("custom")),
        "rule_tags": _json(raw.get("tags")),
        "rule_match_key": match_key(raw),
        "rule_updated": _text(raw.get("updated_at")),
        "rule_severity": _severity(raw),
    }


# ── reading them in SQL ─────────────────────────────────────────────────

def known_sql(value: str, json_sql: str, alias: str = "", since: int = 1) -> str:
    """SQL for a value of a ``detection_rules`` row: ``value`` (``{a}`` standing for the alias and its dot) for a
    row whose facts are worked out at version ``since`` or later, else ``json_sql``, the same value read from
    its JSON as before (``{raw}`` standing for raw_data). Start-up works every row out, so the JSON is read
    only if that failed. ``fill`` also keeps the key columns (KEY_COLUMNS) in step, so they read this way too."""
    a = f"{alias}." if alias else ""
    return (f"(CASE WHEN COALESCE({a}rule_facts_version, 0) >= {since} THEN {value.format(a=a)} "
            f"ELSE {json_sql.format(raw=a + 'raw_data')} END)")


def col_sql(name: str, json_sql: str, alias: str = "", fact: str = "") -> str:
    """SQL for one fact of a ``detection_rules`` row (``alias`` its table alias): its column (or ``fact``, an
    expression on it, ``{col}`` standing for it), or the same value from its JSON for a row whose facts aren't
    worked out at the version the column came at (known_sql)."""
    a = f"{alias}." if alias else ""
    value = (fact or "{col}").format(col=a + name).replace("{", "{{").replace("}", "}}")
    return known_sql(value, json_sql, alias, SINCE[name])


def object_id_sql(alias: str = "") -> str:
    """A rule's Kibana saved-object id (what its alerts carry as kibana.alert.rule.uuid)."""
    return col_sql("rule_object_id", "json_extract_string({raw}, '$.id')", alias)


def exceptions_sql(alias: str = "") -> str:
    """A rule's exception lists (``exceptions_list``) as JSON text."""
    return col_sql("rule_exceptions", "CAST(json_extract({raw}, '$.exceptions_list') AS VARCHAR)", alias)


def prebuilt_sql(alias: str = "") -> str:
    """Whether Kibana installed the rule as one of Elastic's prebuilt rules (``is_prebuilt``)."""
    return col_sql("rule_prebuilt",
                   "(COALESCE(TRY_CAST(json_extract_string({raw}, '$.immutable') AS BOOLEAN), false) "
                   "OR COALESCE(json_extract_string({raw}, '$.rule_source.type') = 'external', false))",
                   alias, fact="COALESCE({col}, false)")


def frame(rows: Sequence[Dict[str, Any]]):
    """A DataFrame of fact rows with each column's nullable dtype, so DuckDB reads its type right
    even when every value is empty."""
    import pandas as pd
    out = pd.DataFrame(list(rows))
    types = {name: dtype for name, _ddl, dtype in COLUMNS}
    for name in out.columns:
        if name == "rule_updated_at":
            out[name] = pd.Series(list(out[name]), index=out.index, dtype="datetime64[us]")
            continue
        dtype = types.get(name) or ("string" if name in ("rule_id", "siem_id", "space", "new_raw",
                                                         "kibana_rule_id", "rule_language", "rule_type") else None)
        if dtype:
            out[name] = pd.array(list(out[name]), dtype=dtype)
    return out


# ── stored rules ────────────────────────────────────────────────────────

_ready: set = set()     # database files whose detection_rules has every fact's column, this process


def ready(conn) -> None:
    """Make sure the database on ``conn`` has every fact's column on its detection_rules, before reading them.
    A database found with them all is remembered for the rest of the process (an in-memory one never is).
    One it has to add them to isn't, so it is looked at again next time: the transaction it added them in may
    be rolled back (Diagnostics' checks run in one). Start-up has usually added them. Rows it adds them to have
    no facts yet, so they are read from their JSON (col_sql). Quiet when it can't (no detection_rules yet, a
    read-only database)."""
    try:
        row = conn.execute("SELECT path FROM duckdb_databases() WHERE database_name = current_database()").fetchall()
        key = row[0][0] if row and row[0][0] else None
        if key and key in _ready:
            return
        have = {r[0] for r in conn.execute("SELECT column_name FROM duckdb_columns() WHERE table_name = 'detection_rules' "
                                           "AND database_name = current_database()").fetchall()}
        if not have:
            return
        if not set(NAMES + KEY_COLUMNS) <= have:
            ensure_columns(conn)
            return
    except Exception:  # noqa: BLE001 - see above
        logger.debug("Rule facts' columns not checked on this database", exc_info=True)
        return
    if key:
        _ready.add(key)


def ensure_columns(conn, table: str = "detection_rules") -> None:
    for name, ddl in [(n, d) for n, d, _t in COLUMNS] + [("kibana_rule_id", "VARCHAR"), ("rule_language", "VARCHAR"),
                                                          ("rule_type", "VARCHAR"), ("rule_updated_at", "TIMESTAMP")]:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {ddl}")


Key = Tuple[str, str, str]


# A row to work out again: behind FACTS_VERSION, or with a KEPT value back inside its JSON (written by an
# earlier release run after this one), which is newer than its column's. A row's facts can't be ahead of
# this TIDE's (an earlier release run after a later one): they are worked out again too.
_KEPT_PATHS = "[" + ", ".join(f"'$.{k}'" for k in KEPT_KEYS) + "]"
_STALE = (f"(COALESCE(d.rule_facts_version, 0) <> {FACTS_VERSION} "
          f"OR list_contains(json_exists(d.raw_data, {_KEPT_PATHS}), true))")


def _stale_keys(conn, table: str, keys: Optional[Iterable[Key]], force: bool) -> List[Key]:
    if keys is not None:
        wanted = sorted({(str(r), str(s), str(sp)) for r, s, sp in keys})
        if not wanted:
            return []
        rows = conn.execute(
            f"SELECT d.rule_id, d.siem_id, d.space FROM {table} d JOIN (SELECT unnest(?::VARCHAR[]) AS r, "
            f"unnest(?::VARCHAR[]) AS s, unnest(?::VARCHAR[]) AS sp) k ON d.rule_id = k.r AND d.siem_id = k.s "
            f"AND d.space = k.sp" + ("" if force else f" WHERE {_STALE}"),
            [[k[0] for k in wanted], [k[1] for k in wanted], [k[2] for k in wanted]]).fetchall()
    else:
        rows = conn.execute(f"SELECT d.rule_id, d.siem_id, d.space FROM {table} d"
                            + ("" if force else f" WHERE {_STALE}")).fetchall()
    return [(r[0], r[1], r[2]) for r in rows]


def fill(conn, keys: Optional[Iterable[Key]] = None, force: bool = False, table: str = "detection_rules") -> int:
    """Work out the facts of stored rules from their JSON: those behind FACTS_VERSION (of ``keys``, or
    all), or every one of ``keys`` with ``force``. A KEPT value still inside the JSON moves to its
    column, and the JSON is written again without it. In batches of BATCH rules, so no more than that
    many rules' JSON is held at once. Returns how many rules were worked out."""
    ensure_columns(conn, table)
    todo = _stale_keys(conn, table, keys, force)
    done = 0
    for at in range(0, len(todo), BATCH):
        part = todo[at:at + BATCH]
        rows = conn.execute(
            f"SELECT d.rule_id, d.siem_id, d.space, d.raw_data, {', '.join('d.' + n for n in KEPT_NAMES)} "
            f"FROM {table} d JOIN "
            f"(SELECT unnest(?::VARCHAR[]) AS r, unnest(?::VARCHAR[]) AS s, unnest(?::VARCHAR[]) AS sp) k "
            f"ON d.rule_id = k.r AND d.siem_id = k.s AND d.space = k.sp",
            [[k[0] for k in part], [k[1] for k in part], [k[2] for k in part]]).fetchall()
        from app.services.database import rule_json_keys
        out = []
        for rule_id, siem_id, space, raw_text, *columns in rows:
            try:
                raw = json.loads(raw_text) if isinstance(raw_text, str) else (raw_text or {})
            except ValueError:
                raw = {}
            raw = raw if isinstance(raw, dict) else {}
            stripped, values = split(raw, dict(zip(KEPT_NAMES, columns)))
            out.append({"rule_id": rule_id, "siem_id": siem_id, "space": space, **facts(stripped),
                        # the four values of the JSON kept as columns before the facts (rule_json_keys)
                        **dict(zip(KEY_COLUMNS, rule_json_keys(stripped))),
                        **values, "rule_facts_version": FACTS_VERSION,
                        # the JSON is written again only when a KEPT value moved out of it
                        "new_raw": json.dumps(stripped, default=str) if stripped is not raw else None})
        if not out:
            continue
        conn.register("rule_facts_src", frame(out))
        try:
            sets = ", ".join(f"{n} = f.{n}" for n in NAMES + KEY_COLUMNS)
            same_rule = f"{table}.rule_id = f.rule_id AND {table}.siem_id = f.siem_id AND {table}.space = f.space"
            conn.execute(f"UPDATE {table} SET {sets} FROM rule_facts_src f WHERE {same_rule}")
            # The JSON only where it changed: writing it costs far more than every other column together.
            if any(row["new_raw"] is not None for row in out):
                conn.execute(f"UPDATE {table} SET raw_data = CAST(f.new_raw AS JSON) FROM rule_facts_src f "
                             f"WHERE {same_rule} AND f.new_raw IS NOT NULL")
        finally:
            conn.unregister("rule_facts_src")
        done += len(out)
    return done


def refresh(conn, keys: Iterable[Key], table: str = "detection_rules") -> int:
    """Work out again the facts of the rules ``keys`` names, after their JSON was written other than by
    the sync's save (an edit kept in TIDE, a new rule id, an import). Never raises: the next start-up's
    :func:`fill` catches a rule it missed."""
    keys = list(keys or [])
    try:
        return fill(conn, keys, force=True, table=table)
    except Exception:  # noqa: BLE001 - see above
        logger.warning("Could not work out the facts of %d rule(s) again", len(keys), exc_info=True)
        return 0
