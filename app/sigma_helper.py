import os
import yaml
import re
import uuid
import logging
import json
from typing import List, Dict, Optional, Tuple
from dotenv import load_dotenv

load_dotenv()

# Configure logging
logger = logging.getLogger(__name__)

def log_info(msg): logger.info(msg)
def log_error(msg): logger.error(msg)
def log_debug(msg): logger.debug(msg)

# ─── Airgap fix: point pySigma at the local MITRE ATT&CK JSON ─────────
# Must run BEFORE any sigma.backends.elasticsearch import, because those
# modules trigger a lazy download of enterprise-attack.json via urllib.
MITRE_LOCAL_PATH = os.getenv(
    "MITRE_ATTACK_PATH", "/opt/repos/mitre/enterprise-attack.json"
)
if os.path.exists(MITRE_LOCAL_PATH):
    try:
        from sigma.data import mitre_attack as _mitre_mod
        _mitre_mod.set_url(MITRE_LOCAL_PATH)
        log_info(f"[SIGMA] Using local MITRE ATT&CK data: {MITRE_LOCAL_PATH}")
    except Exception as _e:
        log_error(f"[SIGMA] Failed to configure local MITRE data: {_e}")
else:
    log_info(f"[SIGMA] Local MITRE file not found at {MITRE_LOCAL_PATH}, "
             "pySigma will attempt a remote fetch (requires internet).")

# Sigma repository paths - check /opt/repos first (Docker), then fallback locations
SIGMA_REPO_PATH = os.getenv('SIGMA_REPO_PATH', '/opt/repos/sigma')

# Pipeline storage — inside the already-mounted data volume, so saved pipelines
# survive container restarts without requiring an extra volume mount.
# Default resolves to /app/data/sigma_pipelines/ (alongside tide.duckdb).
PIPELINE_DIR: str = os.path.join(
    os.path.dirname(os.getenv("DB_PATH", "/app/data/tide.duckdb")),
    "sigma_pipelines",
)

# Template storage for query post-processing pipelines (pySigma template type).
TEMPLATE_DIR: str = os.path.join(
    os.path.dirname(os.getenv("DB_PATH", "/app/data/tide.duckdb")),
    "sigma_templates",
)

# Cache for loaded rules
_rules_cache: Optional[List[Dict]] = None

# Whether backends have been warmed up
_backends_warmed: bool = False


def warm_up_backends() -> None:
    """
    Pre-import all Sigma backends & pipelines at startup so the first
    user conversion doesn't pay a multi-second cold-start penalty.
    Also instantiates each backend once to trigger any internal class-level
    initialisation (e.g. MITRE ATT&CK taxonomy loading).
    """
    global _backends_warmed
    if _backends_warmed:
        return

    log_info("[SIGMA] Warming up backends and pipelines …")

    # -- Backends --
    backend_classes = []
    try:
        from sigma.rule import SigmaRule  # noqa: F401
        from sigma.collection import SigmaCollection  # noqa: F401
        log_info("[SIGMA]   ✓ sigma.rule / sigma.collection")
    except Exception as e:
        log_error(f"[SIGMA]   ✗ sigma core: {e}")

    try:
        from sigma.backends.elasticsearch import LuceneBackend, EqlBackend, ESQLBackend
        backend_classes.extend([LuceneBackend, EqlBackend, ESQLBackend])
        log_info("[SIGMA]   ✓ elasticsearch backends (Lucene, EQL, ES|QL)")
    except Exception as e:
        log_error(f"[SIGMA]   ✗ elasticsearch backends: {e}")

    try:
        from sigma.backends.splunk import SplunkBackend
        backend_classes.append(SplunkBackend)
        log_info("[SIGMA]   ✓ splunk backend")
    except Exception as e:
        log_error(f"[SIGMA]   ✗ splunk backend: {e}")

    try:
        try:
            from sigma.backends.microsoft365defender import Microsoft365DefenderBackend  # noqa: F401
        except ImportError:
            from sigma.backends.microsoft365defender import KustoBackend  # noqa: F401
        log_info("[SIGMA]   ✓ microsoft365defender backend")
    except Exception as e:
        log_error(f"[SIGMA]   ✗ microsoft365defender backend: {e}")

    # Instantiate each backend once (forces class-level setup)
    for cls in backend_classes:
        try:
            cls()
        except Exception:
            pass  # some may require a pipeline — that's fine

    # -- Pipelines --
    try:
        from sigma.pipelines.sysmon import sysmon_pipeline  # noqa: F401
        log_info("[SIGMA]   ✓ sysmon pipeline")
    except Exception as e:
        log_error(f"[SIGMA]   ✗ sysmon pipeline: {e}")

    try:
        try:
            from sigma.pipelines.windows import windows_logsource_pipeline  # noqa: F401
        except ImportError:
            from sigma.pipelines.windows import windows_pipeline  # noqa: F401
        from sigma.pipelines.windows import windows_audit_pipeline  # noqa: F401
        log_info("[SIGMA]   ✓ windows pipelines")
    except Exception as e:
        log_error(f"[SIGMA]   ✗ windows pipelines: {e}")

    try:
        from sigma.pipelines.elasticsearch import ecs_windows  # noqa: F401
        log_info("[SIGMA]   ✓ ecs_windows pipeline")
    except Exception as e:
        log_error(f"[SIGMA]   ✗ ecs_windows pipeline: {e}")

    _backends_warmed = True
    log_info("[SIGMA] Backend warm-up complete")


def ensure_sigma_repo() -> str:
    """Find the local Sigma rules directory. No internet access — repo is baked into the Docker image."""
    # Check possible locations in order of preference
    possible_paths = [
        '/opt/repos/sigma',           # Docker build location
        '/app/repos/sigma',           # Alternative Docker location
        os.path.join(os.getcwd(), 'repos', 'sigma'),  # Local dev
    ]
    
    for repo_path in possible_paths:
        rules_path = os.path.join(repo_path, 'rules')
        if os.path.exists(rules_path):
            log_info(f"[SIGMA] Found rules at: {rules_path}")
            return rules_path
    
    log_error(f"[SIGMA] No Sigma rules found in any of: {possible_paths}")
    # Return default path even if it doesn't exist
    return os.path.join(SIGMA_REPO_PATH, 'rules')


def get_sigma_rules_path() -> str:
    """Get the path to sigma rules directory."""
    return ensure_sigma_repo()


def load_sigma_rule(file_path: str) -> Optional[Dict]:
    """Load a single Sigma rule from a YAML file."""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
            rule = yaml.safe_load(content)
            if rule and isinstance(rule, dict):
                rule['_file_path'] = file_path
                rule['_raw_yaml'] = content
                return rule
    except Exception as e:
        log_error(f"Error loading {file_path}: {e}")
    return None


def extract_mitre_techniques(rule: Dict) -> List[str]:
    """Extract MITRE ATT&CK technique IDs from a Sigma rule."""
    techniques = []
    tags = rule.get('tags', []) or []
    if tags:
        for tag in tags:
            if isinstance(tag, str):
                # Match patterns like attack.t1059, attack.t1059.001, attack.T1059
                match = re.search(r'attack\.t(\d+(?:\.\d+)?)', tag, re.IGNORECASE)
                if match:
                    # Format as T1234 or T1234.001
                    tech_num = match.group(1)
                    techniques.append(f"T{tech_num}")
    return list(set(techniques))


def _tag_tactic(slug: str) -> Optional[str]:
    """The tactic a Sigma ``attack.<slug>`` tag names (``initial_access``, ``defense-evasion``,
    ``stealth``), by its ATT&CK name; None for a technique, group or software tag."""
    from app.attack_tactics import tactic_name
    if re.fullmatch(r"[tgsc]\d{4}(\.\d{3})?", slug.lower()):
        return None
    return tactic_name(slug)


def extract_mitre_tactics(rule: Dict) -> List[str]:
    """Extract MITRE ATT&CK tactic names from a Sigma rule's tags.

    Tags like ``attack.initial_access`` become ATT&CK tactic names ("Initial Access").
    """
    tactics: list[str] = []
    for tag in (rule.get("tags") or []):
        if not isinstance(tag, str) or not tag.startswith("attack."):
            continue
        slug = tag[len("attack."):]
        tactic = _tag_tactic(slug)
        if tactic:
            tactics.append(tactic)
    return list(dict.fromkeys(tactics))  # dedupe, preserve order


# Sigma value modifiers in words, for reading a rule's detection.
_MODIFIER_WORDS = {
    "contains": "contains", "startswith": "starts with", "endswith": "ends with", "all": "all of",
    "re": "matches regex", "cidr": "in CIDR range", "base64": "base64", "base64offset": "base64 at any offset",
    "windash": "any dash", "exists": "exists", "gt": ">", "gte": "≥", "lt": "<", "lte": "≤",
    "fieldref": "equals field", "wide": "UTF-16", "utf16le": "UTF-16LE", "utf16be": "UTF-16BE",
    "utf16": "UTF-16", "expand": "expanded", "cased": "case-sensitive", "i": "ignore case",
    "m": "multi-line", "s": "dot matches newline",
}


def _detection_value(value) -> str:
    if value is None:
        return "(empty)"
    if isinstance(value, bool):
        return str(value).lower()
    return str(value)


def _detection_clause(key, value) -> Dict:
    field, *modifiers = str(key).split("|")
    values = value if isinstance(value, list) else [value]
    return {"field": field or "Keywords", "modifiers": [_MODIFIER_WORDS.get(m, m) for m in modifiers],
            "values": [_detection_value(v) for v in values]}


def _detection_groups(body) -> List[List[Dict]]:
    """A search's alternatives (any one matches), each a list of clauses (all must match)."""
    if isinstance(body, dict):
        return [[_detection_clause(k, v) for k, v in body.items()]]
    if isinstance(body, list) and body and all(isinstance(item, dict) for item in body):
        return [[_detection_clause(k, v) for k, v in item.items()] for item in body]
    keywords = body if isinstance(body, list) else [body]
    return [[{"field": "Keywords", "modifiers": [], "values": [_detection_value(v) for v in keywords]}]]


def detection_view(detection) -> Dict:
    """A rule's ``detection`` laid out for reading: each named search (its alternatives, each a set
    of field conditions), the condition, and the timeframe if any."""
    out: Dict = {"searches": [], "condition": [], "timeframe": ""}
    if not isinstance(detection, dict):
        return out
    for name, body in detection.items():
        if name == "condition":
            out["condition"] = [str(c) for c in (body if isinstance(body, list) else [body])]
        elif name == "timeframe":
            out["timeframe"] = str(body)
        else:
            out["searches"].append({"name": str(name), "groups": _detection_groups(body)})
    return out


def rule_view(rule: Dict) -> Dict:
    """What the Sigma rule window shows of a parsed rule (``yaml.safe_load`` of its YAML)."""
    rule = rule if isinstance(rule, dict) else {}
    logsource = rule.get("logsource") if isinstance(rule.get("logsource"), dict) else {}

    def as_list(value):
        return [str(v) for v in value] if isinstance(value, list) else ([str(value)] if value else [])

    return {
        "id": str(rule.get("id") or ""), "title": str(rule.get("title") or "Untitled Sigma rule"),
        "status": str(rule.get("status") or "").lower(), "level": str(rule.get("level") or "").lower(),
        "description": str(rule.get("description") or "").strip(), "author": str(rule.get("author") or ""),
        "date": rule_modified({"date": rule.get("date")}) or "", "modified": rule_modified(rule) or "",
        "logsource": {k: str(logsource.get(k)) for k in ("product", "category", "service") if logsource.get(k)},
        "logsource_definition": str(logsource.get("definition") or ""),
        "techniques": sorted(extract_mitre_techniques(rule)), "tactics": extract_mitre_tactics(rule),
        "tags": as_list(rule.get("tags")), "falsepositives": as_list(rule.get("falsepositives")),
        "references": as_list(rule.get("references")), "fields": as_list(rule.get("fields")),
        "detection": detection_view(rule.get("detection")),
    }


def rule_content_hash(rule: Dict) -> str:
    """A bundled rule's fingerprint: changes whenever its YAML file does."""
    import hashlib
    return hashlib.sha256(str(rule.get("_raw_yaml") or "").encode("utf-8")).hexdigest()


def rule_modified(rule: Dict) -> Optional[str]:
    """The rule's own last-change date (``modified``, else ``date``) as YYYY-MM-DD, or None."""
    value = rule.get("modified") or rule.get("date")
    if hasattr(value, "isoformat"):
        return value.isoformat()[:10]
    text = str(value or "").strip().replace("/", "-")
    return text[:10] if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text[:10]) else None


def index_sigma_rules(conn) -> int:
    """Populate the *sigma_rules_index* table on *conn* (the reference DB).

    Loads the rules via ``load_all_rules()``. Strategy is TRUNCATE → INSERT so
    the index always mirrors the baked-in SigmaHQ repo.

    Returns the number of rows inserted.
    """
    from datetime import datetime as _dt

    rules = load_all_rules()
    if not rules:
        log_error("[SIGMA-INDEX] No rules in cache – skipping index")
        return 0

    now = _dt.utcnow()
    rows = []
    for rule in rules:
        rule_id = rule.get("id")
        if not rule_id:
            continue
        ls = rule.get("logsource") or {}
        product  = (ls.get("product") or "").strip().lower() or None
        category = (ls.get("category") or "").strip().lower() or None
        service  = (ls.get("service") or "").strip().lower() or None
        techniques = extract_mitre_techniques(rule) or []
        tactics    = extract_mitre_tactics(rule) or []
        rows.append((
            str(rule_id),
            rule.get("title", ""),
            (rule.get("level") or "").lower(),
            (rule.get("status") or "").lower(),
            product,
            category,
            service,
            techniques,
            tactics,
            rule.get("_file_path", ""),
            rule_content_hash(rule),
            rule_modified(rule),
            now,
        ))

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
            content_hash VARCHAR,
            modified  DATE,
            indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # DuckDB cannot reliably DELETE from a table whose secondary ART
    # indexes hold many duplicate keys (many rules share a product/
    # service/category) — it raises "Failed to delete all rows from
    # index". Drop them, rebuild the table contents, then recreate.
    for idx in ("idx_sigma_product", "idx_sigma_service", "idx_sigma_category"):
        conn.execute(f"DROP INDEX IF EXISTS {idx}")
    conn.execute("DELETE FROM sigma_rules_index")
    import pandas as _pd
    cols = ["rule_id", "title", "level", "status", "product", "category",
            "service", "techniques", "tactics", "file_path", "content_hash", "modified", "indexed_at"]
    conn.register("sigma_index_src", _pd.DataFrame(rows, columns=cols, dtype=object))
    try:
        select = ", ".join("TRY_CAST(modified AS DATE)" if c == "modified" else c for c in cols)
        conn.execute(
            f"INSERT INTO sigma_rules_index ({', '.join(cols)}) "
            f"SELECT {select} FROM sigma_index_src"
        )
    finally:
        conn.unregister("sigma_index_src")
    conn.execute("CREATE INDEX idx_sigma_product  ON sigma_rules_index(product)")
    conn.execute("CREATE INDEX idx_sigma_service  ON sigma_rules_index(service)")
    conn.execute("CREATE INDEX idx_sigma_category ON sigma_rules_index(category)")

    log_info(f"[SIGMA-INDEX] Indexed {len(rows)} rules into sigma_rules_index")
    return len(rows)


def load_all_rules(force_reload: bool = False) -> List[Dict]:
    """Load all Sigma rules from the repository."""
    global _rules_cache
    
    if _rules_cache is not None and not force_reload:
        return _rules_cache
    
    rules = []
    rules_path = get_sigma_rules_path()
    
    if not os.path.exists(rules_path):
        log_error(f"Sigma rules path not found: {rules_path}")
        return rules
    
    # Walk through all YAML files in the rules directory
    for root, dirs, files in os.walk(rules_path):
        for file in files:
            if file.endswith(('.yml', '.yaml')):
                file_path = os.path.join(root, file)
                rule = load_sigma_rule(file_path)
                if rule:
                    # Add extracted metadata
                    rule['_techniques'] = extract_mitre_techniques(rule)
                    rule['_tactics'] = extract_mitre_tactics(rule)
                    rule['_category'] =os.path.relpath(root, rules_path).split(os.sep)[0] if root != rules_path else 'root'
                    rules.append(rule)
    
    _rules_cache = rules
    log_info(f"Loaded {len(rules)} Sigma rules")
    return rules


# The rule browser's filters, by the name the page sends each under: the rule's logsource (product,
# category, service), its ATT&CK tactics, level and status. Each takes any number of values and a
# rule matches when it has any of them.
FILTERS = ("product", "category", "service", "tactic", "level", "status")
# Last updated: when the rule was last changed (rule_modified), from and to. Not counted.
DATE_FILTERS = ("updated_from", "updated_to")


def _filter_values(rule: Dict) -> Dict[str, List[str]]:
    """What a rule has for each of FILTERS: lower case, but tactics as ATT&CK names them."""
    logsource = rule.get("logsource") if isinstance(rule.get("logsource"), dict) else {}

    def low(value) -> List[str]:
        return [str(value).strip().lower()] if value not in (None, "") else []

    tactics = rule["_tactics"] if "_tactics" in rule else extract_mitre_tactics(rule)
    return {"product": low(logsource.get("product")), "category": low(logsource.get("category")),
            "service": low(logsource.get("service")), "tactic": list(tactics),
            "level": low(rule.get("level")), "status": low(rule.get("status"))}


def picked_filters(filters: Optional[Dict] = None) -> Dict[str, List[str]]:
    """``filters`` as the browser's filters take them: each of FILTERS with its values (one value or
    several), blanks left out, lower case but for tactics; and each end of Last updated
    (DATE_FILTERS) as ``[YYYY-MM-DD]``, or ``[]`` when not a date."""
    from app.services.elastic_rules import picked_date
    out: Dict[str, List[str]] = {}
    for name in FILTERS:
        value = (filters or {}).get(name) or []
        values = [str(v).strip() for v in ([value] if isinstance(value, str) else value) if str(v).strip()]
        out[name] = values if name == "tactic" else [v.lower() for v in values]
    for name in DATE_FILTERS:
        out[name] = picked_date((filters or {}).get(name))
    return out


def _passes(values: Dict[str, List[str]], wanted: Dict[str, List[str]]) -> Dict[str, bool]:
    return {name: not wanted[name] or bool(set(values[name]) & set(wanted[name])) for name in FILTERS}


def _in_dates(rule: Dict, wanted: Dict[str, List[str]]) -> bool:
    """Whether the rule's last update is within Last updated (a rule with no date is not, once either end is set)."""
    start, end = (wanted.get("updated_from") or [""])[0], (wanted.get("updated_to") or [""])[0]
    if not (start or end):
        return True
    when = rule_modified(rule)
    return bool(when) and (not start or when >= start) and (not end or when <= end)


def filter_counts(query: str = "", technique_filter: str = "", filters: Optional[Dict] = None) -> Dict[str, Dict[str, int]]:
    """How many rules each filter choice would show, with the search, the technique and the other
    filters as they are (a filter's own choices never narrow its counts): {filter: {value: n}}."""
    wanted = picked_filters(filters)
    counts: Dict[str, Dict[str, int]] = {name: {} for name in FILTERS}
    for rule in _searched(load_all_rules(), query, technique_filter):
        if not _in_dates(rule, wanted):   # Last updated narrows every count
            continue
        values = _filter_values(rule)
        passes = _passes(values, wanted)
        for name in FILTERS:
            if all(ok for other, ok in passes.items() if other != name):
                for value in values[name]:
                    counts[name][value] = counts[name].get(value, 0) + 1
    return counts


def filter_options() -> Dict[str, List[Tuple[str, str]]]:
    """(value, label) for each logsource and tactic filter: every value the rules have, A → Z (tactics
    in ATT&CK's order). Level and status are Sigma's own fixed lists."""
    from app.attack_tactics import ORDER

    seen: Dict[str, set] = {name: set() for name in ("product", "category", "service", "tactic")}
    for rule in load_all_rules():
        values = _filter_values(rule)
        for name in seen:
            seen[name].update(values[name])
    options = {name: [(v, v) for v in sorted(seen[name])] for name in ("product", "category", "service")}
    options["tactic"] = [(t, t) for t in sorted(seen["tactic"], key=lambda t: (ORDER.index(t) if t in ORDER else len(ORDER), t))]
    return options


def search_rules(
    query: str = "",
    technique_filter: str = "",
    filters: Optional[Dict] = None,
    limit: int = 100
) -> List[Dict]:
    """Rules matching the search, the technique and every filter in ``filters`` ({name in FILTERS:
    values}), stable first then by title."""
    status_order = {
        "stable": 0,
        "test": 1,
        "experimental": 2,
        "deprecated": 3,
        "unsupported": 4,
    }

    def _status_sort_key(rule: Dict) -> tuple:
        status = str(rule.get("status") or "").strip().lower()
        title = str(rule.get("title") or "").strip().lower()
        return (status_order.get(status, len(status_order)), status, title)

    wanted = picked_filters(filters)
    results = [rule for rule in _searched(load_all_rules(), query, technique_filter)
               if all(_passes(_filter_values(rule), wanted).values()) and _in_dates(rule, wanted)]
    results.sort(key=_status_sort_key)
    if limit > 0:
        return results[:limit]
    return results


def _searched(rules: List[Dict], query: str = "", technique_filter: str = ""):
    """The rules matching the search (title, description, id, tags) and the MITRE technique."""
    from app.services.search_query import SearchQuery
    search = SearchQuery(query)
    # Normalize technique filter - remove T prefix if present for flexible matching
    technique_filter = technique_filter.upper().strip()
    if technique_filter.startswith('T'):
        technique_filter_num = technique_filter[1:]  # Just the number part
    else:
        technique_filter_num = technique_filter

    for rule in rules:
        # Filter by search query (title, description, name, id, tags)
        if search and not search.matches(rule.get('title'), rule.get('description'), rule.get('name'),
                                          rule.get('id'), ' '.join(str(t) for t in (rule.get('tags', []) or []))):
            continue

        # Filter by MITRE technique
        if technique_filter:
            techniques = rule.get('_techniques', [])
            # Also check raw tags for technique patterns
            raw_tags = [str(t).lower() for t in (rule.get('tags', []) or [])]
            
            # Check extracted techniques
            technique_match = any(technique_filter in t or technique_filter_num in t for t in techniques)
            # Also check raw tags for t1234 patterns
            tag_match = any(f't{technique_filter_num}' in tag for tag in raw_tags)
            
            if not technique_match and not tag_match:
                continue

        yield rule


def log_sources(rules: List[Dict], limit: int = 8) -> List[Dict]:
    """The telemetry a set of Sigma rules reads, most common first: ``[{label, count}]`` where
    label is ``product / service`` (or ``product / category``) from each rule's logsource."""
    counts: Dict[str, int] = {}
    for rule in rules:
        ls = rule.get("logsource") if isinstance(rule, dict) else None
        if not isinstance(ls, dict):
            continue
        parts = [str(ls.get(k) or "").strip() for k in ("product", "service", "category")]
        product, detail = parts[0], parts[1] or parts[2]
        label = " / ".join(p for p in (product, detail) if p)
        if label:
            counts[label] = counts.get(label, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{"label": k, "count": v} for k, v in ranked[:limit]]


def get_rule_categories() -> List[str]:
    """Get all unique rule categories."""
    rules = load_all_rules()
    categories = set()
    for rule in rules:
        cat = rule.get('_category', '')
        if cat:
            categories.add(cat)
    return sorted(list(categories))


def get_rule_levels() -> List[str]:
    """Get all unique rule levels."""
    return ['critical', 'high', 'medium', 'low', 'informational']


def get_available_backends() -> Dict[str, str]:
    """Get available pySigma backends."""
    backends = {
        'elasticsearch': 'Elasticsearch (Lucene)',
        'eql': 'Elasticsearch (EQL)',
        'esql': 'Elasticsearch (ES|QL)',
        'splunk': 'Splunk SPL',
        'microsoft365defender': 'Microsoft 365 Defender (KQL)',
    }
    return backends


def get_output_formats(backend: str) -> Dict[str, str]:
    """Get available output formats for a specific backend."""
    # Note: Order matters - first item is default
    formats = {
        'elasticsearch': {
            'kibana_ndjson': 'Kibana Detection Rule',
            'default': 'Default Query',
            'dsl_lucene': 'DSL Query (Lucene)',
        },
        'eql': {
            'default': 'Default Query',
            'eqlapi': 'EQL API Format',
        },
        'esql': {
            'default': 'Default Query',
        },
        'splunk': {
            'default': 'Default Query',
            'savedsearches': 'savedsearches.conf',
            'data_model': 'Data Model Query',
        },
        'microsoft365defender': {
            'default': 'Default Query',
        },
    }
    return formats.get(backend, {'default': 'Default Query'})


def get_available_pipelines() -> Dict[str, str]:
    """Get available pySigma pipelines."""
    pipelines = {
        'none': 'No Pipeline',
        'sysmon': 'Sysmon',
        'windows': 'Windows',
        'windows-audit': 'Windows Audit',
        'ecs_windows': 'ECS Windows',
    }
    return pipelines


def convert_sigma_rule(
    yaml_content: str,
    backend: str = 'elasticsearch',
    pipeline: str = 'none',
    output_format: str = 'default',
    index_pattern: str = '',
    custom_pipeline_yaml: str = '',
    pipeline_file: str = '',
    template_file: str = '',
) -> Tuple[bool, str]:
    """
        Convert a Sigma rule using the in-process pySigma API.

        Uses the pySigma Python API exclusively (never sigma-cli subprocess)
        to guarantee air-gapped compatibility.  The module-level
        ``mitre_attack.set_url()`` call points pySigma at the bundled
        MITRE ATT&CK JSON; a sigma-cli subprocess would bypass that
        and attempt a network fetch, breaking air-gapped deployments.

        Note: For Elasticsearch detection-rule output, UI format
        ``kibana_ndjson`` is mapped to native pySigma backend format
        ``siem_rule_ndjson``.

    Returns:
        (True, result_string)  on success
        (False, error_string)  on failure
    """

    # Resolve saved processing pipelines.
    pipeline_disk_paths: List[str] = []
    if pipeline_file and pipeline_file.strip():
        for fname in [f.strip() for f in pipeline_file.split(',') if f.strip()]:
            safe = os.path.basename(fname)
            full = os.path.join(PIPELINE_DIR, safe)
            if not os.path.isfile(full):
                return False, f"Pipeline file not found: {fname}"
            pipeline_disk_paths.append(full)

    # Parse explicit index pattern into backend-option list.
    explicit_indices = _dedupe_keep_order(
        [p.strip() for p in str(index_pattern or '').split(',') if p.strip()]
    )

    # Resolve saved template pipelines (postprocessing template type).
    template_disk_paths: List[str] = []
    if template_file and template_file.strip():
        for fname in [f.strip() for f in template_file.split(',') if f.strip()]:
            safe = os.path.basename(fname)
            full = os.path.join(TEMPLATE_DIR, safe)
            if not os.path.isfile(full):
                return False, f"Template file not found: {fname}"
            template_disk_paths.append(full)

    # Alias UI format to native backend format.
    selected_output_format = output_format
    if backend == 'elasticsearch' and output_format == 'kibana_ndjson':
        selected_output_format = 'default' if template_disk_paths else 'siem_rule_ndjson'

    try:
        from sigma.rule import SigmaRule
        from sigma.collection import SigmaCollection
        from sigma.processing.pipeline import ProcessingPipeline

        rule = SigmaRule.from_yaml(yaml_content)
        collection = SigmaCollection([rule])

        # ── Assemble the processing pipeline ──────────────────────────
        pipeline_parts: List[ProcessingPipeline] = []

        # 1) Built-in named pipeline
        if pipeline and pipeline != 'none':
            if pipeline == 'sysmon':
                from sigma.pipelines.sysmon import sysmon_pipeline
                pipeline_parts.append(sysmon_pipeline())
            elif pipeline == 'windows':
                try:
                    from sigma.pipelines.windows import windows_logsource_pipeline
                    pipeline_parts.append(windows_logsource_pipeline())
                except ImportError:
                    from sigma.pipelines.windows import windows_pipeline
                    pipeline_parts.append(windows_pipeline())
            elif pipeline == 'windows-audit':
                from sigma.pipelines.windows import windows_audit_pipeline
                pipeline_parts.append(windows_audit_pipeline())
            elif pipeline == 'ecs_windows':
                try:
                    from sigma.pipelines.elasticsearch import ecs_windows
                    pipeline_parts.append(ecs_windows())
                except ImportError:
                    pass

        # 2) Saved pipeline files from disk
        for disk_path in pipeline_disk_paths:
            with open(disk_path, 'r', encoding='utf-8') as f:
                pipeline_parts.append(ProcessingPipeline.from_yaml(f.read()))

        # 3) Saved template files (with optional index override)
        for disk_path in template_disk_paths:
            with open(disk_path, 'r', encoding='utf-8') as f:
                tpl_yaml = f.read()
            if explicit_indices:
                tpl_data = yaml.safe_load(tpl_yaml) or {}
                vars_obj = tpl_data.get('vars') if isinstance(tpl_data.get('vars'), dict) else {}
                vars_obj['index_names'] = explicit_indices
                tpl_data['vars'] = vars_obj
                tpl_yaml = yaml.dump(tpl_data, default_flow_style=False, sort_keys=False)
            pipeline_parts.append(ProcessingPipeline.from_yaml(tpl_yaml))

        # 4) Ad-hoc pipeline YAML (upload / paste)
        if custom_pipeline_yaml and custom_pipeline_yaml.strip():
            pipeline_parts.append(ProcessingPipeline.from_yaml(custom_pipeline_yaml))

        # Merge all pipeline parts into a single pipeline (or None).
        processing_pipeline = None
        if pipeline_parts:
            processing_pipeline = pipeline_parts[0]
            for extra in pipeline_parts[1:]:
                processing_pipeline += extra

        # ── Backend factory ───────────────────────────────────────────
        bk_kwargs: Dict = {}
        if processing_pipeline:
            bk_kwargs['processing_pipeline'] = processing_pipeline

        if backend == 'elasticsearch' and selected_output_format in ('siem_rule', 'siem_rule_ndjson'):
            bk_kwargs['index_names'] = explicit_indices or _dedupe_keep_order(get_elastic_indices())

        if backend == 'elasticsearch':
            from sigma.backends.elasticsearch import LuceneBackend
            sigma_backend = LuceneBackend(**bk_kwargs)
        elif backend == 'eql':
            from sigma.backends.elasticsearch import EqlBackend
            sigma_backend = EqlBackend(**bk_kwargs)
        elif backend == 'esql':
            from sigma.backends.elasticsearch import ESQLBackend
            sigma_backend = ESQLBackend(**bk_kwargs)
        elif backend == 'splunk':
            from sigma.backends.splunk import SplunkBackend
            sigma_backend = SplunkBackend(**bk_kwargs)
        elif backend == 'microsoft365defender':
            try:
                from sigma.backends.microsoft365defender import Microsoft365DefenderBackend
                sigma_backend = Microsoft365DefenderBackend(**bk_kwargs)
            except ImportError:
                from sigma.backends.microsoft365defender import KustoBackend
                sigma_backend = KustoBackend(**bk_kwargs)
        else:
            return False, f"Unknown backend: {backend}"

        if selected_output_format and selected_output_format != 'default':
            try:
                result = sigma_backend.convert(collection, selected_output_format)
            except TypeError:
                result = sigma_backend.convert(collection)
        else:
            result = sigma_backend.convert(collection)

        if backend == 'esql':
            result = [esql_like_escapes(r) if isinstance(r, str) else r
                      for r in (result if isinstance(result, list) else [result])]
        if isinstance(result, list):
            parts = [json.dumps(r) if isinstance(r, dict) else str(r) for r in result]
            return True, '\n'.join(parts)
        if isinstance(result, dict):
            return True, json.dumps(result)
        return True, str(result)

    except Exception as exc:
        return False, f"Conversion error: {str(exc)}"


_LIKE_AT = re.compile(r'(?i)like\b')


def _like_pattern(literal: str) -> str:
    """One LIKE pattern's string literal (its text between the quotes), escaped as Elasticsearch reads
    it: a literal backslash is ``\\`` in the pattern (``\\\\`` in the string), and an escaped wildcard
    ``\\*`` or ``\\?`` (``\\\\*`` in the string)."""
    out, k = [], 0
    while k < len(literal):
        if literal[k] == '\\' and k + 1 < len(literal):
            nxt = literal[k + 1]
            out.append('\\\\\\\\' if nxt == '\\' else '\\\\' + nxt if nxt in '*?' else literal[k:k + 2])
            k += 2
        else:
            out.append(literal[k])
            k += 1
    return ''.join(out)


def esql_like_escapes(query: str) -> str:
    """pySigma's ES|QL (backend 2.1.1) writes a backslash in a LIKE pattern once, as a string escape
    (``like "*:\\\\Program Files\\\\*"``, the pattern ``*:\\Program Files\\*``), and an escaped
    wildcard as a bare ``\\*``. Elasticsearch reads a backslash in a LIKE pattern as an escape, so
    it refuses the first ("escape character is not followed by special wildcard char"), or, where a
    path ends ``\\*``, matches a literal ``*``. This writes each LIKE pattern as Elasticsearch needs it
    (``_like_pattern``); RLIKE, other strings and triple-quoted strings are left as they are.
    ``test/cicd_hunting_and_sigma_render.py`` fails if pySigma starts writing them right itself."""
    out, i, n = [], 0, len(query)
    pending, depth = False, 0      # the next string literal (or a bracketed list of them) is a LIKE pattern
    while i < n:
        ch = query[i]
        if ch == '"':
            if query.startswith('"""', i):
                end = query.find('"""', i + 3)
                end = n if end < 0 else end + 3
                out.append(query[i:end])
                i = end
            else:
                j = i + 1
                while j < n and query[j] != '"':
                    j += 2 if query[j] == '\\' else 1
                literal = query[i + 1:min(j, n)]
                out.append('"' + (_like_pattern(literal) if pending else literal) + '"')
                i = j + 1
            if pending and depth == 0:
                pending = False
            continue
        if pending and ch == '(':
            depth += 1
        elif pending and ch == ')':
            depth -= 1
            if depth <= 0:
                pending, depth = False, 0
        elif (not pending and (ch in 'lL') and _LIKE_AT.match(query, i)
              and (i == 0 or not (query[i - 1].isalnum() or query[i - 1] == '_'))):
            end = _LIKE_AT.match(query, i).end()
            out.append(query[i:end])
            i, pending = end, True
            continue
        out.append(ch)
        i += 1
    return ''.join(out)


def validate_sigma_rule(yaml_content: str) -> Tuple[bool, str]:
    """Validate a Sigma rule YAML."""
    try:
        from sigma.rule import SigmaRule
        rule = SigmaRule.from_yaml(yaml_content)
        return True, f"Valid Sigma rule: {rule.title}"
    except Exception as e:
        return False, f"Invalid Sigma rule: {str(e)}"


# 4.1.0 P2: removed get_kibana_spaces() — read KIBANA_SPACES env var that was
# deleted in 4.0.11 when Kibana spaces moved to per-tenant siem_inventory.
# Its only call site (Settings page) populated UI dropdowns that 4.0.8 had
# already trimmed away. Resolve via db.get_siem_spaces(siem_id) instead.


def get_elastic_indices() -> List[str]:
    """Get Elasticsearch index patterns from ELASTIC_INDICES env var."""
    indices_str = os.getenv('ELASTIC_INDICES', 'logs-*, winlogbeat-*, filebeat-*')
    return [s.strip() for s in indices_str.split(',') if s.strip()]


def _dedupe_keep_order(values: List[str]) -> List[str]:
    """Return a de-duplicated list while preserving first-seen order."""
    out: List[str] = []
    seen = set()
    for v in values:
        sv = str(v).strip()
        if not sv or sv in seen:
            continue
        seen.add(sv)
        out.append(sv)
    return out


def _get_pipeline_index_mode(data: Dict, transformations: Optional[List[Dict]] = None) -> str:
    """
    Resolve pipeline index merge mode.

    Supported values: append (default), overwrite.
    Accepted keys for compatibility:
      - index_mode
      - x_tide_index_mode
      - x-tide-index-mode
    """
    raw_mode = (
        data.get('index_mode')
        or data.get('x_tide_index_mode')
        or data.get('x-tide-index-mode')
        or ''
    )
    mode = str(raw_mode).strip().lower()
    if mode in ('append', 'overwrite'):
        return mode

    # Parser-safe fallback: infer from add_condition transformation metadata
    # using either explicit custom keys or id naming conventions.
    for t in transformations or []:
        if t.get('type') != 'add_condition':
            continue
        t_mode = str(
            t.get('tide_index_mode')
            or t.get('x_tide_index_mode')
            or t.get('x-tide-index-mode')
            or ''
        ).strip().lower()
        if t_mode in ('append', 'overwrite'):
            return t_mode

        t_id = str(t.get('id') or '').strip().lower()
        if 'overwrite' in t_id:
            return 'overwrite'

    return 'append'




def _extract_indices_from_pipeline_yaml(yaml_content: str) -> List[str]:
    """
    Read a Sigma ProcessingPipeline YAML and return every _index value found
    in add_condition transformations.
    """
    try:
        data = yaml.safe_load(yaml_content) or {}
        indices: List[str] = []
        for t in data.get('transformations', []):
            if t.get('type') == 'add_condition':
                idx = (t.get('conditions') or {}).get('_index')
                if isinstance(idx, list):
                    indices.extend(str(i) for i in idx)
                elif isinstance(idx, str):
                    indices.append(idx)
        return indices
    except Exception:
        return []


def _extract_and_strip_index_from_pipeline(pipeline_yaml: str) -> Tuple[List[str], str, str]:
    """
    Structured (no-regex) extraction of _index values from a pipeline YAML.

    Reads every ``add_condition`` transformation, collects ``_index`` values,
    and returns a copy of the pipeline YAML with those transformations removed.
    The cleaned YAML is safe to pass to `LuceneBackend` for Kibana Detection
    Rule conversion — the ``_index`` will NOT appear in the query string, so
    no regex post-processing is required.

    Also resolves the pipeline merge mode for index handling:
      - append: add discovered indices to the running list (default)
      - overwrite: replace the running list with discovered indices

    Returns:
        (index_list, cleaned_pipeline_yaml, index_mode)
    """
    try:
        data = yaml.safe_load(pipeline_yaml) or {}
        transformations = data.get('transformations', [])
        mode = _get_pipeline_index_mode(data, transformations)
        indices: List[str] = []
        kept = []
        for t in transformations:
            if t.get('type') == 'add_condition':
                idx = (t.get('conditions') or {}).get('_index')
                if idx is not None:
                    if isinstance(idx, list):
                        indices.extend(str(v) for v in idx)
                    else:
                        indices.append(str(idx))
                    continue  # drop this transformation from the clean pipeline
            kept.append(t)
        clean_data = {**data, 'transformations': kept}
        return _dedupe_keep_order(indices), yaml.dump(clean_data, default_flow_style=False), mode
    except Exception:
        return [], pipeline_yaml, 'append'


def _merge_pipeline_indices(pipeline_yamls: List[str]) -> Tuple[List[str], List[str]]:
    """
    Merge index filters from multiple pipeline YAMLs in user-selected order.

    Merge rules:
      - append: extend current list
      - overwrite: replace current list

    Returns:
        (merged_indices, cleaned_pipeline_yamls)
    """
    merged: List[str] = []
    stripped_list: List[str] = []

    for pl_yaml in pipeline_yamls:
        pl_indices, stripped, mode = _extract_and_strip_index_from_pipeline(pl_yaml)
        stripped_list.append(stripped)

        if mode == 'overwrite':
            merged = _dedupe_keep_order(pl_indices)
        else:
            merged = _dedupe_keep_order(merged + pl_indices)

    return merged, stripped_list


# ─── Saved Pipeline File Management ───────────────────────────────────────────

def ensure_pipeline_dir() -> str:
    """Create the pipeline storage directory if it does not exist."""
    os.makedirs(PIPELINE_DIR, exist_ok=True)
    return PIPELINE_DIR


def ensure_template_dir() -> str:
    """Create the template storage directory if it does not exist."""
    os.makedirs(TEMPLATE_DIR, exist_ok=True)
    return TEMPLATE_DIR


def list_saved_pipelines() -> List[Dict]:
    """
    Return metadata for all .yml/.yaml files in PIPELINE_DIR.
    Each entry: {filename, name (stem), display (title-cased stem)}.
    """
    ensure_pipeline_dir()
    results: List[Dict] = []
    try:
        for fname in sorted(os.listdir(PIPELINE_DIR)):
            if fname.endswith(('.yml', '.yaml')):
                stem = os.path.splitext(fname)[0]
                results.append({
                    "filename": fname,
                    "name":     stem,
                    "display":  stem.replace('-', ' ').replace('_', ' ').title(),
                })
    except Exception as _e:
        log_error(f"[SIGMA] Failed to list saved pipelines: {_e}")
    return results


def list_saved_templates() -> List[Dict]:
    """
    Return metadata for all .yml/.yaml files in TEMPLATE_DIR.
    Each entry: {filename, name (stem), display (title-cased stem)}.
    """
    ensure_template_dir()
    results: List[Dict] = []
    try:
        for fname in sorted(os.listdir(TEMPLATE_DIR)):
            if fname.endswith(('.yml', '.yaml')):
                stem = os.path.splitext(fname)[0]
                results.append({
                    "filename": fname,
                    "name": stem,
                    "display": stem.replace('-', ' ').replace('_', ' ').title(),
                })
    except Exception as _e:
        log_error(f"[SIGMA] Failed to list saved templates: {_e}")
    return results


def read_pipeline_file(filename: str) -> Optional[str]:
    """Read a saved pipeline YAML by filename. Returns None if not found."""
    ensure_pipeline_dir()
    safe = os.path.basename(filename)  # prevent path traversal
    path = os.path.join(PIPELINE_DIR, safe)
    if not os.path.isfile(path):
        log_error(f"[SIGMA] Pipeline file not found: {safe}")
        return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return f.read()
    except Exception as _e:
        log_error(f"[SIGMA] Failed to read pipeline file {safe}: {_e}")
        return None


def read_template_file(filename: str) -> Optional[str]:
    """Read a saved template YAML by filename. Returns None if not found."""
    ensure_template_dir()
    safe = os.path.basename(filename)
    path = os.path.join(TEMPLATE_DIR, safe)
    if not os.path.isfile(path):
        log_error(f"[SIGMA] Template file not found: {safe}")
        return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return f.read()
    except Exception as _e:
        log_error(f"[SIGMA] Failed to read template file {safe}: {_e}")
        return None


def validate_pipeline_yaml(content: str) -> Tuple[bool, str]:
    """
    Dry-run parse a Sigma ProcessingPipeline YAML.
    Returns (True, info_message) or (False, error_message).
    """
    try:
        from sigma.processing.pipeline import ProcessingPipeline as _PP
        pl = _PP.from_yaml(content)
        item_count = len(pl.items) if hasattr(pl, 'items') else '?'
        log_info(f"[SIGMA] Pipeline validation OK — {item_count} items")
        return True, f"Valid pipeline ({item_count} processing item(s))"
    except Exception as _e:
        return False, f"Invalid pipeline YAML: {_e}"


def write_pipeline_file(filename: str, content: str) -> Tuple[bool, str]:
    """
    Validate then save a pipeline YAML to PIPELINE_DIR.
    Ensures the filename has a .yml extension.
    Returns (True, saved_filename) or (False, error_message).
    """
    ok, msg = validate_pipeline_yaml(content)
    if not ok:
        return False, msg
    ensure_pipeline_dir()
    safe = os.path.basename(filename)
    if not safe.endswith(('.yml', '.yaml')):
        safe += '.yml'
    path = os.path.join(PIPELINE_DIR, safe)
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
        log_info(f"[SIGMA] Saved pipeline file: {safe}")
        return True, safe
    except Exception as _e:
        log_error(f"[SIGMA] Failed to save pipeline file {safe}: {_e}")
        return False, str(_e)


def write_template_file(filename: str, content: str) -> Tuple[bool, str]:
    """
    Validate then save a template pipeline YAML to TEMPLATE_DIR.
    Template pipelines are standard ProcessingPipeline YAML files and should
    include a postprocessing section with one or more template items.
    """
    ok, msg = validate_pipeline_yaml(content)
    if not ok:
        return False, msg

    try:
        data = yaml.safe_load(content) or {}
    except Exception as _e:
        return False, f"Invalid template YAML: {_e}"

    post = data.get('postprocessing')
    if not isinstance(post, list) or not post:
        return False, "Template YAML must include a non-empty postprocessing list"

    ensure_template_dir()
    safe = os.path.basename(filename)
    if not safe.endswith(('.yml', '.yaml')):
        safe += '.yml'
    path = os.path.join(TEMPLATE_DIR, safe)
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
        log_info(f"[SIGMA] Saved template file: {safe}")
        return True, safe
    except Exception as _e:
        log_error(f"[SIGMA] Failed to save template file {safe}: {_e}")
        return False, str(_e)


def delete_pipeline_file(filename: str) -> Tuple[bool, str]:
    """
    Delete a saved pipeline YAML by filename.
    Returns (True, filename) or (False, error_message).
    """
    ensure_pipeline_dir()
    safe = os.path.basename(filename)
    path = os.path.join(PIPELINE_DIR, safe)
    if not os.path.isfile(path):
        return False, f"Pipeline not found: {safe}"
    try:
        os.remove(path)
        log_info(f"[SIGMA] Deleted pipeline file: {safe}")
        return True, safe
    except Exception as _e:
        log_error(f"[SIGMA] Failed to delete pipeline file {safe}: {_e}")
        return False, str(_e)


def delete_template_file(filename: str) -> Tuple[bool, str]:
    """
    Delete a saved template YAML by filename.
    Returns (True, filename) or (False, error_message).
    """
    ensure_template_dir()
    safe = os.path.basename(filename)
    path = os.path.join(TEMPLATE_DIR, safe)
    if not os.path.isfile(path):
        return False, f"Template not found: {safe}"
    try:
        os.remove(path)
        log_info(f"[SIGMA] Deleted template file: {safe}")
        return True, safe
    except Exception as _e:
        log_error(f"[SIGMA] Failed to delete template file {safe}: {_e}")
        return False, str(_e)


def build_detection_rule_dict(
    sigma_rule_obj: Dict,
    query: str,
    rule_indices: List[str],
    username: str = '',
) -> Dict:
    """
    Build an Elastic Detection Rule payload dict from a parsed Sigma rule.

    This is the single source of truth for rule serialisation — used by both
    ``convert_sigma_rule`` (kibana_ndjson export/display) and
    ``send_rule_to_siem`` (API deploy).  Keeping one path guarantees that
    the rule the user previews is byte-identical to the rule sent to Elastic.

    Args:
        sigma_rule_obj: Parsed Sigma YAML as a dict
        query: Lucene query string (already transformed, _index stripped)
        rule_indices: Index patterns for the detection rule
        username: Author to stamp on the rule

    Returns:
        Dict ready for ``json.dumps`` or Kibana Detection Rules API POST/PUT
    """
    rule_id = sigma_rule_obj.get('id', str(uuid.uuid4()))
    title = sigma_rule_obj.get('title', 'Untitled Sigma Rule')
    description = sigma_rule_obj.get('description', '')
    level = sigma_rule_obj.get('level', 'medium')

    if not title.upper().startswith('SIGMA'):
        title = f"SIGMA - {title}"

    severity_map = {
        'critical': 'critical', 'high': 'high',
        'medium': 'medium', 'low': 'low', 'informational': 'low',
    }
    risk_map = {'critical': 99, 'high': 73, 'medium': 47, 'low': 21}
    severity = severity_map.get(level, 'medium')
    risk_score = risk_map.get(severity, 47)

    tags = sigma_rule_obj.get('tags', []) or []
    tags = [str(t) for t in tags] if isinstance(tags, list) else []
    if 'Sigma' not in tags:
        tags.append('Sigma')

    payload: Dict = {
        "rule_id": rule_id,
        "name": title,
        "description": description or f"Sigma rule: {title}",
        "severity": severity,
        "risk_score": risk_score,
        "tags": tags,
        "enabled": False,
        "type": "query",
        "query": query,
        "language": "lucene",
        "index": rule_indices,
        "from": "now-6m",
        "to": "now",
        "interval": "5m",
        "actions": [],
        "author": [username] if username else [sigma_rule_obj.get('author', 'Sigma')],
        "license": sigma_rule_obj.get('license', 'DRL'),
        "false_positives": sigma_rule_obj.get('falsepositives', []) or [],
        "references": sigma_rule_obj.get('references', []) or [],
        "max_signals": 100,
        "threat": [],
    }

    from app.attack_tactics import ID_BY_NAME, tactic_entry, technique_entries

    tactics_found: list = []
    techniques_found: list = []
    for tag in tags:
        if not isinstance(tag, str):
            continue
        tag_lower = tag.lower()
        if tag_lower.startswith('attack.t'):
            m = re.search(r'attack\.t(\d+(?:\.\d+)?)', tag, re.IGNORECASE)
            if m:
                tech_id = f"T{m.group(1).upper()}"
                if tech_id not in techniques_found:
                    techniques_found.append(tech_id)
        elif tag_lower.startswith('attack.'):
            tname = _tag_tactic(tag_lower.replace('attack.', ''))
            entry = {'id': ID_BY_NAME[tname], 'name': tname} if tname else None
            if entry and entry not in tactics_found:
                tactics_found.append(entry)

    # ATT&CK's own links, a sub-technique under its technique, as Kibana and Elastic write them.
    if techniques_found:
        for tactic in tactics_found:
            payload["threat"].append({"framework": "MITRE ATT&CK", "tactic": tactic_entry(tactic['id'], tactic['name']),
                                      "technique": technique_entries(techniques_found)})
        if not tactics_found:
            for technique in technique_entries(techniques_found):
                payload["threat"].append({"framework": "MITRE ATT&CK", "tactic": tactic_entry("TA0002", "Execution"),
                                          "technique": [technique]})

    return payload


def deploy_payload(yaml_content: str, enabled: bool = False, index_pattern: Optional[str] = None,
                   pipeline_file: str = '', template_file: str = '', username: str = '',
                   custom_pipeline_yaml: str = '') -> Tuple[Optional[Dict], str]:
    """The Kibana rule a Sigma deploy sends: ``(payload, '')``, or ``(None, why)`` when it cannot be
    converted. Converted by the same path as the UI preview (``kibana_ndjson``), so preview and
    deploy always agree. ``custom_pipeline_yaml`` is a pipeline given as YAML rather than saved (a
    simulation's own, from sim/sigma/)."""
    ok, json_str = convert_sigma_rule(
        yaml_content=yaml_content,
        backend='elasticsearch',
        pipeline='none',
        output_format='kibana_ndjson',
        index_pattern=index_pattern or '',
        custom_pipeline_yaml=custom_pipeline_yaml,
        pipeline_file=pipeline_file,
        template_file=template_file,
    )
    if not ok:
        return None, f"Conversion failed before deploy: {json_str}"
    try:
        payload = json.loads(json_str)
    except json.JSONDecodeError:
        # siem_rule_ndjson can be returned as newline-delimited JSON.
        payload = None
        for line in [ln.strip() for ln in str(json_str).splitlines() if ln.strip()]:
            try:
                candidate = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, dict):
                payload = candidate
                break
        if payload is None:
            return None, "Failed to parse conversion result as JSON/NDJSON"
    # Deploy-time overrides
    payload['enabled'] = enabled
    if username:
        payload['author'] = [username]
    return payload, ''


def send_rule_to_siem(
    yaml_content: str,
    space: str,
    kibana_url: str,
    api_key: str,
    enabled: bool = False,
    index_pattern: Optional[str] = None,
    pipeline_file: str = '',
    template_file: str = '',
    username: str = '',
    rule_id_override: str = '',
) -> Tuple[bool, str, str]:
    """
    Send a Sigma rule to Kibana/Elasticsearch SIEM via the Detection Rules API.

    Unified path: internally calls ``convert_sigma_rule`` with
    ``output_format='kibana_ndjson'`` so preview and deploy are guaranteed to
    produce identical output — no split-brain, no duplicated logic.

    Args:
        yaml_content: Original Sigma rule YAML
        space: Kibana space to deploy to (e.g. ``staging``, ``production``)
        kibana_url: Per-tenant Kibana base URL (from ``siem_inventory.kibana_url``).
        api_key: Per-tenant Kibana API key (from ``siem_inventory.api_token_enc``).
        enabled: Whether to enable the rule immediately after creation/update
        index_pattern: Comma-separated index patterns (overrides pipeline)
        pipeline_file: Comma-separated filenames of saved pipelines in PIPELINE_DIR
        username: Username of the deploying user (added to ``author`` field)
        rule_id_override: deploy under this rule id instead of the Sigma rule's own (a separate copy
            beside a different rule that already has it)

    Returns:
        Tuple of (success: bool, message: str, rule_id: str) — rule_id is the portable id the
        payload was created/updated under (used to refresh just this one row afterwards), or "" on failure.
    """
    import requests

    payload, error = deploy_payload(yaml_content, enabled, index_pattern, pipeline_file, template_file, username)
    if payload is None:
        return False, error, ""
    if rule_id_override:
        payload['rule_id'] = rule_id_override

    title = payload.get('name', 'Unknown Rule')
    rule_id = payload.get('rule_id', '')

    if not kibana_url or not api_key:
        # The legacy ELASTIC_URL/ELASTIC_API_KEY env-var fallback was removed in
        # 4.0.10. Callers MUST resolve the SIEM from siem_inventory /
        # client_siem_map for the active tenant and pass kibana_url + api_key.
        return False, ("No SIEM resolved for the active tenant/space. "
                       "Assign a SIEM in the Management page and retry."), ""

    headers = {
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
        "Authorization": f"ApiKey {api_key}",
    }
    url = f"{kibana_url.rstrip('/')}/s/{space}/api/detection_engine/rules"   # a "//" path is a 404 in Kibana

    try:
        import urllib3
        from app.services.tls import siem_verify
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        check_response = requests.get(
            f"{url}?rule_id={rule_id}",
            headers=headers,
            verify=siem_verify(kibana_url),
            timeout=30,
        )

        if check_response.status_code == 200:
            response = requests.put(
                url, json=payload, headers=headers, verify=siem_verify(kibana_url), timeout=30
            )
            action = "updated"
        else:
            response = requests.post(
                url, json=payload, headers=headers, verify=siem_verify(kibana_url), timeout=30
            )
            action = "created"
            if response.status_code == 409:
                response = requests.put(
                    url, json=payload, headers=headers, verify=siem_verify(kibana_url), timeout=30
                )
                action = "updated"

        if response.status_code in [200, 201]:
            return True, f"Rule '{title}' {action} in {space} space!", rule_id
        return False, f"Failed to {action} rule: {response.status_code} - {response.text}", ""

    except requests.exceptions.RequestException as exc:
        return False, f"Connection error: {exc}", ""


def get_rule_by_id(rule_id: str) -> Optional[Dict]:
    """Get a specific rule by its ID."""
    rules = load_all_rules()
    for rule in rules:
        if rule.get('id') == rule_id:
            return rule
    return None


def get_all_techniques() -> List[str]:
    """Get all unique MITRE techniques from loaded rules."""
    rules = load_all_rules()
    techniques = set()
    for rule in rules:
        for t in rule.get('_techniques', []):
            techniques.add(t)
    return sorted(list(techniques))
