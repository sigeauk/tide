"""
inventory_engine.py - Asset Inventory & CVE Mapping Engine (Phase 2: Enterprise)
"""
from __future__ import annotations
import json, logging, os, re, shutil, xml.etree.ElementTree as ET  # nosec B405 # only parse_nessus_xml, after _refuse_dtd
from datetime import date, datetime
from typing import Any, Dict, List, Optional, Tuple
from app.config import get_settings
from app.services.search_query import SearchQuery
from app.models.inventory import (
    AffectedHost, AppliedDetection, Baseline, BaselineCreate, BaselineTactic, BlindSpot, Classification, CveMatch,
    CveOverviewStats, Host, HostCreate, HostSummary, HostUpdate, InventoryStats, MitreTechnique, SoftwareCreate,
    SoftwareInventory, SoftwareUpdate, System, SystemBaseline, SystemCreate, SystemSummary, SystemUpdate,
    TacticDetection, TacticTechnique, VulnDetection,
    # backward compat aliases
    Playbook, PlaybookCreate, PlaybookStep, StepDetection, StepTechnique,
)
from app.log import siem_label, client_label, system_label

logger = logging.getLogger(__name__)
# A rule id (Kibana saved-object id) rather than a name, in an older mapping's rule_ref.
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

def _get_conn():
    from app.services.database import get_database_service
    return get_database_service().get_connection()


def _cf(alias: str = "", client_id: str = None) -> tuple[str, list]:
    """Build a client_id filter clause. Returns (sql_fragment, params).
    alias: table alias prefix (e.g. 's.' or '' for no alias).
    In multi-DB mode (tenant context active), returns empty clause
    because the database IS the tenant scope — no filtering needed.
    If client_id is None, returns empty clause (no filter)."""
    from app.services.tenant_manager import get_tenant_db_path
    if get_tenant_db_path() is not None:
        return ("", [])
    if client_id is None:
        return ("", [])
    col = f"{alias}client_id" if alias else "client_id"
    return (f" AND {col} = ?", [client_id])

def _row_to_system(r):
    return System(id=r[0], name=r[1], description=r[2], created_at=r[3], updated_at=r[4],
                  classification=r[5] if len(r) > 5 else None, platforms=(r[6] if len(r) > 6 else None) or [])

def _row_to_host(r):
    return Host(id=r[0], system_id=r[1], name=r[2], ip_address=r[3],
                os=r[4], hardware_vendor=r[5], model=r[6], source=r[7], created_at=r[8])

def _row_to_software(r):
    return SoftwareInventory(id=r[0], host_id=r[1], system_id=r[2], name=r[3],
                             version=r[4], vendor=r[5], cpe=r[6], source=r[7], created_at=r[8])


def normalize_technique_id(value: str) -> str:
    """Normalize free-form technique input into a MITRE technique ID when possible."""
    raw = (value or "").strip()
    if not raw:
        return ""

    # Accept legacy UI labels but persist only clean technique IDs.
    raw = re.sub(r"^legacy\s+technique\s*:\s*", "", raw, flags=re.IGNORECASE)
    raw = raw.replace("`", "").strip()

    match = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", raw, flags=re.IGNORECASE)
    if match:
        return match.group(1).upper()

    return ""


_cisa_kev_cache: Optional[list] = None
_cisa_kev_mtime: Optional[float] = None
_cisa_kev_path_used: Optional[str] = None

def _load_cisa_kev():
    global _cisa_kev_cache, _cisa_kev_mtime, _cisa_kev_path_used
    settings = get_settings()
    for path in [settings.cisa_kev_override_path, settings.cisa_kev_path]:
        if path and os.path.exists(path):
            try:
                mtime = os.path.getmtime(path)
                if _cisa_kev_cache is not None and _cisa_kev_path_used == path and _cisa_kev_mtime == mtime:
                    return _cisa_kev_cache
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                    result = data.get("vulnerabilities", data if isinstance(data, list) else [])
                    _cisa_kev_cache = result
                    _cisa_kev_mtime = mtime
                    _cisa_kev_path_used = path
                    return result
            except Exception as exc:
                logger.warning(f"Failed to load CISA KEV from {path}: {exc}")
    logger.warning("No CISA KEV file available.")
    return []


def _wazuh_kev_matches(client_id: str = None) -> Dict[str, Dict[str, List[str]]]:
    """Wazuh's current findings whose CVE is in CISA's catalogue, by device (wazuh_assets); {} when
    the tenant has none or the tables aren't there."""
    from app.services import wazuh_assets
    try:
        with _get_conn() as conn:
            return wazuh_assets.kev_matches_by_host(conn)
    except Exception:
        logger.debug("No Wazuh findings to add to the KEV matches", exc_info=True)
        return {}


def system_wazuh_figures(system_id: str, client_id: str = None) -> Optional[Dict]:
    """A system's Vulnerabilities and Hardening cards over its Wazuh devices (wazuh_assets.system_figures);
    None when it has none, or the tables aren't there."""
    from app.services import wazuh_assets
    try:
        with _get_conn() as conn:
            return wazuh_assets.system_figures(conn, system_id)
    except Exception:
        logger.warning("Could not work out the Wazuh figures of system %s", system_label(system_id, client_id), exc_info=True)
        return None


def system_wazuh_figures_at(system_id: str, at, client_id: str = None) -> Dict:
    """The same two cards as they stood at ``at`` (wazuh_assets.system_figures_at); {} when unknown."""
    from app.services import wazuh_assets
    try:
        with _get_conn() as conn:
            return wazuh_assets.system_figures_at(conn, system_id, at)
    except Exception:
        logger.warning("Could not work out the earlier Wazuh figures of system %s", system_label(system_id, client_id),
                       exc_info=True)
        return {}


def system_wazuh_report(system_id: str, client_id: str = None) -> Tuple[Optional[Dict], List[Dict]]:
    """The report's Wazuh sections: ``(vulnerabilities, hardening)`` (wazuh_assets.system_vulnerability_report
    and system_hardening); ``(None, [])`` when the system has no Wazuh device."""
    from app.services import wazuh_assets
    try:
        with _get_conn() as conn:
            vulns = wazuh_assets.system_vulnerability_report(conn, system_id)
            return vulns, (wazuh_assets.system_hardening(conn, system_id, shown=5) if vulns else [])
    except Exception:
        logger.warning("Could not work out the Wazuh report sections of system %s", system_label(system_id, client_id),
                       exc_info=True)
        return None, []


def _kev_matches(host, software, kev, wz) -> Dict[str, List[str]]:
    """A device's KEV matches: the ones made from its packages, plus Wazuh's findings for it (``wz``,
    from _wazuh_kev_matches) whose CVE is in the catalogue, under the package Wazuh found."""
    out = dict(_match_software_against_kev(software, kev, host_os=host.os or "")) if (software and kev) else {}
    for cve, packages in (wz or {}).get(host.id, {}).items():
        out[cve] = list(dict.fromkeys(list(out.get(cve, [])) + packages))
    return out


def _list_all_hosts_by_system(client_id: str = None) -> Dict[str, List]:
    """Load all hosts grouped by system_id in one query."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, system_id, name, ip_address, os, hardware_vendor, model, source, created_at FROM hosts WHERE 1=1" + frag + " ORDER BY name",
            params,
        ).fetchall()
    result: Dict[str, list] = {}
    for r in rows:
        h = _row_to_host(r)
        result.setdefault(h.system_id, []).append(h)
    return result


def _list_all_software_by_host(client_id: str = None) -> Dict[str, List]:
    """Load all software grouped by host_id in one query."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, host_id, system_id, name, version, vendor, cpe, source, created_at "
            "FROM software_inventory WHERE host_id IS NOT NULL" + frag + " ORDER BY name",
            params,
        ).fetchall()
    result: Dict[str, list] = {}
    for r in rows:
        sw = _row_to_software(r)
        result.setdefault(sw.host_id, []).append(sw)
    return result

_mitre_cve_map_cache: Optional[Dict] = None
_mitre_cve_map_loaded: bool = False

def _load_mitre_cve_map():
    global _mitre_cve_map_cache, _mitre_cve_map_loaded
    if _mitre_cve_map_loaded:
        return _mitre_cve_map_cache or {}
    for p in [
        "/app/data/attack-to-cve.json",
        "/opt/repos/mappings/kev-07.28.2025_attack-16.1-enterprise.json",
        "/opt/repos/mappings/attack-to-cve.json",
    ]:
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    raw = json.load(fh)
                if not raw:
                    _mitre_cve_map_loaded = True
                    _mitre_cve_map_cache = {}
                    return {}
                if isinstance(raw, dict) and "mapping_objects" in raw:
                    inverted = {}
                    for item in raw.get("mapping_objects") or []:
                        if not isinstance(item, dict):
                            continue
                        cve_id = (item.get("capability_id") or "").strip().upper()
                        technique_id = (item.get("attack_object_id") or "").strip().upper()
                        if not cve_id or not cve_id.startswith("CVE-") or not technique_id:
                            continue
                        inverted.setdefault(cve_id, [])
                        if technique_id not in inverted[cve_id]:
                            inverted[cve_id].append(technique_id)
                    _mitre_cve_map_cache = inverted
                else:
                    first_key = next(iter(raw))
                    if first_key.upper().startswith("CVE-"):
                        _mitre_cve_map_cache = {k.upper(): v for k, v in raw.items()}
                    else:
                        inverted = {}
                        for tid, cve_list in raw.items():
                            for cve_id in cve_list:
                                inverted.setdefault(cve_id.upper(), [])
                                if tid not in inverted[cve_id.upper()]:
                                    inverted[cve_id.upper()].append(tid)
                        _mitre_cve_map_cache = inverted
                _mitre_cve_map_loaded = True
                return _mitre_cve_map_cache
            except Exception as exc:
                logger.warning(f"Failed to load MITRE CVE map from {p}: {exc}")
                _mitre_cve_map_loaded = True   # don't retry on every call
                _mitre_cve_map_cache = {}
                return {}
    _mitre_cve_map_loaded = True
    _mitre_cve_map_cache = {}
    return {}

_TECHNIQUE_NAMES = {
    "T1190": "Exploit Public-Facing Application", "T1059": "Command and Scripting Interpreter",
    "T1059.007": "JavaScript", "T1499": "Endpoint Denial of Service",
    "T1499.004": "Application or System Exploitation", "T1558": "Steal or Forge Kerberos Tickets",
    "T1558.003": "Kerberoasting", "T1110": "Brute Force",
    "T1203": "Exploitation for Client Execution", "T1068": "Exploitation for Privilege Escalation",
    "T1210": "Exploitation of Remote Services", "T1133": "External Remote Services",
    "T1505.003": "Web Shell",
}

def _get_covered_techniques(technique_ids, client_id: str = None):
    coverage = {}
    frag, params = _cf("", client_id)
    try:
        with _get_conn() as conn:
            for t_id in technique_ids:
                row = conn.execute(
                    "SELECT COUNT(*) FROM detection_rules WHERE list_contains(mitre_ids, ?)" + frag,
                    [t_id] + params).fetchone()
                coverage[t_id] = int(row[0]) if row else 0
    except Exception as exc:
        logger.warning(f"Failed to query MITRE coverage: {exc}")
        coverage = {t: 0 for t in technique_ids}
    return coverage

def cve_technique_ids(cve_id: str, client_id: str = None) -> List[str]:
    """The ATT&CK techniques a CVE is exploited through: the bundled KEV mapping's, then those
    added to it in TIDE."""
    technique_ids = list(_load_mitre_cve_map().get(cve_id.upper(), []))
    for t in get_cve_technique_overrides(cve_id, client_id=client_id):
        if t not in technique_ids:
            technique_ids.append(t)
    return technique_ids


def get_cve_techniques(cve_id, client_id: str = None):
    technique_ids = cve_technique_ids(cve_id, client_id=client_id)
    if not technique_ids:
        return []
    coverage = _get_covered_techniques(technique_ids, client_id=client_id)
    return [MitreTechnique(technique_id=t_id, name=_TECHNIQUE_NAMES.get(t_id, ""),
                           has_detection=coverage.get(t_id, 0) > 0, rule_count=coverage.get(t_id, 0))
            for t_id in technique_ids]

# --- MITRE Technique Overrides (manual per-CVE additions) ---

def get_cve_technique_overrides(cve_id: str, client_id: str = None) -> List[str]:
    """Return list of manually added technique IDs for a CVE."""
    frag, params = _cf("", client_id)
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT technique_id FROM cve_technique_overrides WHERE cve_id = ?" + frag + " ORDER BY technique_id",
                [cve_id.upper()] + params).fetchall()
        return [r[0] for r in rows]
    except Exception as exc:
        logger.warning(f"get_cve_technique_overrides failed: {exc}")
        return []

def add_cve_technique_override(cve_id: str, technique_id: str, client_id: str = None) -> bool:
    """Add a technique ID override for a CVE. Returns True if inserted."""
    try:
        with _get_conn() as conn:
            if client_id:
                conn.execute(
                    "INSERT INTO cve_technique_overrides (cve_id, technique_id, client_id) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                    [cve_id.upper(), technique_id.upper(), client_id])
            else:
                conn.execute(
                    "INSERT INTO cve_technique_overrides (cve_id, technique_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
                    [cve_id.upper(), technique_id.upper()])
        return True
    except Exception as exc:
        logger.warning(f"add_cve_technique_override failed: {exc}")
        return False

def remove_cve_technique_override(cve_id: str, technique_id: str, client_id: str = None) -> bool:
    """Remove a technique ID override for a CVE. Returns True if deleted."""
    frag, params = _cf("", client_id)
    try:
        with _get_conn() as conn:
            before = conn.execute(
                "SELECT COUNT(*) FROM cve_technique_overrides WHERE cve_id = ? AND technique_id = ?" + frag,
                [cve_id.upper(), technique_id.upper()] + params).fetchone()[0]
            conn.execute(
                "DELETE FROM cve_technique_overrides WHERE cve_id = ? AND technique_id = ?" + frag,
                [cve_id.upper(), technique_id.upper()] + params)
        return bool(before)
    except Exception as exc:
        logger.warning(f"remove_cve_technique_override failed: {exc}")
        return False

# --- Classification CRUD ---
def list_classifications(client_id: str = None) -> List[Classification]:
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute("SELECT id, name, color FROM classifications WHERE 1=1" + frag + " ORDER BY name", params).fetchall()
    return [Classification(id=r[0], name=r[1], color=r[2]) for r in rows]

def get_classification_color(name: Optional[str], client_id: str = None) -> Optional[str]:
    """Return the hex colour for a classification name, or None."""
    if not name:
        return None
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        r = conn.execute("SELECT color FROM classifications WHERE name = ?" + frag, [name] + params).fetchone()
    return r[0] if r else None

def add_classification(name: str, color: str = "#6b7280", client_id: str = None) -> Classification:
    with _get_conn() as conn:
        if client_id:
            row = conn.execute(
                "INSERT INTO classifications (name, color, client_id) VALUES (?, ?, ?) RETURNING id, name, color",
                [name.strip(), color.strip(), client_id]).fetchone()
        else:
            row = conn.execute(
                "INSERT INTO classifications (name, color) VALUES (?, ?) RETURNING id, name, color",
                [name.strip(), color.strip()]).fetchone()
    return Classification(id=row[0], name=row[1], color=row[2])

def delete_classification(cls_id: str, client_id: str = None) -> bool:
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        before = conn.execute("SELECT COUNT(*) FROM classifications WHERE id = ?" + frag, [cls_id] + params).fetchone()[0]
        if before == 0:
            return False
        # Clear classification from any systems using it
        row = conn.execute("SELECT name FROM classifications WHERE id = ?" + frag, [cls_id] + params).fetchone()
        if row:
            conn.execute("UPDATE systems SET classification = NULL WHERE classification = ?" + frag, [row[0]] + params)
        conn.execute("DELETE FROM classifications WHERE id = ?" + frag, [cls_id] + params)
    return True

# --- System CRUD ---
def list_systems(client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, description, created_at, updated_at, classification FROM systems WHERE 1=1" + frag + " ORDER BY name",
            params,
        ).fetchall()
    return [_row_to_system(r) for r in rows]


def count_systems(client_id: str = None) -> int:
    """Lightweight COUNT(*) for the systems table, scoped to the tenant context.

    Avoids materialising full `System` rows + their child queries when a caller
    only needs the cardinality (e.g. badge counts on the Management hub).
    """
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM systems WHERE 1=1" + frag,
            params,
        ).fetchone()
    return int(row[0]) if row else 0

def _cascade_system_client(conn, system_id: str, new_client_id: str):
    """Cascade client_id change to all child tables of a system."""
    child_tables_with_system_id = [
        "hosts", "software_inventory", "applied_detections",
        "blind_spots", "system_baselines",
    ]
    for table in child_tables_with_system_id:
        conn.execute(f"UPDATE {table} SET client_id = ? WHERE system_id = ?",
                     [new_client_id, system_id])
    # Also update host-linked rows in tables that use host_id instead of system_id
    host_ids = [r[0] for r in conn.execute(
        "SELECT id FROM hosts WHERE system_id = ?", [system_id]).fetchall()]
    if host_ids:
        ph = ",".join("?" for _ in host_ids)
        # software_inventory, applied_detections, blind_spots can link via host_id
        for table in ["software_inventory", "applied_detections", "blind_spots"]:
            conn.execute(
                f"UPDATE {table} SET client_id = ? WHERE host_id IN ({ph})",
                [new_client_id] + host_ids)


def assign_system_to_client(system_id: str, client_id: str) -> bool:
    with _get_conn() as conn:
        r = conn.execute("SELECT id, client_id FROM systems WHERE id = ?", [system_id]).fetchone()
        if not r:
            return False
        conn.execute("UPDATE systems SET client_id = ? WHERE id = ?", [client_id, system_id])
        _cascade_system_client(conn, system_id, client_id)
    return True

def unassign_system_from_client(system_id: str, client_id: str, default_client_id: str = None) -> bool:
    with _get_conn() as conn:
        r = conn.execute("SELECT id FROM systems WHERE id = ? AND client_id = ?", [system_id, client_id]).fetchone()
        if not r:
            return False
        target_client = default_client_id or client_id
        conn.execute("UPDATE systems SET client_id = ? WHERE id = ?", [target_client, system_id])
        _cascade_system_client(conn, system_id, target_client)
    return True


def move_system_check(system_id: str, source_client_id: str, target_client_id: str) -> Optional[Dict]:
    """Pre-flight check for moving a system between clients.
    Returns dependency summary dict or None if system not found."""
    from app.services.database import get_database_service
    from app.services.tenant_manager import tenant_context_for, is_multi_db_mode
    db = get_database_service()

    if is_multi_db_mode():
        with tenant_context_for(source_client_id):
            return _move_system_check_inner(system_id, source_client_id, target_client_id, db)
    else:
        return _move_system_check_inner(system_id, source_client_id, target_client_id, db)


def _move_system_check_inner(system_id, source_client_id, target_client_id, db):
    with _get_conn() as conn:
        sys_row = conn.execute(
            "SELECT id, name FROM systems WHERE id = ? AND client_id = ?",
            [system_id, source_client_id]).fetchone()
        if not sys_row:
            return None

        baselines = conn.execute(
            "SELECT sb.playbook_id, p.name FROM system_baselines sb "
            "JOIN playbooks p ON p.id = sb.playbook_id "
            "WHERE sb.system_id = ?", [system_id]).fetchall()

        host_count = conn.execute(
            "SELECT COUNT(*) FROM hosts WHERE system_id = ?", [system_id]).fetchone()[0]
        software_count = conn.execute(
            "SELECT COUNT(*) FROM software_inventory WHERE system_id = ?", [system_id]).fetchone()[0]

        applied_count = conn.execute(
            "SELECT COUNT(*) FROM applied_detections WHERE system_id = ?", [system_id]).fetchone()[0]

    # SIEM compatibility check: are the source and target clients linked to
    # any of the SAME (siem_id, space) destination? Composite key is
    # mandatory — two clients pointing at SIEM_A 'default' and SIEM_B
    # 'default' are NOT compatible even though their space names match
    # (CLAUDE.md §8.2 g4). Every linked destination counts: its name is a label, never a key (§6).
    source_scopes = set(db.get_client_siem_scopes(source_client_id))
    target_scopes = set(db.get_client_siem_scopes(target_client_id))
    shared_scopes = source_scopes & target_scopes
    siem_compatible = bool(shared_scopes)

    return {
        "system_id": system_id,
        "system_name": sys_row[1],
        "baselines": [{"id": b[0], "name": b[1]} for b in baselines],
        "host_count": host_count,
        "software_count": software_count,
        "applied_detections_count": applied_count,
        "siem_compatible": siem_compatible,
        "source_spaces": sorted({sp for _, sp in source_scopes}),
        "target_spaces": sorted({sp for _, sp in target_scopes}),
        "shared_spaces": sorted({sp for _, sp in shared_scopes}),
    }


def _cross_db_copy(src, tgt, table: str, where: str, params: list,
                   new_client_id: str = None) -> int:
    """Copy rows from *src* to *tgt* DuckDB connections.

    If *new_client_id* is provided and the table has a ``client_id``
    column, all copied rows have their ``client_id`` replaced.
    Returns the number of rows copied.
    """
    cols = [c[0] for c in src.execute(f"DESCRIBE {table}").fetchall()]
    rows = src.execute(
        f"SELECT {', '.join(cols)} FROM {table} WHERE {where}", params
    ).fetchall()
    if not rows:
        return 0
    ci_idx = cols.index("client_id") if ("client_id" in cols and new_client_id) else None
    placeholders = ", ".join("?" for _ in cols)
    col_list = ", ".join(cols)
    for row in rows:
        values = list(row)
        if ci_idx is not None:
            values[ci_idx] = new_client_id
        tgt.execute(f"INSERT INTO {table} ({col_list}) VALUES ({placeholders})", values)
    return len(rows)


def move_system_to_client(
    system_id: str,
    source_client_id: str,
    target_client_id: str,
) -> Dict:
    """Move a system between clients with SIEM-aware rule coverage handling. Its baselines are
    its own, so they always go with it.

    In multi-DB mode, physically copies data from the source tenant DB to
    the target tenant DB and deletes from source.
    Returns result dict with move status and what was affected.
    """
    from app.services.tenant_manager import is_multi_db_mode

    check = move_system_check(system_id, source_client_id, target_client_id)
    if check is None:
        raise ValueError("System not found or not owned by source client.")

    if is_multi_db_mode():
        return _move_system_multi_db(system_id, source_client_id, target_client_id, check)
    return _move_system_single_db(system_id, source_client_id, target_client_id, check)


def _move_system_single_db(system_id, source_client_id, target_client_id, check):
    """Legacy single-DB move: UPDATE client_id on all related rows."""
    coverage_reset = False
    reset_count = 0

    with _get_conn() as conn:
        if not check["siem_compatible"]:
            reset_count = conn.execute(
                "SELECT COUNT(*) FROM applied_detections WHERE system_id = ?",
                [system_id]).fetchone()[0]
            conn.execute(
                "DELETE FROM applied_detections WHERE system_id = ?",
                [system_id])
            host_ids = [r[0] for r in conn.execute(
                "SELECT id FROM hosts WHERE system_id = ?", [system_id]).fetchall()]
            if host_ids:
                ph = ",".join("?" for _ in host_ids)
                reset_count += conn.execute(
                    f"SELECT COUNT(*) FROM applied_detections WHERE host_id IN ({ph})",
                    host_ids).fetchone()[0]
                conn.execute(
                    f"DELETE FROM applied_detections WHERE host_id IN ({ph})",
                    host_ids)
            coverage_reset = True

        conn.execute("UPDATE systems SET client_id = ? WHERE id = ?",
                     [target_client_id, system_id])
        _cascade_system_client(conn, system_id, target_client_id)
        conn.execute("UPDATE playbooks SET client_id = ? WHERE system_id = ?",
                     [target_client_id, system_id])
        moved_baselines = check["baselines"]

    logger.info(
        f"System {system_label(system_id)} moved from {client_label(source_client_id)} to {client_label(target_client_id)} "
        f"(coverage_reset={coverage_reset}, baselines_moved={len(moved_baselines)})"
    )
    return {
        "moved": True, "system_id": system_id,
        "system_name": check["system_name"],
        "target_client_id": target_client_id,
        "coverage_reset": coverage_reset,
        "applied_detections_removed": reset_count,
        "baselines_moved": moved_baselines,
        "host_count": check["host_count"],
        "software_count": check["software_count"],
    }


def _move_system_multi_db(system_id, source_client_id, target_client_id, check):
    """Multi-DB move: copy rows from source tenant DB to target, then delete."""
    import duckdb
    from app.services.tenant_manager import resolve_tenant_db_path
    from app.config import get_settings

    settings = get_settings()
    src_path = resolve_tenant_db_path(source_client_id, settings.data_dir)
    tgt_path = resolve_tenant_db_path(target_client_id, settings.data_dir)
    if not src_path or not tgt_path:
        raise ValueError("Both clients must have tenant databases for cross-DB move.")

    siem_compatible = check["siem_compatible"]
    reset_count = 0

    src = duckdb.connect(src_path)
    tgt = duckdb.connect(tgt_path)
    try:
        # Gather host IDs for this system
        host_ids = [r[0] for r in src.execute(
            "SELECT id FROM hosts WHERE system_id = ?", [system_id]).fetchall()]
        host_ph = ",".join("?" for _ in host_ids) if host_ids else None

        # ── Helper to build combined system_id + host_id WHERE clause ──
        def _sys_host_where():
            w = "system_id = ?"
            p = [system_id]
            if host_ids:
                w += f" OR host_id IN ({host_ph})"
                p += host_ids
            return w, p

        # ── Copy to target ──
        _cross_db_copy(src, tgt, "systems", "id = ?", [system_id], target_client_id)
        _cross_db_copy(src, tgt, "hosts", "system_id = ?", [system_id], target_client_id)

        sw_w, sw_p = _sys_host_where()
        _cross_db_copy(src, tgt, "software_inventory", sw_w, sw_p, target_client_id)
        _cross_db_copy(src, tgt, "blind_spots", sw_w, sw_p, target_client_id)

        if siem_compatible:
            _cross_db_copy(src, tgt, "applied_detections", sw_w, sw_p, target_client_id)
        else:
            reset_count = src.execute(
                f"SELECT COUNT(*) FROM applied_detections WHERE {sw_w}", sw_p
            ).fetchone()[0]

        # The system's own baselines, with their techniques, mappings and history
        _cross_db_copy(src, tgt, "playbooks", "system_id = ?", [system_id], target_client_id)
        _cross_db_copy(src, tgt, "system_baselines", "system_id = ?", [system_id], target_client_id)
        _cross_db_copy(src, tgt, "technique_events", "system_id = ?", [system_id], target_client_id)
        steps_of = "SELECT s.id FROM playbook_steps s JOIN playbooks p ON p.id = s.playbook_id WHERE p.system_id = ?"
        _cross_db_copy(src, tgt, "playbook_steps", "playbook_id IN (SELECT id FROM playbooks WHERE system_id = ?)", [system_id])
        _cross_db_copy(src, tgt, "step_techniques", f"step_id IN ({steps_of})", [system_id])
        _cross_db_copy(src, tgt, "step_detections", f"step_id IN ({steps_of})", [system_id])
        _cross_db_copy(src, tgt, "step_sigma_dismissals", "system_id = ?", [system_id], target_client_id)
        from app.services.database import DatabaseService
        for c in (src, tgt):
            c.execute(DatabaseService.STEP_COVERAGE_DDL)
        _cross_db_copy(src, tgt, "step_coverage", f"step_id IN ({steps_of})", [system_id])
        moved_baselines = check["baselines"]
        for (pb_id,) in src.execute("SELECT id FROM playbooks WHERE system_id = ?", [system_id]).fetchall():
            _delete_playbook_rows(src, pb_id)
        src.execute("DELETE FROM system_baselines WHERE system_id = ?", [system_id])
        src.execute("DELETE FROM technique_events WHERE system_id = ?", [system_id])

        # ── Delete system data from source (reverse FK order) ──
        ad_w, ad_p = _sys_host_where()
        src.execute(f"DELETE FROM applied_detections WHERE {ad_w}", ad_p)
        src.execute(f"DELETE FROM blind_spots WHERE {sw_w}", sw_p)
        src.execute(f"DELETE FROM software_inventory WHERE {sw_w}", sw_p)
        src.execute("DELETE FROM hosts WHERE system_id = ?", [system_id])
        src.execute("DELETE FROM systems WHERE id = ?", [system_id])

    finally:
        src.close()
        tgt.close()

    logger.info(
        f"System {system_label(system_id, target_client_id)} moved cross-DB from {client_label(source_client_id)} to "
        f"{client_label(target_client_id)} (siem_reset={not siem_compatible}, "
        f"baselines_moved={len(moved_baselines)})"
    )
    return {
        "moved": True, "system_id": system_id,
        "system_name": check["system_name"],
        "target_client_id": target_client_id,
        "coverage_reset": not siem_compatible,
        "applied_detections_removed": reset_count,
        "baselines_moved": moved_baselines,
        "host_count": check["host_count"],
        "software_count": check["software_count"],
    }

def get_system(system_id, client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        r = conn.execute(
            "SELECT id, name, description, created_at, updated_at, classification, platforms FROM systems WHERE id = ?" + frag,
            [system_id] + params).fetchone()
    return _row_to_system(r) if r else None

def add_system(data, client_id: str = None):
    with _get_conn() as conn:
        if client_id:
            row = conn.execute(
                "INSERT INTO systems (name, description, classification, client_id) VALUES (?, ?, ?, ?) "
                "RETURNING id, name, description, created_at, updated_at, classification",
                [data.name, data.description, getattr(data, 'classification', None), client_id]).fetchone()
        else:
            row = conn.execute(
                "INSERT INTO systems (name, description, classification) VALUES (?, ?, ?) RETURNING id, name, description, created_at, updated_at, classification",
                [data.name, data.description, getattr(data, 'classification', None)]).fetchone()
    return _row_to_system(row)

def edit_system(system_id, data, client_id: str = None):
    current = get_system(system_id, client_id=client_id)
    if not current:
        return None
    name = data.name if data.name is not None else current.name
    desc = data.description if data.description is not None else current.description
    classification = data.classification if data.classification is not None else current.classification
    platforms = data.platforms if data.platforms is not None else current.platforms
    with _get_conn() as conn:
        row = conn.execute(
            "UPDATE systems SET name = ?, description = ?, classification = ?, platforms = ?, updated_at = now() "
            "WHERE id = ? RETURNING id, name, description, created_at, updated_at, classification, platforms",
            [name, desc, classification, platforms or None, system_id]).fetchone()
    return _row_to_system(row) if row else None

def delete_system(system_id, client_id: str = None):
    """Delete a system and everything on it, its history included: a deleted system is gone, from
    figures for earlier dates too."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        before = conn.execute("SELECT COUNT(*) FROM systems WHERE id = ?" + frag, [system_id] + params).fetchone()[0]
        if before == 0:
            return False
        host_ids = [r[0] for r in conn.execute("SELECT id FROM hosts WHERE system_id = ?" + frag, [system_id] + params).fetchall()]
        for h_id in host_ids:
            conn.execute("DELETE FROM software_inventory WHERE host_id = ?", [h_id])
        conn.execute("DELETE FROM software_inventory WHERE system_id = ?", [system_id])
        conn.execute("DELETE FROM hosts WHERE system_id = ?", [system_id])
        for (pb_id,) in conn.execute("SELECT id FROM playbooks WHERE system_id = ?", [system_id]).fetchall():
            _delete_playbook_rows(conn, pb_id)
        conn.execute("DELETE FROM system_baselines WHERE system_id = ?", [system_id])
        conn.execute("DELETE FROM system_coverage_destinations WHERE system_id = ?", [system_id])
        if host_ids:
            hph = ",".join("?" for _ in host_ids)
            conn.execute(f"DELETE FROM applied_detections WHERE host_id IN ({hph})", host_ids)
            conn.execute(f"DELETE FROM blind_spots WHERE host_id IN ({hph})", host_ids)
        conn.execute("DELETE FROM applied_detections WHERE system_id = ?", [system_id])
        conn.execute("DELETE FROM blind_spots WHERE system_id = ?", [system_id])
        conn.execute("DELETE FROM technique_events WHERE system_id = ?", [system_id])
        conn.execute("DELETE FROM systems WHERE id = ?", [system_id])
    return True

# --- Host CRUD ---
def list_hosts(system_id, client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, system_id, name, ip_address, os, hardware_vendor, model, source, created_at FROM hosts WHERE system_id = ?" + frag + " ORDER BY name",
            [system_id] + params).fetchall()
    return [_row_to_host(r) for r in rows]

def get_host(host_id, client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        r = conn.execute(
            "SELECT id, system_id, name, ip_address, os, hardware_vendor, model, source, created_at FROM hosts WHERE id = ?" + frag,
            [host_id] + params).fetchone()
    return _row_to_host(r) if r else None

def add_host(system_id, data, client_id: str = None):
    with _get_conn() as conn:
        if client_id:
            row = conn.execute(
                "INSERT INTO hosts (system_id, name, ip_address, os, hardware_vendor, model, source, client_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id, system_id, name, ip_address, os, hardware_vendor, model, source, created_at",
                [system_id, data.name, data.ip_address, data.os, data.hardware_vendor, data.model, data.source, client_id]).fetchone()
        else:
            row = conn.execute(
                "INSERT INTO hosts (system_id, name, ip_address, os, hardware_vendor, model, source) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id, system_id, name, ip_address, os, hardware_vendor, model, source, created_at",
                [system_id, data.name, data.ip_address, data.os, data.hardware_vendor, data.model, data.source]).fetchone()
    return _row_to_host(row)

def edit_host(host_id, data: HostUpdate, client_id: str = None):
    current = get_host(host_id, client_id=client_id)
    if not current:
        return None
    name = data.name if data.name is not None else current.name
    ip  = data.ip_address if data.ip_address is not None else current.ip_address
    os_ = data.os if data.os is not None else current.os
    hv  = data.hardware_vendor if data.hardware_vendor is not None else current.hardware_vendor
    mod = data.model if data.model is not None else current.model
    with _get_conn() as conn:
        row = conn.execute(
            "UPDATE hosts SET name=?, ip_address=?, os=?, hardware_vendor=?, model=? WHERE id=? "
            "RETURNING id, system_id, name, ip_address, os, hardware_vendor, model, source, created_at",
            [name, ip, os_, hv, mod, host_id]).fetchone()
    return _row_to_host(row) if row else None

def delete_host(host_id, client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        before = conn.execute("SELECT COUNT(*) FROM hosts WHERE id = ?" + frag, [host_id] + params).fetchone()[0]
        if before == 0:
            return False
        conn.execute("DELETE FROM software_inventory WHERE host_id = ?", [host_id])
        conn.execute("DELETE FROM hosts WHERE id = ?", [host_id])
    return True

# --- Software CRUD ---
def list_host_software(host_id, client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, host_id, system_id, name, version, vendor, cpe, source, created_at FROM software_inventory WHERE host_id = ?" + frag + " ORDER BY name",
            [host_id] + params).fetchall()
    return [_row_to_software(r) for r in rows]

def add_host_software(host_id, system_id, data, client_id: str = None):
    with _get_conn() as conn:
        if client_id:
            row = conn.execute(
                "INSERT INTO software_inventory (host_id, system_id, name, version, vendor, cpe, source, client_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id, host_id, system_id, name, version, vendor, cpe, source, created_at",
                [host_id, system_id, data.name, data.version, data.vendor, data.cpe, data.source, client_id]).fetchone()
        else:
            row = conn.execute(
                "INSERT INTO software_inventory (host_id, system_id, name, version, vendor, cpe, source) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id, host_id, system_id, name, version, vendor, cpe, source, created_at",
                [host_id, system_id, data.name, data.version, data.vendor, data.cpe, data.source]).fetchone()
    return _row_to_software(row)

def list_software(system_id, client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, host_id, system_id, name, version, vendor, cpe, source, created_at FROM software_inventory WHERE system_id = ?" + frag + " ORDER BY name",
            [system_id] + params).fetchall()
    return [_row_to_software(r) for r in rows]

def add_software(system_id, data, client_id: str = None):
    with _get_conn() as conn:
        if client_id:
            row = conn.execute(
                "INSERT INTO software_inventory (system_id, name, version, vendor, cpe, source, client_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id, host_id, system_id, name, version, vendor, cpe, source, created_at",
                [system_id, data.name, data.version, data.vendor, data.cpe, data.source, client_id]).fetchone()
        else:
            row = conn.execute(
                "INSERT INTO software_inventory (system_id, name, version, vendor, cpe, source) VALUES (?, ?, ?, ?, ?, ?) RETURNING id, host_id, system_id, name, version, vendor, cpe, source, created_at",
                [system_id, data.name, data.version, data.vendor, data.cpe, data.source]).fetchone()
    return _row_to_software(row)

def get_software(software_id, client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT id, host_id, system_id, name, version, vendor, cpe, source, created_at FROM software_inventory WHERE id = ?" + frag,
            [software_id] + params).fetchone()
    return _row_to_software(row) if row else None

def edit_software(software_id, data: SoftwareUpdate, client_id: str = None):
    current = get_software(software_id, client_id=client_id)
    if not current:
        return None
    name    = data.name    if data.name    is not None else current.name
    version = data.version if data.version is not None else current.version
    vendor  = data.vendor  if data.vendor  is not None else current.vendor
    cpe     = data.cpe     if data.cpe     is not None else current.cpe
    with _get_conn() as conn:
        row = conn.execute(
            "UPDATE software_inventory SET name=?, version=?, vendor=?, cpe=? WHERE id=? "
            "RETURNING id, host_id, system_id, name, version, vendor, cpe, source, created_at",
            [name, version, vendor, cpe, software_id]).fetchone()
    return _row_to_software(row) if row else None

def delete_software(software_id, client_id: str = None):
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        before = conn.execute("SELECT COUNT(*) FROM software_inventory WHERE id = ?" + frag, [software_id] + params).fetchone()[0]
        conn.execute("DELETE FROM software_inventory WHERE id = ?", [software_id])
    return before > 0

# --- Nessus Parser ---
def _refuse_dtd(xml_bytes) -> None:
    """A Nessus file is a user's upload, so it may declare no DOCTYPE or entity: then no entity can be
    expanded or fetched when it is parsed. A Nessus export never declares one."""
    import xml.parsers.expat

    def refuse(*_args):
        raise ValueError("The file declares a DOCTYPE or entities, which a Nessus export never does, so it wasn't imported.")
    scan = xml.parsers.expat.ParserCreate()
    scan.StartDoctypeDeclHandler = refuse
    scan.EntityDeclHandler = refuse
    try:
        scan.Parse(xml_bytes, True)
    except xml.parsers.expat.ExpatError as exc:
        raise ValueError(f"Invalid XML: {exc}") from exc


def parse_nessus_xml(xml_bytes, system_id, client_id: str = None):
    warnings = []
    hosts_created = 0
    software_inserted = 0
    _refuse_dtd(xml_bytes)
    try:
        root = ET.fromstring(xml_bytes)  # nosec B314 # _refuse_dtd refused any DOCTYPE or entity first
    except ET.ParseError as exc:
        raise ValueError(f"Invalid XML: {exc}") from exc
    for report_host in root.iter("ReportHost"):
        host_name = report_host.get("name", "unknown")
        ip_address = None
        os_name = None
        for prop in report_host.iter("HostProperties"):
            for tag in prop.iter("tag"):
                tag_name = tag.get("name", "")
                if tag_name == "host-ip":
                    ip_address = tag.text
                elif tag_name in ("operating-system", "os"):
                    os_name = tag.text
        try:
            host = add_host(system_id, HostCreate(name=host_name, ip_address=ip_address, os=os_name, source="nessus"), client_id=client_id)
            hosts_created += 1
        except Exception as exc:
            msg = f"Failed to create host {host_name!r}: {exc}"
            logger.warning(msg); warnings.append(msg); continue
        existing = set()
        for item in report_host.iter("ReportItem"):
            cpe_values = [el.text.strip() for el in item.iter("cpe") if el.text]
            software_name = None
            software_version = None
            vendor = None
            for cpe in cpe_values:
                parts = cpe.split(":")
                if len(parts) >= 4:
                    vendor = parts[2].replace("_", " ").title() if parts[2] else None
                    software_name = parts[3].replace("_", " ").title() if parts[3] else None
                    software_version = parts[4] if len(parts) >= 5 else None
                    break
            if not software_name:
                po = (item.findtext("plugin_output") or "").strip()
                nm = re.search(r"(?:Product|Application|Software)\s*:\s*(.+)", po, re.IGNORECASE)
                vm = re.search(r"(?:Version|Ver)\s*:\s*([\d][^\s]*)", po, re.IGNORECASE)
                if nm: software_name = nm.group(1).strip()
                if vm: software_version = vm.group(1).strip()
            # Only import items that have a CPE or an explicit software name
            # from plugin_output. Do NOT fall back to pluginName — those are
            # audit/info plugin titles (e.g. "Microsoft Windows SMB Shares
            # Enumeration") and are not actual software.
            if not software_name:
                continue
            key = (software_name.lower(), (software_version or "").lower())
            if key in existing:
                continue
            existing.add(key)
            try:
                add_host_software(host.id, system_id, SoftwareCreate(
                    name=software_name, version=software_version,
                    vendor=vendor, cpe=cpe_values[0] if cpe_values else None, source="nessus"), client_id=client_id)
                software_inserted += 1
            except Exception as exc:
                msg = f"Failed to insert {software_name!r} on {host_name!r}: {exc}"
                logger.warning(msg); warnings.append(msg)
    logger.info(f"Nessus: {hosts_created} hosts, {software_inserted} software, {len(warnings)} warnings")
    return hosts_created, software_inserted, warnings

# --- CVE Matching ---
_CVE_RANSOMWARE_YES = {"known", "yes", "true"}

def _kev_to_cve_match(kev, affected_hosts=None, matched_software=None, techniques=None,
                       detections=None):
    """Build a CveMatch from a raw KEV dict."""
    ransomware_raw = (kev.get("knownRansomwareCampaignUse") or "").lower()
    return CveMatch(
        cve_id=kev.get("cveID", ""),
        vendor_project=kev.get("vendorProject", ""),
        product=kev.get("product", ""),
        vulnerability_name=kev.get("vulnerabilityName", ""),
        short_description=kev.get("shortDescription", ""),
        date_added=kev.get("dateAdded", ""),
        due_date=kev.get("dueDate", ""),
        known_ransomware=ransomware_raw in _CVE_RANSOMWARE_YES,
        notes=kev.get("notes"),
        matched_software=matched_software or [],
        affected_hosts=affected_hosts or [],
        techniques=techniques or [],
        detections=detections or [],
    )


def _match_software_against_kev(
    software_list,
    kev_entries,
    host_os: str = "",
    apply_version_gate: bool = True,
) -> Dict[str, List[str]]:
    """
    Returns {cve_id: matched_software_names} for software that matches KEV entries.

    When apply_version_gate=True (default) and host_os is provided, Windows OS-level
    CVEs that do not affect the host's specific build number are suppressed to
    eliminate false positives caused by simple keyword matching.
    """
    from app.engine.cpe_validator import should_include_match, Cpe

    matches: Dict[str, List[str]] = {}
    # Only software WITH a CPE can participate in matching — items without a
    # CPE have no verifiable identity and would cause massive false positives.
    sw_with_cpe = [sw for sw in software_list if sw.cpe]
    if not sw_with_cpe:
        return matches
    host_sw_cpes: List[str] = [sw.cpe for sw in sw_with_cpe]

    # Pre-parse CPEs once to avoid repeated parsing in the inner loop
    sw_parsed = []
    for sw in sw_with_cpe:
        cpe_obj = Cpe.parse(sw.cpe)
        sw_parsed.append((sw, sw.cpe.lower(),
                          (cpe_obj.vendor or "").lower() if cpe_obj else "",
                          (cpe_obj.product or "").lower() if cpe_obj else ""))

    for kev in kev_entries:
        cve_id = kev.get("cveID", "")
        vendor_proj = (kev.get("vendorProject") or "").lower()
        product = (kev.get("product") or "").lower()
        notes = (kev.get("notes") or "").lower()
        for sw, sw_cpe_lower, cpe_vendor, cpe_product in sw_parsed:
            # Match via CPE string appearing in KEV notes
            cpe_in_notes = sw_cpe_lower in notes
            # Match via CPE vendor+product identity against KEV vendor/product
            identity_match = (cpe_vendor and cpe_vendor == vendor_proj and
                              cpe_product and cpe_product == product)
            if not (cpe_in_notes or identity_match):
                continue

            # Version gate: suppress CVEs whose version ranges don't cover this build
            if apply_version_gate and cve_id:
                if not should_include_match(cve_id, kev, [sw.cpe], host_sw_cpes):
                    continue

            if cve_id not in matches:
                matches[cve_id] = [sw.name]
            elif sw.name not in matches[cve_id]:
                matches[cve_id].append(sw.name)
    return matches

def get_host_vulnerabilities(host_id, client_id: str = None):
    host = get_host(host_id, client_id=client_id)
    if not host:
        return []
    software = list_host_software(host_id, client_id=client_id)
    wz = _wazuh_kev_matches(client_id)
    if not software and host.id not in wz:
        return []

    detections = list_cve_detections(client_id=client_id)
    applied_map = _load_applied_detections(client_id=client_id)
    # Enrich detections with applied_to so templates can check per-host coverage
    for dets in detections.values():
        _enrich_detections_with_applied(dets, applied_map)

    # KEV keyword matching, version-gated against the local NVD JSON
    kev = _load_cisa_kev()
    kev_by_id = {k.get("cveID", ""): k for k in (kev or [])}
    matched_map: Dict[str, List[str]] = {}
    if kev:
        matched_map = _kev_matches(host, software, kev, wz)

    out = []
    for cve_id, sw_names in matched_map.items():
        kev_entry = kev_by_id.get(cve_id)
        if not kev_entry:
            continue
        out.append(_kev_to_cve_match(
            kev_entry,
            matched_software=sw_names,
            techniques=get_cve_techniques(cve_id, client_id=client_id),
            detections=detections.get(cve_id, []),
        ))

    return sorted(out, key=lambda m: (m.date_added or "0"), reverse=True)

def get_system_vulnerabilities(system_id, client_id: str = None):
    system = get_system(system_id, client_id=client_id)
    if not system:
        return []
    kev = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    kev_by_id = {k.get("cveID", ""): k for k in (kev or [])}
    detections = list_cve_detections(client_id=client_id)
    combined_sw: Dict[str, List[str]] = {}          # cve_id -> sw names
    combined_hosts: Dict[str, List[AffectedHost]] = {}
    all_software = _list_all_software_by_host(client_id=client_id)

    for host in list_hosts(system_id, client_id=client_id):
        software = all_software.get(host.id, list_host_software(host.id, client_id=client_id))
        if not kev or (not software and host.id not in wz):
            continue
        ah = AffectedHost(host_id=host.id, name=host.name, ip_address=host.ip_address,
                          system_id=system.id, system_name=system.name)

        # KEV keyword matches for this host
        for cve_id, sw_names in _kev_matches(host, software, kev, wz).items():
            if cve_id not in combined_hosts:
                combined_hosts[cve_id] = [ah]
                combined_sw[cve_id] = list(dict.fromkeys(sw_names))
            else:
                if not any(a.host_id == host.id for a in combined_hosts[cve_id]):
                    combined_hosts[cve_id].append(ah)
                for sn in sw_names:
                    if sn not in combined_sw[cve_id]:
                        combined_sw[cve_id].append(sn)

    out = []
    for cve_id, hosts_list in combined_hosts.items():
        kev_entry = kev_by_id.get(cve_id)
        if not kev_entry:
            continue
        out.append(_kev_to_cve_match(
            kev_entry,
            affected_hosts=hosts_list,
            matched_software=combined_sw.get(cve_id, []),
            detections=detections.get(cve_id, []),
        ))

    return sorted(out, key=lambda m: (m.date_added or "0"), reverse=True)

def get_all_cve_overview(client_id: str = None):
    """Return all KEV entries. Matched entries (with affected hosts) come first."""
    kev_entries = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    if not kev_entries:
        return []
    detections = list_cve_detections(client_id=client_id)
    applied_map = _load_applied_detections(client_id=client_id)
    systems = list_systems(client_id=client_id)
    all_hosts = _list_all_hosts_by_system(client_id=client_id)
    all_software = _list_all_software_by_host(client_id=client_id)
    # Enrich detections with applied_to
    for cve_id_key, dets in detections.items():
        _enrich_detections_with_applied(dets, applied_map)
    # Load all CVE blind spots once
    all_blind_spots = _load_all_blind_spots("cve")
    # Build map: cve_id -> List[AffectedHost]
    affected_by_cve: Dict[str, List[AffectedHost]] = {}
    for system in systems:
        for host in all_hosts.get(system.id, []):
            software = all_software.get(host.id, [])
            if not software and host.id not in wz:
                continue
            matches = _kev_matches(host, software, kev_entries, wz)
            for cve_id in matches:
                cve_dets = detections.get(cve_id, [])
                cve_bs = all_blind_spots.get(cve_id, [])
                status, rule_names = _compute_coverage_status(host.id, system.id, cve_dets, applied_map, cve_bs)
                ah = AffectedHost(host_id=host.id, name=host.name, ip_address=host.ip_address,
                                  system_id=system.id, system_name=system.name,
                                  coverage_status=status,
                                  applied_rule_names=rule_names)
                affected_by_cve.setdefault(cve_id, [])
                if not any(a.host_id == host.id for a in affected_by_cve[cve_id]):
                    affected_by_cve[cve_id].append(ah)
    matched_rows, unmatched_rows = [], []
    for kev in kev_entries:
        cve_id = kev.get("cveID", "")
        hosts = affected_by_cve.get(cve_id, [])
        cve_dets = detections.get(cve_id, [])
        row = _kev_to_cve_match(kev, affected_hosts=hosts, detections=cve_dets)
        if hosts:
            matched_rows.append(row)
        else:
            unmatched_rows.append(row)
    matched_rows.sort(key=lambda m: m.date_added, reverse=True)
    unmatched_rows.sort(key=lambda m: m.date_added, reverse=True)
    return matched_rows + unmatched_rows

def get_cve_detail(cve_id, client_id: str = None):
    kev_entries = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    kev_entry = next((k for k in kev_entries if k.get("cveID", "").upper() == cve_id.upper()), None)
    if not kev_entry:
        return None
    detections = list_cve_detections(client_id=client_id)
    applied_map = _load_applied_detections(client_id=client_id)
    cve_dets = detections.get(cve_id.upper(), [])
    _enrich_detections_with_applied(cve_dets, applied_map)
    cve_blind_spots = get_blind_spots("cve", cve_id.upper(), client_id=client_id)
    all_affected: List[AffectedHost] = []
    matched_sw: List[str] = []
    all_hosts = _list_all_hosts_by_system(client_id=client_id)
    all_software = _list_all_software_by_host(client_id=client_id)
    for system in list_systems(client_id=client_id):
        for host in all_hosts.get(system.id, []):
            software = all_software.get(host.id, [])
            matches = _kev_matches(host, software, kev_entries, wz)
            if cve_id.upper() in {k.upper() for k in matches}:
                match_key = next(k for k in matches if k.upper() == cve_id.upper())
                if not any(a.host_id == host.id for a in all_affected):
                    status, rule_names = _compute_coverage_status(host.id, system.id, cve_dets, applied_map, cve_blind_spots)
                    all_affected.append(AffectedHost(
                        host_id=host.id, name=host.name, ip_address=host.ip_address,
                        system_id=system.id, system_name=system.name,
                        coverage_status=status,
                        software_count=len(software),
                        source=host.source,
                        applied_rule_names=rule_names))
                for sw_name in matches[match_key]:
                    if sw_name not in matched_sw:
                        matched_sw.append(sw_name)
    return _kev_to_cve_match(kev_entry, affected_hosts=all_affected,
                             matched_software=matched_sw,
                             techniques=get_cve_techniques(cve_id, client_id=client_id),
                             detections=cve_dets)

# --- Summaries ---
def get_system_summaries(client_id: str = None):
    systems = list_systems(client_id=client_id)
    if not systems:
        return []
    all_hosts = _list_all_hosts_by_system(client_id=client_id)
    all_software = _list_all_software_by_host(client_id=client_id)
    kev = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    detections = list_cve_detections(client_id=client_id)
    applied_map = _load_applied_detections(client_id=client_id)
    # Preload baseline assignment counts per system
    baseline_counts: dict[str, int] = {}
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT system_id, COUNT(*) FROM system_baselines GROUP BY system_id"
            ).fetchall()
        baseline_counts = {str(system_id): int(cnt) for system_id, cnt in rows}
    except Exception:
        baseline_counts = {}
    summaries = []
    for system in systems:
        hosts = all_hosts.get(system.id, [])
        sw_count = sum(len(all_software.get(h.id, [])) for h in hosts)
        # Keep systems list baseline expansions visually consistent with the
        # system detail assurance-baseline cards by including step-level
        # detection metadata (pill coloring + detection counts).
        system_baselines = get_system_baselines(system.id, include_detection_details=True, client_id=client_id)
        # Count unique CVEs affecting this system with one pass
        vuln_cves: set = set()
        # Track per-host vuln/detected counts for worst-case RAG
        has_red = False
        has_amber = False
        for host in hosts:
            software = all_software.get(host.id, [])
            if not software and host.id not in wz:
                continue
            host_vulns: set = set()
            if kev:
                m = _kev_matches(host, software, kev, wz)
                host_vulns.update(m.keys())
                vuln_cves.update(m.keys())
            if host_vulns:
                # Check if all CVEs on this host have an applied detection
                host_detected = 0
                for cve_id in host_vulns:
                    for det in detections.get(cve_id, []):
                        if any(ad.host_id == host.id or ad.system_id == system.id for ad in applied_map.get(det.id, [])):
                            host_detected += 1
                            break
                if host_detected >= len(host_vulns):
                    has_amber = True
                else:
                    has_red = True
        if has_red:
            worst_status = "red"
        elif has_amber:
            worst_status = "amber"
        else:
            worst_status = "green"
        # Across its baselines, as its page scores them: covered (and effectively) of those scored.
        scored = sum(b["total_steps"] - b["na_steps"] for b in system_baselines)
        covered_steps = sum(b["covered_steps"] for b in system_baselines)
        effective_steps = sum(b["effective_steps"] for b in system_baselines)
        summaries.append(SystemSummary(
            system=system, host_count=len(hosts), vuln_count=len(vuln_cves),
            software_count=sw_count,
            baseline_count=baseline_counts.get(str(system.id), 0),
            baseline_coverage_pct=int(round(covered_steps / scored * 100)) if scored else 0,
            baseline_effective_pct=int(round(effective_steps / scored * 100)) if scored else 0,
            baselines=system_baselines,
            worst_status=worst_status))
    return summaries

def get_host_summaries(system_id, client_id: str = None):
    hosts = list_hosts(system_id, client_id=client_id)
    if not hosts:
        return []
    all_software = _list_all_software_by_host(client_id=client_id)
    kev = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    detections = list_cve_detections(client_id=client_id)
    applied_map = _load_applied_detections(client_id=client_id)
    from app.services import wazuh_assets
    try:
        with _get_conn() as conn:
            agents = wazuh_assets.host_counts(conn, [h.id for h in hosts])
    except Exception:
        logger.debug("No Wazuh agent facts for the devices", exc_info=True)
        agents = {}
    summaries = []
    for host in hosts:
        software = all_software.get(host.id, [])
        vuln_count = 0
        detected_count = 0
        if software or host.id in wz:
            vuln_cves: set = set()
            if kev:
                m = _kev_matches(host, software, kev, wz)
                vuln_cves.update(m.keys())
            vuln_count = len(vuln_cves)
            # Only count as detected if a detection is actually applied to this host or its system
            for cve_id in vuln_cves:
                for det in detections.get(cve_id, []):
                    if any(ad.host_id == host.id or ad.system_id == system_id for ad in applied_map.get(det.id, [])):
                        detected_count += 1
                        break
        sw_names = [sw.name for sw in software] if software else []
        summaries.append(HostSummary(host=host, software_count=len(software), vuln_count=vuln_count,
                                     detected_count=detected_count, software_names=sw_names,
                                     wazuh=agents.get(host.id)))
    return summaries

# --- Stats for Dashboard ---
def get_inventory_stats(client_id: str = None) -> InventoryStats:
    """Fast aggregated stats for dashboard widget."""
    frag, params = _cf("", client_id)
    try:
        with _get_conn() as conn:
            env_count = conn.execute("SELECT COUNT(*) FROM systems WHERE 1=1" + frag, params).fetchone()[0]
            host_count = conn.execute("SELECT COUNT(*) FROM hosts WHERE 1=1" + frag, params).fetchone()[0]
            sw_count = conn.execute("SELECT COUNT(*) FROM software_inventory WHERE host_id IS NOT NULL" + frag, params).fetchone()[0]
            baseline_count = conn.execute("SELECT COUNT(*) FROM playbooks WHERE 1=1" + frag, params).fetchone()[0]
            baseline_assignment_count = conn.execute("SELECT COUNT(*) FROM system_baselines WHERE 1=1" + frag, params).fetchone()[0]
            last_scan_row = conn.execute(
                "SELECT MAX(created_at) FROM hosts WHERE 1=1" + frag, params).fetchone()
            last_scan = str(last_scan_row[0])[:10] if last_scan_row and last_scan_row[0] else None
    except Exception as exc:
        logger.warning(f"get_inventory_stats DB error: {exc}")
        return InventoryStats()
    # CVE matching is expensive — use overview to count affected hosts
    kev = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    if not kev:
        return InventoryStats(environment_count=env_count, host_count=host_count,
                              software_count=sw_count,
                              baseline_count=baseline_count,
                              baseline_assignment_count=baseline_assignment_count,
                              last_scan=last_scan)
    affected_hosts_set: set = set()
    matched_cves: set = set()
    all_hosts = _list_all_hosts_by_system(client_id=client_id)
    all_software = _list_all_software_by_host(client_id=client_id)
    for system in list_systems(client_id=client_id):
        for host in all_hosts.get(system.id, []):
            sw = all_software.get(host.id, [])
            if not sw and host.id not in wz:
                continue
            m = _kev_matches(host, sw, kev, wz)
            if m:
                affected_hosts_set.add(host.id)
                matched_cves.update(m.keys())
    return InventoryStats(
        environment_count=env_count, host_count=host_count, software_count=sw_count,
        unique_vuln_count=len(matched_cves), affected_host_count=len(affected_hosts_set),
        baseline_count=baseline_count, baseline_assignment_count=baseline_assignment_count,
        last_scan=last_scan,
    )

def get_cve_overview_stats(cves=None, client_id: str = None) -> CveOverviewStats:
    """Stats for the CVE Overview header cards.
    If *cves* (output of get_all_cve_overview) is passed, derive stats from it
    to avoid recomputing the expensive host/software matching.
    """
    kev = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    total_kev = len(kev)
    if not total_kev:
        return CveOverviewStats()
    # Count ransomware
    ransomware_count = sum(1 for k in kev
                          if (k.get("knownRansomwareCampaignUse") or "").lower() in _CVE_RANSOMWARE_YES)

    if cves is not None:
        # Derive from pre-computed overview data
        affected_cves: set = set()
        affected_hosts_set: set = set()
        for c in cves:
            if c.affected_hosts:
                affected_cves.add(c.cve_id)
                for h in c.affected_hosts:
                    affected_hosts_set.add(h.host_id)
    else:
        # Fallback: compute from scratch with batch loading
        affected_cves = set()
        affected_hosts_set = set()
        all_hosts = _list_all_hosts_by_system(client_id=client_id)
        all_software = _list_all_software_by_host(client_id=client_id)
        for system in list_systems(client_id=client_id):
            for host in all_hosts.get(system.id, []):
                sw = all_software.get(host.id, [])
                if not sw and host.id not in wz:
                    continue
                m = _kev_matches(host, sw, kev, wz)
                if m:
                    affected_hosts_set.add(host.id)
                    affected_cves.update(m.keys())

    detections = list_cve_detections(client_id=client_id)
    detected_count = len(detections)
    ransomware_cves = {k.get("cveID", "") for k in kev
                      if (k.get("knownRansomwareCampaignUse") or "").lower() in _CVE_RANSOMWARE_YES}
    ransomware_undetected = len(ransomware_cves - set(detections.keys()))
    return CveOverviewStats(
        total_kev=total_kev, matched_count=len(affected_cves),
        affected_hosts=len(affected_hosts_set), ransomware_count=ransomware_count,
        detected_count=detected_count, ransomware_undetected=ransomware_undetected,
    )

# --- Detection CRUD ---
def list_cve_detections(client_id: str = None) -> Dict[str, List[VulnDetection]]:
    """Returns {cve_id: [VulnDetection, ...]} for all recorded detection rules."""
    frag, params = _cf("", client_id)
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT id, cve_id, rule_ref, note, source, created_at FROM vuln_detections WHERE 1=1" + frag,
                params,
            ).fetchall()
        result: Dict[str, List[VulnDetection]] = {}
        for r in rows:
            det = VulnDetection(id=r[0], cve_id=r[1], rule_ref=_resolve_rule_ref(r[2]), note=r[3], source=r[4], created_at=r[5])
            result.setdefault(r[1], []).append(det)
        return result
    except Exception as exc:
        logger.warning(f"list_cve_detections error: {exc}")
        return {}

def get_cve_detections(cve_id: str, client_id: str = None) -> List[VulnDetection]:
    """Return all detection entries for a given CVE."""
    frag, params = _cf("", client_id)
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT id, cve_id, rule_ref, note, source, created_at FROM vuln_detections WHERE cve_id = ?" + frag + " ORDER BY created_at",
                [cve_id.upper()] + params).fetchall()
        return [VulnDetection(id=r[0], cve_id=r[1], rule_ref=_resolve_rule_ref(r[2]), note=r[3], source=r[4], created_at=r[5]) for r in rows]
    except Exception as exc:
        logger.warning(f"get_cve_detections error: {exc}")
        return []

def add_cve_detection(cve_id: str, rule_ref: Optional[str] = None, note: Optional[str] = None, source: str = "manual", client_id: str = None) -> Optional[VulnDetection]:
    """Add a new detection entry for a CVE. Returns the created entry."""
    cve_id = cve_id.upper()
    with _get_conn() as conn:
        if client_id:
            row = conn.execute(
                "INSERT INTO vuln_detections (cve_id, rule_ref, note, source, client_id) VALUES (?, ?, ?, ?, ?) RETURNING id, cve_id, rule_ref, note, source, created_at",
                [cve_id, rule_ref, note, source, client_id]).fetchone()
        else:
            row = conn.execute(
                "INSERT INTO vuln_detections (cve_id, rule_ref, note, source) VALUES (?, ?, ?, ?) RETURNING id, cve_id, rule_ref, note, source, created_at",
                [cve_id, rule_ref, note, source]).fetchone()
    if row:
        return VulnDetection(id=row[0], cve_id=row[1], rule_ref=row[2], note=row[3], source=row[4], created_at=row[5])
    return None

def remove_cve_detection(detection_id: str, client_id: str = None) -> bool:
    """Remove a single detection entry by its ID."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        before = conn.execute("SELECT COUNT(*) FROM vuln_detections WHERE id = ?" + frag, [detection_id] + params).fetchone()[0]
        conn.execute("DELETE FROM vuln_detections WHERE id = ?" + frag, [detection_id] + params)
    return before > 0

def get_rules_for_cve_techniques(cve_id: str, client_id: str = None) -> Dict[str, list]:
    """Returns {technique_id: [DetectionRule]} for all techniques mapped to this CVE."""
    from app.services.database import get_database_service
    db = get_database_service()
    techniques = get_cve_techniques(cve_id, client_id=client_id)
    result: Dict[str, list] = {}
    for t in techniques:
        rules = db.get_rules_for_technique(t.technique_id, enabled_only=False, client_id=client_id)
        if rules:
            result[t.technique_id] = rules
    return result


def get_all_siem_rules(client_id: str = None) -> list:
    """Return a list of ALL SIEM rules [{rule_id, name, mitre_ids, severity, enabled}] for dropdowns.

    The client's own rules: its database's ``detection_rules``, which holds only them. ``client_id``
    picks that database (``tenant_context_for``), so a call outside a request, or from another
    client's, can't read the wrong one. No ``WHERE client_id``: since migration 37 the table has no
    such column."""
    from contextlib import nullcontext
    from app.services.database import get_database_service
    from app.services.tenant_manager import tenant_context_for
    db = get_database_service()
    with (tenant_context_for(client_id) if client_id else nullcontext()), db.get_connection() as conn:
        rows = conn.execute(
            "SELECT rule_id, name, mitre_ids, severity, enabled, siem_id, space, deprecated "
            "FROM detection_rules ORDER BY name"
        ).fetchall()
        # Each row is one rule at one destination, and the same rule at two destinations is two
        # genuinely different choices to map -- so they must be distinguishable in the picker,
        # by the destination's own name, not collapsed into identical-looking duplicates.
        dest_names = {}
        if client_id:
            try:
                for d in (db.get_client_siems(client_id) or []):
                    dest_names[(d.get("id"), str(d.get("space") or "default"))] = (
                        d.get("name") or d.get("label") or d.get("space")
                    )
            except Exception:
                logger.warning("Destination names unavailable for the rule picker", exc_info=True)
    out = []
    for rid, name, mitre, sev, enabled, siem_id, space, deprecated in rows:
        space = space or "default"
        out.append({
            "rule_id": rid, "name": name, "mitre_ids": mitre or [], "severity": sev or "",
            "enabled": bool(enabled), "siem_id": siem_id, "space": space,
            "deprecated": bool(deprecated),
            "destination": dest_names.get((siem_id, space)) or space,
        })
    return out


# --- Tier 3: Applied Detection CRUD ---

def apply_detection(detection_id: str, system_id: Optional[str] = None, host_id: Optional[str] = None, client_id: str = None) -> Optional[AppliedDetection]:
    """Apply a detection rule to a system or individual host (Tier 3).
    When system_id is given, creates per-host rows for every host in that system
    so that coverage can be managed individually per host."""
    if not system_id and not host_id:
        return None
    last: Optional[AppliedDetection] = None
    with _get_conn() as conn:
        if host_id:
            dup = conn.execute(
                "SELECT id FROM applied_detections WHERE detection_id = ? AND host_id = ?",
                [detection_id, host_id]).fetchone()
            if dup:
                return AppliedDetection(id=dup[0], detection_id=detection_id, host_id=host_id)
            if client_id:
                row = conn.execute(
                    "INSERT INTO applied_detections (detection_id, system_id, host_id, client_id) VALUES (?, NULL, ?, ?) RETURNING id, detection_id, system_id, host_id, applied_at",
                    [detection_id, host_id, client_id]).fetchone()
            else:
                row = conn.execute(
                    "INSERT INTO applied_detections (detection_id, system_id, host_id) VALUES (?, NULL, ?) RETURNING id, detection_id, system_id, host_id, applied_at",
                    [detection_id, host_id]).fetchone()
            if row:
                return AppliedDetection(id=row[0], detection_id=row[1], system_id=row[2], host_id=row[3], applied_at=row[4])
        elif system_id:
            # Remove any old system-level row (system_id set, host_id NULL)
            conn.execute(
                "DELETE FROM applied_detections WHERE detection_id = ? AND system_id = ? AND host_id IS NULL",
                [detection_id, system_id])
            # Expand to per-host rows so each host can be managed individually
            host_rows = conn.execute(
                "SELECT id FROM hosts WHERE system_id = ?", [system_id]
            ).fetchall()
            if not host_rows:
                # No hosts in system — store a system-level row so coverage is tracked.
                # Will be expanded to per-host rows when hosts are later added.
                dup = conn.execute(
                    "SELECT id FROM applied_detections WHERE detection_id = ? AND system_id = ? AND host_id IS NULL",
                    [detection_id, system_id]).fetchone()
                if not dup:
                    if client_id:
                        row = conn.execute(
                            "INSERT INTO applied_detections (detection_id, system_id, host_id, client_id) VALUES (?, ?, NULL, ?) RETURNING id, detection_id, system_id, host_id, applied_at",
                            [detection_id, system_id, client_id]).fetchone()
                    else:
                        row = conn.execute(
                            "INSERT INTO applied_detections (detection_id, system_id, host_id) VALUES (?, ?, NULL) RETURNING id, detection_id, system_id, host_id, applied_at",
                            [detection_id, system_id]).fetchone()
                    if row:
                        last = AppliedDetection(id=row[0], detection_id=row[1], system_id=row[2], host_id=row[3], applied_at=row[4])
                else:
                    last = AppliedDetection(id=dup[0], detection_id=detection_id, system_id=system_id)
            else:
                for (hid,) in host_rows:
                    dup = conn.execute(
                        "SELECT id FROM applied_detections WHERE detection_id = ? AND host_id = ?",
                        [detection_id, hid]).fetchone()
                    if dup:
                        last = AppliedDetection(id=dup[0], detection_id=detection_id, host_id=hid)
                        continue
                    if client_id:
                        row = conn.execute(
                            "INSERT INTO applied_detections (detection_id, system_id, host_id, client_id) VALUES (?, NULL, ?, ?) RETURNING id, detection_id, system_id, host_id, applied_at",
                            [detection_id, hid, client_id]).fetchone()
                    else:
                        row = conn.execute(
                            "INSERT INTO applied_detections (detection_id, system_id, host_id) VALUES (?, NULL, ?) RETURNING id, detection_id, system_id, host_id, applied_at",
                            [detection_id, hid]).fetchone()
                    if row:
                        last = AppliedDetection(id=row[0], detection_id=row[1], system_id=row[2], host_id=row[3], applied_at=row[4])
    return last


def remove_applied_detection(applied_id: str, client_id: str = None) -> bool:
    """Remove an applied detection entry by its ID."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        before = conn.execute("SELECT COUNT(*) FROM applied_detections WHERE id = ?" + frag, [applied_id] + params).fetchone()[0]
        conn.execute("DELETE FROM applied_detections WHERE id = ?" + frag, [applied_id] + params)
    return before > 0


def remove_detection_for_system(detection_id: str, system_id: str, client_id: str = None) -> int:
    """Remove applied detection rows for all hosts in a system (and any system-level row). Returns count removed."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        # Verify system ownership when client_id is provided
        if client_id:
            owner = conn.execute("SELECT client_id FROM systems WHERE id = ?", [system_id]).fetchone()
            if not owner or owner[0] != client_id:
                return 0
        count = 0
        host_ids = [r[0] for r in conn.execute(
            "SELECT id FROM hosts WHERE system_id = ?", [system_id]).fetchall()]
        if host_ids:
            placeholders = ",".join("?" for _ in host_ids)
            count += conn.execute(
                f"DELETE FROM applied_detections WHERE detection_id = ? AND host_id IN ({placeholders})" + frag,
                [detection_id] + host_ids + params).rowcount
        # Also remove system-level row (used when system has no hosts)
        count += conn.execute(
            "DELETE FROM applied_detections WHERE detection_id = ? AND system_id = ? AND host_id IS NULL" + frag,
            [detection_id, system_id] + params).rowcount
    return count


def _load_applied_detections(client_id: str = None) -> Dict[str, List[AppliedDetection]]:
    """Load all applied detections keyed by detection_id for fast lookup.
    Migrates any legacy system-level rows (system_id set, host_id NULL) to per-host rows."""
    frag, params = _cf("", client_id)
    try:
        with _get_conn() as conn:
            # Migrate legacy system-level rows to per-host rows
            legacy = conn.execute(
                "SELECT id, detection_id, system_id FROM applied_detections WHERE system_id IS NOT NULL AND host_id IS NULL"
            ).fetchall()
            for leg_id, det_id, sys_id in legacy:
                host_ids = [r[0] for r in conn.execute(
                    "SELECT id FROM hosts WHERE system_id = ?", [sys_id]).fetchall()]
                if not host_ids:
                    continue  # Keep system-level row when system has no hosts
                for hid in host_ids:
                    dup = conn.execute(
                        "SELECT id FROM applied_detections WHERE detection_id = ? AND host_id = ?",
                        [det_id, hid]).fetchone()
                    if not dup:
                        conn.execute(
                            "INSERT INTO applied_detections (detection_id, system_id, host_id) VALUES (?, NULL, ?)",
                            [det_id, hid])
                conn.execute("DELETE FROM applied_detections WHERE id = ?", [leg_id])

            rows = conn.execute(
                "SELECT id, detection_id, system_id, host_id, applied_at FROM applied_detections WHERE 1=1" + frag,
                params).fetchall()
        result: Dict[str, List[AppliedDetection]] = {}
        for r in rows:
            ad = AppliedDetection(id=r[0], detection_id=r[1], system_id=r[2], host_id=r[3], applied_at=r[4])
            result.setdefault(r[1], []).append(ad)
        return result
    except Exception as exc:
        logger.warning(f"_load_applied_detections error: {exc}")
        return {}


def _compute_coverage_status(host_id: str, system_id: str,
                             cve_detections: List[VulnDetection],
                             applied_map: Dict[str, List[AppliedDetection]],
                             blind_spots: Optional[List[BlindSpot]] = None) -> Tuple[str, List[str]]:
    """Compute traffic-light status for a host against a CVE's detections.
    Returns (status, rule_names) where status is 'red'|'amber'|'grey' and rule_names are applied rule labels."""
    # Check for blind spots first
    if blind_spots:
        for bs in blind_spots:
            if bs.host_id == host_id:
                return "grey", []
    if not cve_detections:
        return "red", []
    applied_names: List[str] = []
    for det in cve_detections:
        for ad in applied_map.get(det.id, []):
            if ad.host_id == host_id:
                label = _resolve_rule_ref(det.rule_ref) or det.note or "Rule"
                if label not in applied_names:
                    applied_names.append(label)
    if applied_names:
        return "amber", applied_names
    return "red", []


def _resolve_rule_ref(rule_ref: Optional[str]) -> Optional[str]:
    """If rule_ref looks like a UUID/rule_id, look up the human-readable name
    from detection_rules. Otherwise return as-is.

    Orphan handling (4.1.14): when a rule_ref looks like a rule UUID but no
    matching ``detection_rules`` row exists in the active tenant DB, we now
    return ``"⚠ Detached: <short_uuid>"`` instead of the bare UUID. This
    happens when the operator removes a SIEM mapping (or moves a SIEM to a
    different space) and the orphan-sweep in
    ``app/services/sync.py:run_elastic_sync`` has cleaned up the
    ``detection_rules`` rows. The mapping in ``step_detections`` /
    ``vuln_detections`` is intentionally preserved (no FK cascade — see
    schema in ``app/services/tenant_manager.py``) so the operator's hours of
    baseline-mapping work survive a temporary sync regression or a deliberate
    promote-to-staging move. The "Detached" prefix tells them the link still
    exists but the source rule is currently absent from production rules,
    while keeping the short UUID for debugging.
    """
    if not rule_ref:
        return None
    # Quick heuristic: UUIDs are 32+ hex chars with dashes
    stripped = rule_ref.replace("-", "")
    if len(stripped) >= 32 and all(c in '0123456789abcdefABCDEF' for c in stripped):
        try:
            with _get_conn() as conn:
                row = conn.execute(
                    "SELECT name FROM detection_rules WHERE rule_id = ?", [rule_ref]
                ).fetchone()
            if row and row[0]:
                return row[0]
            # UUID-shaped but not present in the tenant's detection_rules —
            # mark as Detached so the operator can distinguish "rule
            # temporarily missing" from "free-text rule reference".
            return f"⚠ Detached: {rule_ref[:8]}"
        except Exception:
            pass
    return rule_ref


def _enrich_detections_with_applied(detections: List[VulnDetection],
                                    applied_map: Dict[str, List[AppliedDetection]]) -> List[VulnDetection]:
    """Attach applied_to entries to each VulnDetection."""
    for det in detections:
        det.applied_to = applied_map.get(det.id, [])
    return detections


def _bs_cols(alias: str = "") -> str:
    """The blind_spots columns every reader selects, in the order ``_bs_from_row`` reads them."""
    p = f"{alias}." if alias else ""
    return (f"{p}id, {p}entity_type, {p}entity_id, {p}system_id, {p}host_id, {p}reason, {p}created_by, "
            f"{p}created_at, COALESCE({p}override_type, 'gap'), {p}review_by, {p}updated_at, {p}updated_by")


def _bs_from_row(r) -> BlindSpot:
    return BlindSpot(id=r[0], entity_type=r[1], entity_id=r[2], system_id=r[3], host_id=r[4],
                     reason=r[5], created_by=r[6] or "", created_at=r[7], override_type=r[8] or "gap",
                     review_by=r[9], updated_at=r[10], updated_by=r[11] or "")


def _load_all_blind_spots(entity_type: str, client_id: str = None) -> Dict[str, List[BlindSpot]]:
    """Load all blind spots of a given type, grouped by entity_id."""
    frag, params = _cf("", client_id)
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                f"SELECT {_bs_cols()} FROM blind_spots WHERE entity_type = ?" + frag,
                [entity_type] + params,
            ).fetchall()
        result: Dict[str, List[BlindSpot]] = {}
        for r in rows:
            result.setdefault(r[2], []).append(_bs_from_row(r))
        return result
    except Exception:
        return {}

# --- CISA Feed ---
def save_mitre_cve_map(json_bytes: bytes) -> int:
    """Validate and persist a CVE→ATT&CK mapping file. Returns entry count."""
    try:
        data = json.loads(json_bytes)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Mapping file must be a JSON object.")
    path = "/app/data/attack-to-cve.json"
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        shutil.move(tmp, path)
    except Exception as exc:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise RuntimeError(f"Failed to save mapping file: {exc}") from exc
    logger.info(f"MITRE CVE mapping updated: {len(data)} entries written to {path}")
    return len(data)

def ingest_cisa_feed(json_bytes):
    settings = get_settings()
    override_path = settings.cisa_kev_override_path
    try:
        data = json.loads(json_bytes)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON: {exc}") from exc
    vulns = data.get("vulnerabilities", data if isinstance(data, list) else None)
    if vulns is None:
        raise ValueError("JSON must contain a vulnerabilities array or be a top-level array.")
    count = len(vulns)
    override_dir = os.path.dirname(override_path)
    if override_dir:
        os.makedirs(override_dir, exist_ok=True)
    tmp = override_path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        shutil.move(tmp, override_path)
    except Exception as exc:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise RuntimeError(f"Failed to persist CISA KEV override: {exc}") from exc
    logger.info(f"CISA KEV override written: {count} entries to {override_path}")
    # Invalidate memory cache so next load picks up the new file
    global _cisa_kev_cache, _cisa_kev_mtime, _cisa_kev_path_used
    _cisa_kev_cache = None
    _cisa_kev_mtime = None
    _cisa_kev_path_used = None
    return count


# ---------------------------------------------------------------------------
# Report Data Builders
# ---------------------------------------------------------------------------

STATUS_LABELS = {"green": "Covered", "amber": "Known gap", "grey": "Not applicable", "red": "No coverage"}
PARTIAL_LABEL = "Partial coverage"      # an amber technique with coverage beside its known gaps (#92)
_PRIORITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
REPORT_TECHNIQUE_SCOPES = ("gaps", "all", "none")


def _rules_synced(client_id: Optional[str]) -> str:
    """A report's "Rules last synced" (rule_issues.report_synced)."""
    from app.services import rule_issues
    from app.services.database import get_database_service
    return rule_issues.report_synced(get_database_service(), client_id)


def build_system_report_data(system_id: str, include_devices: bool = True, client_id: str = None,
                             baseline_ids: Optional[List[str]] = None, techniques: str = "gaps",
                             include_wazuh: bool = True) -> Optional[Dict]:
    """Everything a system's report shows, for the chosen baselines (all of them when none are named).

    The figures are the system page's own: the same techniques and statuses, the metric strip's
    totals (``step_totals``) over the chosen baselines, and each technique as its window shows it
    (``get_system_step_details``). ``techniques`` picks which get a detail entry: 'gaps' (no
    coverage or a known gap), 'all' or 'none'. ``include_wazuh`` adds ``wazuh`` (the Wazuh devices'
    vulnerabilities) and ``hardening`` (their CIS benchmark results), when the system has such devices.
    """
    system = get_system(system_id, client_id=client_id)
    if not system:
        return None

    view = get_system_steps(system_id, client_id=client_id)
    chosen = [b for b in view["baselines"] if not baseline_ids or b["id"] in baseline_ids]
    order = {b["id"]: i for i, b in enumerate(chosen)}
    rows = sorted(
        (s for s in view["steps"] if s["baseline_id"] in order),
        key=lambda s: (order[s["baseline_id"]], tactic_sort_key(s["tactic"], "attack"), s.get("step_number") or 0),
    )
    details = get_system_step_details(system_id, list(order), client_id=client_id)
    techs = [_report_technique(r, details[r["step_id"]]) for r in rows if r["step_id"] in details]

    totals = step_totals(rows)
    scored = totals["total"] - totals["na"]
    undefined = view["coverage_undefined"]
    coverage_pct = None if undefined else (round(totals["covered"] / scored * 100) if scored else 0)
    effective_pct = None if undefined else (round(totals["effective"] / scored * 100) if scored else 0)

    baselines = []
    for b in chosen:
        bt = step_totals([r for r in rows if r["baseline_id"] == b["id"]])
        b_scored = bt["total"] - bt["na"]
        baselines.append({**b, "totals": bt,
                          "coverage_pct": round(bt["covered"] / b_scored * 100) if b_scored else 0,
                          "effective_pct": round(bt["effective"] / b_scored * 100) if b_scored else 0})

    scope = techniques if techniques in REPORT_TECHNIQUE_SCOPES else "gaps"
    detailed = [t for t in techs if scope == "all" or (scope == "gaps" and t["status"] in ("red", "amber"))]
    for t in detailed:
        t["detailed"] = True
    gaps = sorted(
        (t for t in techs if t["status"] in ("red", "amber")),
        key=lambda t: (_PRIORITY_RANK.get(t["priority"], 4), tactic_sort_key(t["tactic"], "attack"), t["title"].lower()),
    )

    counted = set(get_system_coverage_destinations(system_id, client_id=client_id))
    try:
        dest_names = _destination_names(client_id)
    except Exception:
        logger.warning("Destination names unavailable for the system report", exc_info=True)
        dest_names = {}
    data = {
        "system": {
            "name": system.name, "description": system.description or "",
            "classification": system.classification or "",
            "classification_color": _css_color(get_classification_color(system.classification, client_id=client_id))
                                    if system.classification else None,
        },
        "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        "rules_synced": _rules_synced(client_id),
        "baselines": baselines,
        "all_baselines": len(chosen) == len(view["baselines"]),
        "totals": totals,
        "coverage_pct": coverage_pct,
        "effective_pct": effective_pct,
        "coverage_undefined": undefined,
        "narrative": _coverage_narrative(totals, coverage_pct, len(chosen)),
        "trend": _coverage_trend(system_id, baselines, client_id),
        "techniques": techs,
        "technique_scope": scope,
        "detailed_techniques": detailed,
        "priority_gaps": gaps,
        **_siem_coverage(techs, details, counted, undefined, dest_names),
        "rule_health": _report_rule_health(techs, details, dest_names),
    }
    data.update(_system_device_report(system_id, client_id=client_id) if include_devices else _NO_DEVICES)
    data["wazuh"], data["hardening"] = system_wazuh_report(system_id, client_id=client_id) if include_wazuh else (None, [])
    return data


def _report_rule_health(techs: List[Dict], details: Dict[str, Dict], dest_names: Dict[Tuple[str, str], Dict]) -> Dict:
    """The system report's Rule health (#80): Rule Monitoring's open findings on the rules covering
    its techniques, those that count and are applied here (each copy that counts)."""
    from app.services import rule_issues
    rules = {key: d["name"] for t in techs for d in details[t["step_id"]]["detections"]
             if d["counts"] and d["applied"] for key in d.get("counted_rules") or []}
    with _get_conn() as conn:
        return rule_issues.report_rule_health(conn, rules, {k: (v or {}).get("name") for k, v in dest_names.items()})


def _report_technique(row: Dict, detail: Dict) -> Dict:
    """One technique as the report shows it: its card's facts and, from its window, what covers
    it -- each with the date it was added -- and its ATT&CK techniques."""
    coverage = []
    for b in detail["blind_spots"]:
        na = b["override_type"] == "na"
        review = ""
        if b["review_by"]:
            review = f"Review {'was due' if b['review_due'] else 'by'} {b['review_by'].isoformat()}"
        coverage.append({
            "label": "Not applicable" if na else "Known gap", "name": b["reason"], "url": "",
            "added": b["created_at"], "by": b["created_by"], "note": review,
            "flag": "Review due" if b["review_due"] else "", "tone": "muted" if na else "warning",
        })
    for w in detail["watched"]:
        coverage.append({
            "label": w["kind_label"], "name": w["title"], "url": w["url"], "added": w["created_at"],
            "by": w["created_by"], "note": w["rationale"], "flag": "Non-alerting", "tone": "info",
        })
    for d in detail["detections"]:
        if d["source"] == "manual":
            flag, tone = "Recorded by hand", "success"
        elif d["unresolved"]:
            flag, tone = "Needs relinking", "warning"
        elif not d["counts"]:
            flag, tone = NOT_COUNTED_FLAG.get(d["why_not"], "Not in SIEM coverage"), "danger"
        elif not d["applied"]:
            flag, tone = "Not applied", "warning"
        elif not d["effective"]:
            flag, tone = "Not effective", "warning"
        else:
            flag, tone = "Counts", "success"
        coverage.append({
            "label": "Rule", "name": d["name"], "url": "", "added": d["created_at"], "by": d["created_by"],
            "destination": d["destination"] or (d["space"] if d["siem_id"] else ""),
            "note": d["unresolved_reason"] if d["unresolved"] else d["evidence"]["how"],
            "score": d["score"] if d["evidence"]["applicable"] else None,
            "enabled": d["enabled"], "validation_status": d["validation_status"],
            "flag": flag, "tone": tone,
        })
    step = detail["step"]
    return {
        "step_id": row["step_id"], "number": row.get("step_number"), "title": row["title"],
        "description": row.get("description") or "",
        "baseline_id": row["baseline_id"], "baseline_name": row["baseline_name"], "tactic": row["tactic"],
        "status": detail["status"],
        "status_label": PARTIAL_LABEL if detail["partial"] else STATUS_LABELS.get(detail["status"], "No coverage"),
        "non_alerting": detail["non_alerting"], "partial": detail["partial"], "review_due": detail["review_due"],
        "not_effective": detail["not_effective"], "not_effective_why": detail["not_effective_why"],
        "evidence_how": detail["evidence_how"],
        "priority": step.priority, "priority_label": dict(STEP_PRIORITIES).get(step.priority, ""),
        "category_label": dict(STEP_CATEGORIES).get(step.category, ""),
        "attack": detail["techniques"],
        "evidence_score": detail["evidence_score"], "evidence_rule": detail["evidence_rule"],
        "mapped_count": detail["mapped_count"], "uncounted_count": detail["uncounted_count"],
        # Enabled rules anywhere at the tenant's destinations carrying its ATT&CK ids ("N to consider").
        "suggestion_count": row.get("suggestion_count") or 0,
        "mark_reason": detail["blind_spot_reason"],
        "coverage": coverage,
        "rule_names": [d["name"] for d in detail["detections"] if d["counts"]],
        # Counted rules that can't work now (#79), and those that don't count, each with why.
        "not_effective_rule_names": [d["name"] for d in detail["detections"]
                                     if d["counts"] and d["source"] != "manual" and not d["effective"]],
        "uncounted_rules": [{"name": d["name"], "why": NOT_COUNTED[d["why_not"]]}
                            for d in detail["detections"] if not d["counts"]],
        "uncounted_note": _uncounted_note({d["why_not"] for d in detail["detections"] if not d["counts"]}),
        "detailed": False,
    }


def _uncounted_note(whys: set) -> str:
    """A technique's mapped rules that don't count, in a phrase: why, for a report's gaps."""
    if not whys:
        return ""
    if "destination" not in whys:
        return "Mapped rules are disabled or deprecated"
    return "Mapped only outside SIEM coverage" if len(whys) == 1 else "Mapped rules disabled or outside SIEM coverage"


def _siem_coverage(techs: List[Dict], details: Dict[str, Dict], counted: set, undefined: bool,
                   dest_names: Dict[Tuple[str, str], Dict]) -> Dict:
    """Coverage by SIEM destination: each destination this system counts, and every one its
    techniques have rules mapped at. Rules at a destination it does not count are listed apart --
    mapped, but not coverage."""
    by_dest: Dict[Tuple[str, str], Dict] = {}

    def dest(key):
        if key not in by_dest:
            by_dest[key] = {"name": (dest_names.get(key) or {}).get("name") or key[1],
                            "color": _css_color((dest_names.get(key) or {}).get("color")),
                            "counted": undefined or key in counted,
                            "rules": set(), "mapped": set(), "covering": set()}
        return by_dest[key]

    for key in sorted(counted):
        dest(key)
    uncounted = []
    for t in techs:
        for d in details[t["step_id"]]["detections"]:
            if d["source"] != "siem" or not d["siem_id"]:
                continue
            row = dest((d["siem_id"], d["space"] or "default"))
            row["rules"].add(d["name"])
            row["mapped"].add(t["step_id"])
            if d["counts"] and d["applied"] and not d["unresolved"]:
                row["covering"].add(t["step_id"])
            if not d["counts"]:
                uncounted.append({"rule": d["name"], "destination": row["name"], "technique": t["title"],
                                  "baseline": t["baseline_name"], "added": d["created_at"],
                                  "why": NOT_COUNTED_FLAG[d["why_not"]]})
    rows = [
        {"name": r["name"], "color": r["color"], "counted": r["counted"], "rules": len(r["rules"]),
         "mapped": len(r["mapped"]), "covering": len(r["covering"])}
        for r in by_dest.values()
    ]
    rows.sort(key=lambda r: (not r["counted"], r["name"].lower()))
    return {"siem_coverage": rows, "uncounted_mappings": uncounted}


def _css_color(value: Optional[str]) -> Optional[str]:
    """A user-set colour only if it is a plain hex colour: it is written into the report's CSS."""
    return value if value and re.fullmatch(r"#[0-9a-fA-F]{3,8}", value) else None


def _coverage_trend(system_id: str, baselines: List[Dict], client_id: str = None) -> List[Dict]:
    """The report's coverage trend: each chosen baseline's techniques by status at the end of each
    week, from the technique history (past_figures.weekly_coverage), named. A baseline whose history
    doesn't replay to the figures the report shows today is left out; nothing when there's none."""
    from app.services import past_figures
    from app.services.database import get_database_service
    try:
        points = past_figures.weekly_coverage(get_database_service(), client_id, system_id, [b["id"] for b in baselines])
    except Exception:
        logger.warning("Coverage trend unavailable for the system report", exc_info=True)
        return []
    today = {p["baseline_id"]: (p["green"], p["amber"], p["red"], p["grey"]) for p in points}   # the last is now
    shown = {b["id"]: b["name"] for b in baselines
             if today.get(b["id"]) == tuple(b["totals"][k] for k in ("covered", "gap", "none", "na"))}
    return [{**p, "baseline_name": shown[p["baseline_id"]]} for p in points if p["baseline_id"] in shown]


def _coverage_narrative(totals: Dict[str, int], coverage_pct: Optional[int], n_baselines: int) -> str:
    """Two plain sentences on where the chosen baselines stand."""
    if not totals["total"]:
        return "No techniques are defined in the selected baselines yet."
    scope = f"{totals['total']} technique{'s' if totals['total'] != 1 else ''} across {n_baselines} baseline{'s' if n_baselines != 1 else ''}"
    if coverage_pct is None:
        return (f"{scope}. No SIEM coverage destinations are set for this system, so coverage is not scored "
                f"yet: {totals['covered']} are covered by rules wherever they are, {totals['none']} have no coverage.")
    open_items = f"{totals['none']} ha{'ve' if totals['none'] != 1 else 's'} no coverage and {totals['gap']} {'are' if totals['gap'] != 1 else 'is a'} known gap{'s' if totals['gap'] != 1 else ''}"
    return f"{scope}, {coverage_pct}% covered ({totals['covered']} of {totals['total'] - totals['na']} scored). {open_items}."


_NO_DEVICES = {
    "total_hosts": 0, "total_cves": 0, "red_hosts": 0, "amber_hosts": 0, "green_hosts": 0, "grey_hosts": 0,
    "total_red_pairs": 0, "total_amber_pairs": 0, "total_grey_pairs": 0, "coverage_ratio": 100,
    "top5_cves": [], "host_rows": [], "all_cves": [],
}


def _system_device_report(system_id: str, client_id: str = None) -> Dict:
    """The device sections of a system's report: each host's KEV CVEs with their RAG status."""
    kev = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    kev_by_id = {k.get("cveID", ""): k for k in (kev or [])}
    detections = list_cve_detections(client_id=client_id)
    applied_map = _load_applied_detections(client_id=client_id)
    for dets in detections.values():
        _enrich_detections_with_applied(dets, applied_map)

    all_software = _list_all_software_by_host(client_id=client_id)
    hosts = list_hosts(system_id, client_id=client_id)
    all_blind_spots = _load_all_blind_spots("cve", client_id=client_id)

    host_rows: List[Dict] = []
    all_cves: Dict[str, Dict] = {}  # cve_id -> {kev_entry, hosts: [...], detections, techniques}

    for host in hosts:
        software = all_software.get(host.id, [])
        host_cves: List[Dict] = []
        if (software or host.id in wz) and kev:
            matches = _kev_matches(host, software, kev, wz)
            for cve_id, sw_names in matches.items():
                cve_dets = detections.get(cve_id, [])
                cve_bs = all_blind_spots.get(cve_id, [])
                status, rule_names = _compute_coverage_status(host.id, system_id, cve_dets, applied_map, cve_bs)
                host_cves.append({"cve_id": cve_id, "status": status, "rule_names": rule_names, "sw_names": sw_names})
                if cve_id not in all_cves:
                    kev_entry = kev_by_id.get(cve_id, {})
                    techniques = get_cve_techniques(cve_id)
                    all_cves[cve_id] = {
                        "cve_id": cve_id,
                        "vulnerability_name": kev_entry.get("vulnerabilityName", cve_id),
                        "vendor_project": kev_entry.get("vendorProject", ""),
                        "product": kev_entry.get("product", ""),
                        "short_description": kev_entry.get("shortDescription", ""),
                        "known_ransomware": (kev_entry.get("knownRansomwareCampaignUse", "") or "").lower() in ("known", "yes"),
                        "date_added": kev_entry.get("dateAdded", ""),
                        "techniques": [{"id": t.technique_id, "name": t.name, "has_detection": t.has_detection} for t in techniques],
                        "detections": [{"rule_ref": d.rule_ref, "note": d.note, "source": d.source} for d in cve_dets],
                        "hosts_red": [], "hosts_amber": [], "hosts_grey": [],
                    }
                if status == "red":
                    all_cves[cve_id]["hosts_red"].append({"name": host.name, "ip": host.ip_address or ""})
                elif status == "grey":
                    all_cves[cve_id]["hosts_grey"].append({
                        "name": host.name, "ip": host.ip_address or "",
                        "reason": next((bs.reason for bs in cve_bs if bs.host_id == host.id), ""),
                    })
                else:
                    all_cves[cve_id]["hosts_amber"].append({
                        "name": host.name, "ip": host.ip_address or "", "rule_names": rule_names,
                    })

        red_count = sum(1 for c in host_cves if c["status"] == "red")
        amber_count = sum(1 for c in host_cves if c["status"] == "amber")
        grey_count = sum(1 for c in host_cves if c["status"] == "grey")
        if not host_cves:
            rag = "green"
        elif red_count == 0 and grey_count == 0:
            rag = "amber"
        elif red_count == 0:
            rag = "grey"
        else:
            rag = "red"
        host_rows.append({
            "name": host.name, "ip": host.ip_address or "", "os": host.os or "", "rag": rag,
            "cve_count": len(host_cves), "red_count": red_count, "amber_count": amber_count,
            "grey_count": grey_count, "cves": host_cves,
        })

    total_red_pairs = sum(len(c["hosts_red"]) for c in all_cves.values())
    total_amber_pairs = sum(len(c["hosts_amber"]) for c in all_cves.values())
    sorted_cves = sorted(all_cves.values(), key=lambda c: len(c["hosts_red"]), reverse=True)
    return {
        "total_hosts": len(hosts),
        "total_cves": len(all_cves),
        "red_hosts": sum(1 for h in host_rows if h["rag"] == "red"),
        "amber_hosts": sum(1 for h in host_rows if h["rag"] == "amber"),
        "green_hosts": sum(1 for h in host_rows if h["rag"] == "green"),
        "grey_hosts": sum(1 for h in host_rows if h["rag"] == "grey"),
        "total_red_pairs": total_red_pairs,
        "total_amber_pairs": total_amber_pairs,
        "total_grey_pairs": sum(len(c["hosts_grey"]) for c in all_cves.values()),
        "coverage_ratio": round(total_amber_pairs / (total_amber_pairs + total_red_pairs) * 100)
                          if (total_amber_pairs + total_red_pairs) else 100,
        "top5_cves": sorted_cves[:5],
        "host_rows": host_rows,
        "all_cves": sorted_cves,
    }


def build_cve_report_data(cve_id: str, search_filter: str = "", client_id: str = None) -> Optional[Dict]:
    """Build all data needed for the CVE Audit Report."""
    kev_entries = _load_cisa_kev()
    wz = _wazuh_kev_matches(client_id)
    kev_entry = next((k for k in kev_entries if k.get("cveID", "").upper() == cve_id.upper()), None)
    if not kev_entry:
        return None

    detections_map = list_cve_detections(client_id=client_id)
    applied_map = _load_applied_detections(client_id=client_id)
    cve_dets = detections_map.get(cve_id.upper(), [])
    _enrich_detections_with_applied(cve_dets, applied_map)

    techniques = get_cve_techniques(cve_id, client_id=client_id)
    technique_rules = get_rules_for_cve_techniques(cve_id, client_id=client_id)
    cve_blind_spots = get_blind_spots("cve", cve_id.upper(), client_id=client_id)

    # Build affected systems/hosts matrix
    all_hosts_by_sys = _list_all_hosts_by_system(client_id=client_id)
    all_software = _list_all_software_by_host(client_id=client_id)
    systems_map: Dict[str, Dict] = {}
    host_search = SearchQuery(search_filter)

    for system in list_systems(client_id=client_id):
        for host in all_hosts_by_sys.get(system.id, []):
            if not host_search.matches(host.name, host.ip_address):
                continue
            software = all_software.get(host.id, [])
            if not software and host.id not in wz:
                continue
            matches = _kev_matches(host, software, kev_entries, wz)
            if cve_id.upper() not in {k.upper() for k in matches}:
                continue
            status, rule_names = _compute_coverage_status(host.id, system.id, cve_dets, applied_map, cve_blind_spots)
            bs_reason = next((bs.reason for bs in cve_blind_spots if bs.host_id == host.id), "")
            if system.id not in systems_map:
                systems_map[system.id] = {
                    "system_name": system.name,
                    "system_id": system.id,
                    "hosts": [],
                }
            systems_map[system.id]["hosts"].append({
                "name": host.name,
                "ip": host.ip_address or "",
                "os": host.os or "",
                "status": status,
                "rule_names": rule_names,
                "blind_spot_reason": bs_reason,
            })

    grouped_systems = sorted(systems_map.values(), key=lambda s: s["system_name"])

    total_hosts = sum(len(s["hosts"]) for s in grouped_systems)
    red_count = sum(1 for s in grouped_systems for h in s["hosts"] if h["status"] == "red")
    amber_count = sum(1 for s in grouped_systems for h in s["hosts"] if h["status"] == "amber")
    grey_count = sum(1 for s in grouped_systems for h in s["hosts"] if h["status"] == "grey")

    kev_ransomware = (kev_entry.get("knownRansomwareCampaignUse", "") or "").lower() in ("known", "yes")

    return {
        "cve_id": cve_id.upper(),
        "vulnerability_name": kev_entry.get("vulnerabilityName", cve_id),
        "vendor_project": kev_entry.get("vendorProject", ""),
        "product": kev_entry.get("product", ""),
        "short_description": kev_entry.get("shortDescription", ""),
        "date_added": kev_entry.get("dateAdded", ""),
        "due_date": kev_entry.get("dueDate", ""),
        "known_ransomware": kev_ransomware,
        "notes": kev_entry.get("notes", ""),
        "is_kev": True,
        "techniques": [{"id": t.technique_id, "name": t.name, "has_detection": t.has_detection, "rule_count": t.rule_count} for t in techniques],
        "detections": [{"rule_ref": d.rule_ref, "note": d.note, "source": d.source} for d in cve_dets],
        "technique_rules": {tid: [{"name": r.name, "severity": getattr(r, "severity", "")} for r in rules] for tid, rules in technique_rules.items()},
        "grouped_systems": grouped_systems,
        "total_systems": len(grouped_systems),
        "total_hosts": total_hosts,
        "red_count": red_count,
        "amber_count": amber_count,
        "grey_count": grey_count,
        "generated_at": __import__("datetime").datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        "rules_synced": _rules_synced(client_id),
    }


def build_baseline_report_data(baseline_id: str, client_id: str = None) -> Optional[Dict]:
    """Build the data for a template's report: its definition only. A template carries no
    coverage and has no link to the systems it was applied to -- each system's report covers
    its own copy."""
    playbook = get_playbook(baseline_id, client_id=client_id)
    if not playbook:
        return None
    total_techniques = sum(len(step.techniques) for step in playbook.tactics)

    # Build steps list for template
    steps = []
    for step in playbook.tactics:
        steps.append({
            "step_number": step.step_number,
            "title": step.title,
            "tactic": step.tactic,
            "techniques": [
                {"technique_id": t.technique_id, "has_detection": False}
                for t in step.techniques
            ],
            "detections": [
                {"rule_ref": d.rule_ref, "note": d.note}
                for d in step.detections
            ],
        })

    return {
        "baseline_id": baseline_id,
        "baseline_name": playbook.name,
        "description": playbook.description or "",
        "total_steps": len(playbook.tactics),
        "total_techniques": total_techniques,
        "steps": steps,
        "generated_at": __import__("datetime").datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
    }


# ---------------------------------------------------------------------------
# Baselines — Engine
# ---------------------------------------------------------------------------

def list_playbooks(client_id: str = None) -> List[Playbook]:
    """Every template. A system's own copies are reached through that system."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, description, created_at, updated_at FROM playbooks WHERE system_id IS NULL"
            + frag + " ORDER BY name",
            params,
        ).fetchall()
    result = []
    for r in rows:
        pb = Playbook(id=r[0], name=r[1], description=r[2] or "", created_at=r[3], updated_at=r[4])
        pb.tactics = _get_playbook_steps(r[0])
        result.append(pb)
    return result


def template_names(client_id: str = None) -> List[Tuple[str, str]]:
    """(id, name) of every template, A → Z: a list to pick one from, without their techniques."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        return [(r[0], r[1]) for r in conn.execute(
            "SELECT id, name FROM playbooks WHERE system_id IS NULL" + frag + " ORDER BY lower(name)", params,
        ).fetchall()]


def count_playbooks(client_id: str = None) -> int:
    """Lightweight COUNT(*) of templates.

    Used by the Management hub badge count to avoid the per-playbook
    `_get_playbook_steps` fan-out triggered by `list_playbooks`.
    """
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM playbooks WHERE system_id IS NULL" + frag,
            params,
        ).fetchone()
    return int(row[0]) if row else 0

def assign_baseline_to_client(baseline_id: str, client_id: str) -> bool:
    with _get_conn() as conn:
        r = conn.execute("SELECT id, client_id FROM playbooks WHERE id = ?", [baseline_id]).fetchone()
        if not r:
            return False
        conn.execute("UPDATE playbooks SET client_id = ? WHERE id = ?", [client_id, baseline_id])
        # Cascade to system_baselines linking this playbook
        conn.execute("UPDATE system_baselines SET client_id = ? WHERE playbook_id = ?",
                     [client_id, baseline_id])
    return True

def unassign_baseline_from_client(baseline_id: str, client_id: str, default_client_id: str = None) -> bool:
    with _get_conn() as conn:
        r = conn.execute("SELECT id FROM playbooks WHERE id = ? AND client_id = ?", [baseline_id, client_id]).fetchone()
        if not r:
            return False
        target_client = default_client_id or client_id
        conn.execute("UPDATE playbooks SET client_id = ? WHERE id = ?", [target_client, baseline_id])
        conn.execute("UPDATE system_baselines SET client_id = ? WHERE playbook_id = ?",
                     [target_client, baseline_id])
    return True


def get_baselines_overview(client_id: str = None) -> List[Dict]:
    """Every template, for the Baselines page and the dashboard: its techniques and tactics.

    A template carries no coverage and knows nothing of the systems it was applied to -- their
    copies have no link back. How systems are covered is :func:`get_system_baselines_rollup`."""
    frag, fparams = _cf("", client_id)
    with _get_conn() as conn:
        pbs = conn.execute(
            "SELECT id, name, description FROM playbooks WHERE system_id IS NULL" + frag + " ORDER BY name",
            fparams,
        ).fetchall()
        steps = conn.execute(
            "SELECT s.playbook_id, s.technique_id, COALESCE(NULLIF(s.tactic, ''), 'Other'), "
            "(SELECT COUNT(*) FROM step_techniques t WHERE t.step_id = s.id) FROM playbook_steps s"
        ).fetchall()

    step_count: Dict[str, int] = {}
    technique_count: Dict[str, int] = {}
    tactics: Dict[str, set] = {}
    for pb_id, tech, tactic, n_tech in steps:
        step_count[pb_id] = step_count.get(pb_id, 0) + 1
        technique_count[pb_id] = technique_count.get(pb_id, 0) + (n_tech or (1 if (tech or "").strip() else 0))
        tactics.setdefault(pb_id, set()).add(tactic)
    return [{
        "id": pb_id,
        "name": name,
        "description": desc or "",
        "step_count": step_count.get(pb_id, 0),
        "technique_count": technique_count.get(pb_id, 0),
        "tactic_count": len(tactics.get(pb_id, ())),
    } for pb_id, name, desc in pbs]


def count_system_baselines(client_id: str = None) -> int:
    """How many baselines systems have of their own (each applied template is one copy)."""
    frag, fparams = _cf("p.", client_id)
    with _get_conn() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM playbooks p JOIN systems s ON s.id = p.system_id WHERE 1=1" + frag, fparams,
        ).fetchone()[0]


def get_system_baselines_rollup(client_id: str = None) -> Dict[str, int]:
    """Every system's own baselines, scored exactly as each system's page scores them: how many
    there are, rules mapped across them, and how many have an uncovered technique (red) or are
    fully covered (green). For the dashboard and the Baselines page."""
    frag, fparams = _cf("p.", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT p.system_id, p.id FROM playbooks p JOIN systems s ON s.id = p.system_id "
            "WHERE p.system_id IS NOT NULL" + frag,
            fparams,
        ).fetchall()
    by_system: Dict[str, List[str]] = {}
    for sys_id, pb_id in rows:
        by_system.setdefault(sys_id, []).append(pb_id)
    out = {"baselines": 0, "rules_mapped": 0, "red": 0, "green": 0, "not_effective": 0}
    for sys_id, ids in by_system.items():
        for b in get_system_baselines(sys_id, playbook_ids=ids, include_detection_details=False, client_id=client_id):
            red = b["total_steps"] - b["covered_steps"] - b["gap_steps"] - b["na_steps"]
            out["baselines"] += 1
            out["rules_mapped"] += sum(t["mapped_count"] for t in b["tactics"])
            out["red"] += 1 if red else 0
            out["green"] += 1 if not red and not b["gap_steps"] and b["covered_steps"] else 0
            # With a technique covered only by rules that don't work (#79).
            out["not_effective"] += 1 if any(t["not_effective"] for t in b["tactics"]) else 0
    return out


def get_playbook_header(playbook_id: str, client_id: str = None) -> Optional[Playbook]:
    """Lightweight playbook fetch — no steps loaded. For breadcrumbs etc."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        r = conn.execute(
            "SELECT id, name, description, created_at, updated_at, system_id "
            "FROM playbooks WHERE id = ?" + frag,
            [playbook_id] + params,
        ).fetchone()
    if not r:
        return None
    return Playbook(id=r[0], name=r[1], description=r[2] or "", created_at=r[3], updated_at=r[4],
                    system_id=r[5])


def get_playbook(playbook_id: str, client_id: str = None) -> Optional[Playbook]:
    pb = get_playbook_header(playbook_id, client_id=client_id)
    if pb:
        pb.tactics = _get_playbook_steps(playbook_id)
    return pb


def get_template(playbook_id: str, client_id: str = None) -> Optional[Playbook]:
    """A template with its techniques, or None -- including for a system's own copy, which is
    only ever reached through its system."""
    pb = get_playbook(playbook_id, client_id=client_id)
    return pb if pb and not pb.system_id else None


def _step_system_id(conn, step_id: str) -> Optional[str]:
    """The system a step's baseline belongs to; None for a template's step (or no such step)."""
    row = conn.execute(
        "SELECT p.system_id FROM playbook_steps s JOIN playbooks p ON p.id = s.playbook_id WHERE s.id = ?",
        [step_id],
    ).fetchone()
    return row[0] if row else None


def _get_playbook_steps(playbook_id: str) -> List[PlaybookStep]:
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, playbook_id, step_number, title, technique_id, required_rule, description, tactic, "
            "priority, category, source_library, source_rule_id "
            "FROM playbook_steps WHERE playbook_id = ? ORDER BY step_number",
            [playbook_id],
        ).fetchall()
        if not rows:
            return []

        step_ids = [r[0] for r in rows]
        sp = ",".join("?" for _ in step_ids)

        # Batch: all techniques for all steps
        tech_rows = conn.execute(
            f"SELECT id, step_id, technique_id FROM step_techniques WHERE step_id IN ({sp}) ORDER BY technique_id",
            step_ids,
        ).fetchall()
        step_techs = {}
        for tid, sid, techid in tech_rows:
            step_techs.setdefault(sid, []).append(StepTechnique(id=tid, step_id=sid, technique_id=techid))

        # Batch: all detections for all steps
        det_rows = conn.execute(
            f"SELECT id, step_id, rule_ref, note, source, siem_id, space, created_at, created_by "
            f"FROM step_detections WHERE step_id IN ({sp}) ORDER BY rule_ref",
            step_ids,
        ).fetchall()
        step_dets = {}
        for did, sid, rref, note, source, dsiem, dspace, made_at, made_by in det_rows:
            step_dets.setdefault(sid, []).append(
                StepDetection(id=did, step_id=sid, rule_ref=rref or "", note=note or "",
                              source=source or "manual", siem_id=dsiem, space=dspace,
                              created_at=made_at, created_by=made_by)
            )

    steps = []
    for r in rows:
        step_id = r[0]
        step = PlaybookStep(
            id=step_id, playbook_id=r[1], step_number=r[2], title=r[3],
            technique_id=r[4] or "", required_rule=r[5] or "", description=r[6] or "",
            tactic=r[7] or "", **_risk_fields(r[8:10]), **_source_fields(r[10:12]),
        )
        step.techniques = _main_first(step_techs.get(step_id, []), step.technique_id)
        step.detections = step_dets.get(step_id, [])
        steps.append(step)
    return steps


def _get_step_techniques(step_id: str) -> List[StepTechnique]:
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, step_id, technique_id FROM step_techniques WHERE step_id = ? ORDER BY technique_id",
            [step_id],
        ).fetchall()
    return [StepTechnique(id=r[0], step_id=r[1], technique_id=r[2]) for r in rows]


def _main_first(techniques: List[StepTechnique], main: str) -> List[StepTechnique]:
    """A technique's ATT&CK ids with its main one (``technique_id``) first, the rest A → Z: cards
    show the first two, and a technique made from a rule is made for its main one."""
    main = (main or "").strip().upper()
    return sorted(techniques, key=lambda t: ((t.technique_id or "").upper() != main, t.technique_id or ""))


def _get_step_detections(step_id: str) -> List[StepDetection]:
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, step_id, rule_ref, note, source, siem_id, space, created_at, created_by "
            "FROM step_detections WHERE step_id = ? ORDER BY rule_ref",
            [step_id],
        ).fetchall()
    return [
        StepDetection(id=r[0], step_id=r[1], rule_ref=r[2] or "", note=r[3] or "",
                      source=r[4] or "manual", siem_id=r[5], space=r[6],
                      created_at=r[7], created_by=r[8])
        for r in rows
    ]


def create_playbook(name: str, description: str = "", client_id: str = None) -> Playbook:
    with _get_conn() as conn:
        if client_id:
            r = conn.execute(
                "INSERT INTO playbooks (name, description, client_id) VALUES (?, ?, ?) RETURNING id, name, description, created_at, updated_at",
                [name, description, client_id],
            ).fetchone()
        else:
            r = conn.execute(
                "INSERT INTO playbooks (name, description) VALUES (?, ?) RETURNING id, name, description, created_at, updated_at",
                [name, description],
            ).fetchone()
    return Playbook(id=r[0], name=r[1], description=r[2] or "", created_at=r[3], updated_at=r[4])


def update_playbook(playbook_id: str, name: str = None, description: str = None, client_id: str = None) -> Optional[Playbook]:
    """Update editable fields on a playbook (baseline)."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        sets, vals = [], []
        if name is not None:
            sets.append("name = ?"); vals.append(name)
        if description is not None:
            sets.append("description = ?"); vals.append(description)
        if sets:
            vals.append(playbook_id)
            conn.execute(f"UPDATE playbooks SET {', '.join(sets)} WHERE id = ?" + frag, vals + params)
    return get_playbook(playbook_id, client_id=client_id)


def generate_baseline_from_actor(
    actor_name: str,
    ttps: list,
    technique_tactic_map: dict,
    technique_name_map: dict,
    technique_description_map: Optional[Dict[str, str]] = None,
    baseline_name: str = "",
    description: str = "",
    client_id: str = None,
) -> Playbook:
    """Create a Baseline Playbook from a Threat Actor's MITRE technique set.

    Uses a single DB connection for the entire operation to avoid
    per-step connection overhead.
    """
    from app.attack_tactics import tactic_name

    name = baseline_name.strip() if baseline_name.strip() else f"{actor_name} Baseline"
    desc = description.strip() if description.strip() else f"Auto-generated from {actor_name} threat profile ({len(ttps)} techniques)."
    technique_description_map = technique_description_map or {}

    sorted_ttps = sorted(set(t.strip().upper() for t in ttps if t.strip()))

    with _get_conn() as conn:
        # Create playbook
        if client_id:
            pb_row = conn.execute(
                "INSERT INTO playbooks (name, description, client_id) VALUES (?, ?, ?) "
                "RETURNING id, name, description, created_at, updated_at",
                [name, desc, client_id],
            ).fetchone()
        else:
            pb_row = conn.execute(
                "INSERT INTO playbooks (name, description) VALUES (?, ?) "
                "RETURNING id, name, description, created_at, updated_at",
                [name, desc],
            ).fetchone()
        playbook = Playbook(id=pb_row[0], name=pb_row[1], description=pb_row[2] or "",
                            created_at=pb_row[3], updated_at=pb_row[4])

        # Insert all steps + junction rows in the same connection
        for idx, tech_id in enumerate(sorted_ttps, start=1):
            tactic_val = tactic_name(technique_tactic_map.get(tech_id, "")) or ""
            tech_name = technique_name_map.get(tech_id, tech_id)
            title = f"{tech_id} — {tech_name}" if tech_name != tech_id else tech_id
            step_description = (technique_description_map.get(tech_id) or "").strip()

            step_row = conn.execute(
                "INSERT INTO playbook_steps (playbook_id, step_number, title, technique_id, required_rule, description, tactic) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
                [playbook.id, idx, title, tech_id, "", step_description, tactic_val],
            ).fetchone()
            step_id = step_row[0]

            conn.execute(
                "INSERT INTO step_techniques (step_id, technique_id) VALUES (?, ?)",
                [step_id, tech_id],
            )

    return playbook


def generate_baseline_from_rules(
    rules: List[Dict[str, Any]],
    library: str,
    baseline_name: str = "",
    description: str = "",
    playbook_id: str = "",
    client_id: str = None,
) -> Tuple[Optional[Playbook], int, int]:
    """A template with one technique per library rule (Create baseline on the Sigma or Elastic page),
    or those techniques added to the end of the template ``playbook_id``. Each technique is titled
    and described as its rule is, carries every ATT&CK id the rule does and remembers the rule
    (``source_library``, ``source_rule_id``). A rule already in that template is skipped.

    ``rules``: ``{rule_id, title, description, techniques, tactics}``, in the order wanted, with
    ``technique`` (the main one: rule_baselines.main_technique) and ``tactic`` (the one the rule
    puts it under) when known; without them the first sub-technique, or else the first id, is the
    main one, and the rule's first tactic its tactic.
    Returns (the template, techniques added, rules skipped); no template when ``playbook_id`` isn't
    one of this client's templates. One statement per table, however many rules."""
    import uuid
    from app.attack_tactics import tactic_name

    with _get_conn() as conn:
        if playbook_id:
            frag, params = _cf("", client_id)
            row = conn.execute(
                "SELECT id, name, description, created_at, updated_at FROM playbooks "
                "WHERE id = ? AND system_id IS NULL" + frag, [playbook_id] + params,
            ).fetchone()
            if not row:
                return None, 0, 0
            playbook = Playbook(id=row[0], name=row[1], description=row[2] or "", created_at=row[3], updated_at=row[4])
            have = {r[0] for r in conn.execute(
                "SELECT source_rule_id FROM playbook_steps WHERE playbook_id = ? AND source_library = ?",
                [playbook_id, library]).fetchall()}
            number = conn.execute("SELECT COALESCE(MAX(step_number), 0) FROM playbook_steps WHERE playbook_id = ?",
                                  [playbook_id]).fetchone()[0]
        else:
            r = conn.execute(
                "INSERT INTO playbooks (name, description, client_id) VALUES (?, ?, ?) "
                "RETURNING id, name, description, created_at, updated_at",
                [baseline_name.strip(), description.strip(), client_id],
            ).fetchone()
            playbook = Playbook(id=r[0], name=r[1], description=r[2] or "", created_at=r[3], updated_at=r[4])
            have, number = set(), 0

        steps = {k: [] for k in ("id", "number", "title", "technique", "description", "tactic", "rule_id")}
        step_ids, tech_ids, skipped = [], [], 0
        for rule in rules:
            rule_id = str(rule.get("rule_id") or "")
            if not rule_id or rule_id in have:
                skipped += 1
                continue
            have.add(rule_id)
            techniques = list(dict.fromkeys(t.strip().upper() for t in rule.get("techniques") or [] if t and t.strip()))
            tactics = [t for t in rule.get("tactics") or [] if t]
            main = str(rule.get("technique") or "").strip().upper()
            if main not in techniques:
                main = next((t for t in techniques if "." in t), techniques[0] if techniques else "")
            tactic = rule.get("tactic") or (tactics[0] if tactics else "")
            number += 1
            step_id = str(uuid.uuid4())
            steps["id"].append(step_id)
            steps["number"].append(number)
            steps["title"].append(rule.get("title") or rule_id)
            steps["technique"].append(main)
            steps["description"].append((rule.get("description") or "").strip())
            steps["tactic"].append((tactic_name(tactic) or tactic) if tactic else "")
            steps["rule_id"].append(rule_id)
            step_ids += [step_id] * len(techniques)
            tech_ids += techniques
        if steps["id"]:
            conn.execute(
                "INSERT INTO playbook_steps (id, playbook_id, step_number, title, technique_id, required_rule, "
                "description, tactic, source_library, source_rule_id) "
                "SELECT unnest(?::VARCHAR[]), ?, unnest(?::INTEGER[]), unnest(?::VARCHAR[]), unnest(?::VARCHAR[]), '', "
                "unnest(?::VARCHAR[]), unnest(?::VARCHAR[]), ?, unnest(?::VARCHAR[])",
                [steps["id"], playbook.id, steps["number"], steps["title"], steps["technique"],
                 steps["description"], steps["tactic"], library, steps["rule_id"]],
            )
        if tech_ids:
            conn.execute("INSERT INTO step_techniques (step_id, technique_id) "
                         "SELECT unnest(?::VARCHAR[]), unnest(?::VARCHAR[])", [step_ids, tech_ids])
        if playbook_id and steps["id"]:
            conn.execute("UPDATE playbooks SET updated_at = now() WHERE id = ?", [playbook_id])
    return playbook, len(steps["id"]), skipped


def _delete_steps(conn, step_ids: List[str]) -> int:
    """Delete steps and everything recorded on them: ATT&CK techniques, rule mappings (and where
    they were applied), and known gaps and N/A. Their history is kept, so a past figure still
    counts a technique for the days it existed. Returns the number of steps deleted."""
    if not step_ids:
        return 0
    ph = ",".join("?" for _ in step_ids)
    conn.execute(
        f"DELETE FROM applied_detections WHERE detection_id IN (SELECT id FROM step_detections WHERE step_id IN ({ph}))",
        step_ids,
    )
    conn.execute(f"DELETE FROM step_detections WHERE step_id IN ({ph})", step_ids)
    conn.execute(f"DELETE FROM step_techniques WHERE step_id IN ({ph})", step_ids)
    conn.execute(f"DELETE FROM step_sigma_dismissals WHERE step_id IN ({ph})", step_ids)
    conn.execute(f"DELETE FROM blind_spots WHERE entity_type = 'tactic' AND entity_id IN ({ph})", step_ids)
    from app.services.database import DatabaseService
    conn.execute(DatabaseService.STEP_COVERAGE_DDL)
    conn.execute(f"DELETE FROM step_coverage WHERE step_id IN ({ph})", step_ids)
    return conn.execute(f"DELETE FROM playbook_steps WHERE id IN ({ph})", step_ids).rowcount


def _delete_playbook_rows(conn, playbook_id: str, actor: str = None, client_id: str = None) -> int:
    """Delete a baseline and its techniques. A system's baseline records its removal, and each of
    its techniques', first; their history is kept (see ``_delete_steps``)."""
    owner = conn.execute("SELECT system_id, name FROM playbooks WHERE id = ?", [playbook_id]).fetchone()
    steps = conn.execute("SELECT id, title FROM playbook_steps WHERE playbook_id = ?", [playbook_id]).fetchall()
    if owner and owner[0]:
        _record_technique_event(conn, "baseline_removed", system_id=owner[0], baseline_id=playbook_id,
                                detail=owner[1], actor=actor, client_id=client_id)
        for step_id, title in steps:
            _record_technique_event(conn, "technique_removed", step_id=step_id, system_id=owner[0],
                                    baseline_id=playbook_id, detail=title, actor=actor, client_id=client_id)
    step_ids = [s for s, _ in steps]
    _delete_steps(conn, step_ids)
    conn.execute("DELETE FROM system_baselines WHERE playbook_id = ?", [playbook_id])
    return conn.execute("DELETE FROM playbooks WHERE id = ?", [playbook_id]).rowcount


def delete_playbook(playbook_id: str, client_id: str = None, actor: str = None) -> bool:
    """Delete a template, or a system's copy with everything recorded on it. Deleting a template
    leaves the systems' copies of it alone: they belong to those systems."""
    with _get_conn() as conn:
        if client_id:
            owner = conn.execute("SELECT client_id FROM playbooks WHERE id = ?", [playbook_id]).fetchone()
            if not owner or owner[0] != client_id:
                return False
        return _delete_playbook_rows(conn, playbook_id, actor=actor, client_id=client_id) > 0


def _copy_playbook(src, tgt, playbook_id: str, *, name: str, client_id: str,
                   system_id: str = None) -> Tuple[str, int]:
    """Copy a baseline's techniques into a new baseline with fresh ids. Rule mappings, gaps and
    history are never copied -- they describe one system. ``src`` and ``tgt`` may be the same
    connection. Returns (new baseline id, number of techniques).

    With ``system_id`` the copy is that system's own and keeps nothing of the template but each
    technique's title, ATT&CK techniques (its tactic follows the first), description, risks
    (priority and category, the system's to change) and the library rule it was made from -- no
    link back to the template, no Sigma suggestions (the technique window suggests those from its
    ATT&CK ids), no required rule. A template copied to another client keeps everything."""
    import uuid
    new_id = str(uuid.uuid4())
    desc = src.execute("SELECT description FROM playbooks WHERE id = ?", [playbook_id]).fetchone()
    tgt.execute(
        "INSERT INTO playbooks (id, name, description, client_id, system_id) VALUES (?, ?, ?, ?, ?)",
        [new_id, name, (desc[0] if desc else "") or "", client_id, system_id],
    )
    steps = src.execute(
        "SELECT id, step_number, title, technique_id, required_rule, description, tactic, priority, category, "
        "source_library, source_rule_id FROM playbook_steps WHERE playbook_id = ?",
        [playbook_id],
    ).fetchall()
    for step in steps:
        new_step = str(uuid.uuid4())
        (_sid, number, title, technique_id, required_rule, step_desc, tactic, priority, category,
         source_library, source_rule_id) = step
        tgt.execute(
            "INSERT INTO playbook_steps (id, playbook_id, step_number, title, technique_id, required_rule, "
            "description, tactic, priority, category, source_library, source_rule_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [new_step, new_id, number, title, technique_id, "" if system_id else required_rule, step_desc, tactic,
             priority or "", category or "", source_library or "", source_rule_id or ""],
        )
        for (tech,) in src.execute("SELECT technique_id FROM step_techniques WHERE step_id = ?", [step[0]]).fetchall():
            tgt.execute("INSERT INTO step_techniques (step_id, technique_id) VALUES (?, ?)", [new_step, tech])
        if system_id:
            continue
        for ref, note in src.execute(
            "SELECT rule_ref, note FROM step_detections WHERE step_id = ? AND source = 'sigma'", [step[0]]
        ).fetchall():
            tgt.execute(
                "INSERT INTO step_detections (step_id, rule_ref, note, source, created_at) "
                "VALUES (?, ?, ?, 'sigma', CURRENT_TIMESTAMP)",
                [new_step, ref, note],
            )
    return new_id, len(steps)


def add_playbook_step(playbook_id: str, step_number: int, title: str,
                      technique_id: str = "", required_rule: str = "",
                      description: str = "", tactic: str = "", client_id: str = None,
                      source_library: str = "", source_rule_id: str = "",
                      priority: str = "", category: str = "") -> PlaybookStep:
    """Add a technique to a baseline. ``priority`` and ``category`` (an import's) are kept when they are
    ones TIDE knows (STEP_PRIORITIES, STEP_CATEGORIES), else left unset."""
    normalized_technique_id = normalize_technique_id(technique_id)
    priority = priority if priority in dict(STEP_PRIORITIES) else ""
    category = category if category in dict(STEP_CATEGORIES) else ""
    with _get_conn() as conn:
        r = conn.execute(
            "INSERT INTO playbook_steps (playbook_id, step_number, title, technique_id, required_rule, description, tactic, "
            "source_library, source_rule_id, priority, category) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "RETURNING id, playbook_id, step_number, title, technique_id, required_rule, description, tactic",
            [playbook_id, step_number, title, normalized_technique_id, required_rule, description, tactic,
             source_library, source_rule_id, priority, category],
        ).fetchone()
    step = PlaybookStep(id=r[0], playbook_id=r[1], step_number=r[2], title=r[3],
                        technique_id=r[4] or "", required_rule=r[5] or "", description=r[6] or "",
                        tactic=r[7] or "", source_library=source_library, source_rule_id=source_rule_id,
                        priority=priority, category=category)
    # Auto-populate junction tables from legacy single fields
    if normalized_technique_id:
        add_step_technique(step.id, normalized_technique_id)
        step.techniques = _get_step_techniques(step.id)
    return step


def delete_playbook_step(step_id: str, client_id: str = None, actor: str = None) -> bool:
    """Delete a technique. A system's technique records its removal first; its history is kept."""
    with _get_conn() as conn:
        row = conn.execute("SELECT title FROM playbook_steps WHERE id = ?", [step_id]).fetchone()
        if row:
            _record_technique_event(conn, "technique_removed", step_id=step_id, detail=row[0],
                                    actor=actor, client_id=client_id)
        return _delete_steps(conn, [step_id]) > 0


def _unique_baseline_name(conn, system_id: str, name: str) -> str:
    """``name``, or ``name (copy)``, ``name (copy) (copy)``… -- whichever this system does not
    already have. A template can be applied to one system more than once."""
    taken = {r[0] for r in conn.execute("SELECT name FROM playbooks WHERE system_id = ?", [system_id]).fetchall()}
    while name in taken:
        name = f"{name} (copy)"
    return name


def link_system_baseline(conn, system_id: str, playbook_id: str, client_id: str = None,
                         actor: str = None) -> SystemBaseline:
    """Make the system's own baseline ``playbook_id`` one of its baselines, recording when in its
    history (kept after the baseline is removed)."""
    r = conn.execute(
        "INSERT INTO system_baselines (system_id, playbook_id, client_id) VALUES (?, ?, ?) "
        "RETURNING id, system_id, playbook_id, applied_at",
        [system_id, playbook_id, client_id],
    ).fetchone()
    name = conn.execute("SELECT name FROM playbooks WHERE id = ?", [playbook_id]).fetchone()
    _record_technique_event(conn, "baseline_applied", system_id=system_id, baseline_id=playbook_id,
                            detail=name[0] if name else None, actor=actor, client_id=client_id)
    return SystemBaseline(id=r[0], system_id=r[1], playbook_id=r[2], applied_at=r[3])


def apply_baseline(system_id: str, playbook_id: str, client_id: str = None, actor: str = None) -> SystemBaseline:
    """Give a system its own copy of a template. From then on the copy is the system's alone,
    with no link back: its techniques, mappings and gaps never touch the template or any other
    system, and changing the template never reaches it. Applying the same template again makes
    another copy, named "<name> (copy)"."""
    with _get_conn() as conn:
        # Validate same-client ownership when client_id is provided
        if client_id:
            sys_client = conn.execute("SELECT client_id FROM systems WHERE id = ?", [system_id]).fetchone()
            pb_client = conn.execute("SELECT client_id FROM playbooks WHERE id = ?", [playbook_id]).fetchone()
            if not sys_client or sys_client[0] != client_id:
                raise ValueError(f"System {system_id} does not belong to active client")
            if not pb_client or pb_client[0] != client_id:
                raise ValueError(f"Baseline {playbook_id} does not belong to active client")
        template = conn.execute("SELECT name, system_id FROM playbooks WHERE id = ?", [playbook_id]).fetchone()
        if not template or template[1]:
            raise ValueError("Only a baseline template can be applied to a system")
        copy_id, _ = _copy_playbook(conn, conn, playbook_id, client_id=client_id, system_id=system_id,
                                    name=_unique_baseline_name(conn, system_id, template[0]))
        return link_system_baseline(conn, system_id, copy_id, client_id=client_id, actor=actor)


def create_system_baseline(system_id: str, name: str, description: str = "",
                           client_id: str = None, actor: str = None) -> SystemBaseline:
    """Start an empty baseline that belongs to this system alone, with no template behind it.
    A name the system already has becomes "<name> (copy)"."""
    import uuid
    with _get_conn() as conn:
        if client_id:
            owner = conn.execute("SELECT client_id FROM systems WHERE id = ?", [system_id]).fetchone()
            if not owner or owner[0] != client_id:
                raise ValueError(f"System {system_id} does not belong to active client")
        name = _unique_baseline_name(conn, system_id, name)
        pb_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO playbooks (id, name, description, client_id, system_id) VALUES (?, ?, ?, ?, ?)",
            [pb_id, name, description, client_id, system_id],
        )
        return link_system_baseline(conn, system_id, pb_id, client_id=client_id, actor=actor)


def remove_baseline(system_id: str, playbook_id: str, client_id: str = None, actor: str = None) -> bool:
    """Remove a system's own baseline, and with it the rule mappings and known gaps recorded on
    it. Its history is kept, with the removal. The template it came from is untouched."""
    with _get_conn() as conn:
        if client_id:
            sys_client = conn.execute("SELECT client_id FROM systems WHERE id = ?", [system_id]).fetchone()
            if not sys_client or sys_client[0] != client_id:
                raise ValueError(f"System {system_id} does not belong to active client")
        owner = conn.execute("SELECT system_id FROM playbooks WHERE id = ?", [playbook_id]).fetchone()
        if not owner or owner[0] != system_id:
            raise ValueError("That baseline does not belong to this system")
        return _delete_playbook_rows(conn, playbook_id, actor=actor, client_id=client_id) > 0


def get_system_coverage_destinations(system_id: str, client_id: str = None) -> List[Tuple[str, str]]:
    """The ``(siem_id, space)`` destinations whose rules count toward this system's coverage.

    Per system, not per tenant: a system is watched by whichever SIEM+space actually watches it.
    An empty list means nobody has answered the question for this system yet -- callers must
    treat that as *undefined*, never as "nothing counts", or an unanswered question reads as a
    total failure of coverage.
    """
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT siem_id, space FROM system_coverage_destinations WHERE system_id = ?",
            [system_id],
        ).fetchall()
    return [(r[0], r[1] or "default") for r in rows]


def set_system_coverage_destinations(system_id: str, scopes: List[Tuple[str, str]],
                                     client_id: str = None, actor: str = None) -> int:
    """Replace this system's counted destinations with ``scopes``. Returns how many are counted."""
    before = set(get_system_coverage_destinations(system_id, client_id=client_id))
    after = {(s, sp or "default") for s, sp in scopes if s}
    with _get_conn() as conn:
        conn.execute("DELETE FROM system_coverage_destinations WHERE system_id = ?", [system_id])
        for siem_id, space in sorted(after):
            conn.execute(
                "INSERT INTO system_coverage_destinations (system_id, siem_id, space, client_id, created_by) "
                "VALUES (?, ?, ?, ?, ?)",
                [system_id, siem_id, space, client_id, actor],
            )
        # One event per destination, with its ids, so the counted set on any past day can be
        # replayed (the rows above are rewritten on every save, so their created_at can't).
        for event, scopes_changed, verb in (("siem_counted", after - before, "now counts"),
                                            ("siem_uncounted", before - after, "stopped counting")):
            for siem_id, space in sorted(scopes_changed):
                _record_technique_event(
                    conn, event, system_id=system_id, siem_id=siem_id, space=space,
                    detail=f"{verb} {_destination_name(siem_id, space, client_id) or space}",
                    actor=actor, client_id=client_id,
                )
    return len(after)


# Rule Monitoring findings that leave a rule counting toward coverage not effective (#79): any of
# error severity (no index, no recent events on any pattern, a query that won't parse or is refused,
# an ML job not running...), and these warnings: a field it matches on that no index has or no event
# fills, and runs that never happened.
NOT_EFFECTIVE_WARNINGS = ("field_missing", "field_empty", "never_run")
# Why a mapped rule doesn't count toward a system, as a report says it beside the rule, and as its flag.
NOT_COUNTED = {"destination": "not in SIEM coverage", "disabled": "disabled", "deprecated": "deprecated"}
NOT_COUNTED_FLAG = {"destination": "Not in SIEM coverage", "disabled": "Disabled", "deprecated": "Deprecated"}


def rule_states(keys, client_id: str = None) -> Dict[Tuple[str, str, str], Dict]:
    """Each rule's state as coverage needs it, by ``(rule_id, siem_id, space)``: ``enabled``,
    ``deprecated``, and ``problems``, the open Rule Monitoring findings that leave it not effective
    (each its title, with what it is about). A rule TIDE doesn't have is left out."""
    keys = sorted({(str(r), str(s), str(sp or "default")) for r, s, sp in keys if r and s})
    if not keys:
        return {}
    from app.services.database import DatabaseService as db
    from app.services.rule_issues import KNOWN
    arrays = db._key_arrays(keys)
    out: Dict[Tuple[str, str, str], Dict] = {}
    with _get_conn() as conn:
        for rid, sid, sp, enabled, deprecated in conn.execute(
                f"WITH {db._KEYS_CTE} SELECT d.rule_id, d.siem_id, d.space, COALESCE(d.enabled, 0) = 1, "
                "COALESCE(d.deprecated, false) FROM detection_rules d "
                "JOIN k ON d.rule_id = k.r AND d.siem_id = k.s AND d.space = k.sp", arrays).fetchall():
            out[(rid, sid, sp)] = {"enabled": bool(enabled), "deprecated": bool(deprecated), "problems": []}
        try:
            found = conn.execute(
                f"WITH {db._KEYS_CTE} SELECT i.rule_id, i.siem_id, i.space, i.issue, i.cause FROM rule_issues i "
                "JOIN k ON i.rule_id = k.r AND i.siem_id = k.s AND i.space = k.sp "
                f"WHERE i.resolved_at IS NULL AND (i.severity = 'error' OR i.issue IN "
                f"({', '.join('?' * len(NOT_EFFECTIVE_WARNINGS))})) ORDER BY i.issue, i.cause",
                arrays + list(NOT_EFFECTIVE_WARNINGS)).fetchall()
        except Exception:      # noqa: BLE001 - Rule Monitoring not run on this tenant yet
            logger.debug("No Rule Monitoring findings to judge coverage by", exc_info=True)
            found = []
    for rid, sid, sp, issue, cause in found:
        if (rid, sid, sp) in out:
            known = KNOWN.get(issue)
            title = known.title if known and issue != "other" else "Kibana reports an error"
            out[(rid, sid, sp)]["problems"].append(f"{title} ({cause})" if cause and issue != "other" else title)
    return out


def _counted_scope_resolver(system_id: str, steps_detections, client_id: str = None):
    """Build ``(detection) -> dict`` for "does this mapping count toward this system, and is it
    effective?" (``standing``).

    A mapping names one destination, but the same detection may have been copied to others --
    that is what Move-as-copy does, and ``rule_links`` records it. So the anchor destination the
    user picked AND every destination it is linked to are considered: the mapping counts when the
    rule is enabled, and not deprecated, at one of them this system counts. A disabled rule is as
    good as no rule. It is effective when one of those copies also has no Rule Monitoring finding
    that stops it working (``NOT_EFFECTIVE_WARNINGS``, and any error) (#79).

    Returns ``(standing_fn, counted_scopes, undefined)``. ``undefined`` is True when the system has
    no answer recorded at all, in which case every destination counts -- coverage is unchanged
    until somebody says what counts. ``standing_fn(d)`` gives ``{counts, why_not, effective, rules,
    problems}``: ``why_not`` a key of ``NOT_COUNTED``, ``rules`` the copies that count (their keys),
    ``problems`` why it isn't effective.
    """
    counted = {(s, sp) for s, sp in get_system_coverage_destinations(system_id, client_id=client_id)}
    undefined = not counted

    anchors = [
        (d.rule_ref, d.siem_id, d.space or "default")
        for d in steps_detections
        if getattr(d, "siem_id", None) and d.rule_ref and (getattr(d, "source", None) or "manual") != "sigma"
    ]
    linked_map: Dict[Tuple[str, str, str], List[Tuple[str, str, str]]] = {}
    if anchors:
        try:
            from app.services.database import get_database_service
            links = get_database_service().get_rule_links_bulk(anchors)
            for key, entries in (links or {}).items():
                linked_map[key] = [(e.get("rule_id"), e.get("siem_id"), str(e.get("space") or "default"))
                                   for e in entries if not e.get("missing")]
        except Exception:
            logger.warning("Rule links unavailable while scoring coverage; using anchors only", exc_info=True)
    try:
        states = rule_states(anchors + [c for copies in linked_map.values() for c in copies], client_id=client_id)
    except Exception:
        logger.warning("Rule states unavailable while scoring coverage; counting every mapped rule", exc_info=True)
        states = {}

    def standing(d) -> Dict:
        source = (getattr(d, "source", None) or "manual")
        anchor_siem = getattr(d, "siem_id", None)
        if source == "manual" or not anchor_siem:
            # By hand: a person's word, no rule to check. No destination: an unresolved mapping,
            # flagged for relinking, not silently failed.
            return {"counts": True, "why_not": "", "effective": True, "problems": [], "rules": []}
        anchor = (d.rule_ref, anchor_siem, d.space or "default")
        copies = [anchor] + linked_map.get(anchor, [])
        here = [c for c in copies if undefined or (c[1], c[2]) in counted]
        if not here:
            return {"counts": False, "why_not": "destination", "effective": False, "problems": [], "rules": []}
        # A copy TIDE doesn't have (the anchor, gone since) counts as before: it is flagged for relinking.
        on = [c for c in here if c not in states or (states[c]["enabled"] and not states[c]["deprecated"])]
        if not on:
            why = "deprecated" if all(states[c]["deprecated"] for c in here) else "disabled"
            return {"counts": False, "why_not": why, "effective": False, "problems": [], "rules": []}
        if any(not (states.get(c) or {}).get("problems") for c in on):
            return {"counts": True, "why_not": "", "effective": True, "problems": [], "rules": on}
        problems = list(dict.fromkeys(p for c in on for p in states[c]["problems"]))
        return {"counts": True, "why_not": "", "effective": False, "problems": problems, "rules": on}

    return standing, counted, undefined


def _applied_detection_ids(system_id: str, client_id: str = None) -> set:
    """Detection ids applied to this system, whether pinned to its hosts or to the system."""
    host_ids = [h.id for h in list_hosts(system_id, client_id=client_id)]
    applied = set()
    with _get_conn() as conn:
        if host_ids:
            hp = ",".join("?" for _ in host_ids)
            applied |= {
                r[0] for r in conn.execute(
                    f"SELECT DISTINCT detection_id FROM applied_detections WHERE host_id IN ({hp})",
                    host_ids,
                ).fetchall()
            }
        applied |= {
            r[0] for r in conn.execute(
                "SELECT DISTINCT detection_id FROM applied_detections "
                "WHERE system_id = ? AND host_id IS NULL",
                [system_id],
            ).fetchall()
        }
    return applied


def get_step_detail_for_system(step_id: str, system_id: str, client_id: str = None) -> Optional[Dict]:
    """Everything the step window needs, for ONE step on ONE system.

    Every step belongs to one system's own baseline; a step of another system (or of a template)
    is not found here, so no system's window can ever show another's techniques.
    """
    with _get_conn() as conn:
        if _step_system_id(conn, step_id) != system_id:
            return None
    step = get_playbook_step(step_id, client_id=client_id)
    if not step:
        return None
    detail = _step_detail(step, _step_detail_context(system_id, [step], client_id=client_id))
    # The library rule it was made from, and that rule's copies in this client's SIEMs: only for
    # one window (get_system_step_details builds every card's details, and this looks each up).
    if step.source_rule_id:
        from app.services.rule_baselines import made_from
        mapped = {(x["rule_ref"], x["siem_id"], x["space"] or "default") for x in detail["detections"]
                  if x["source"] == "siem" and x["siem_id"]}
        detail["made_from"] = made_from(step, mapped, client_id)
    return detail


def get_system_step_details(system_id: str, playbook_ids: List[str], client_id: str = None) -> Dict[str, Dict]:
    """Every technique of these baselines of this system, as its window shows it (without the
    history), keyed by step id. What the windows share is loaded once, not once per technique."""
    steps = [st for pid in playbook_ids for st in _get_playbook_steps(pid)]
    if not steps:
        return {}
    ctx = _step_detail_context(system_id, steps, client_id=client_id, with_history=False)
    return {st.id: _step_detail(st, ctx) for st in steps}


def attach_step_evidence(system_id: str, rows: List[Dict], client_id: str = None) -> None:
    """Give each of a system's technique rows (get_system_steps) its card's ring: the strongest
    counted rule's score and name (``evidence_score``, ``evidence_rule``; for a partly covered
    technique, the share its rules make up and ``evidence_how``), as its window's header shows
    them; None when it isn't covered by a rule."""
    details = get_system_step_details(system_id, sorted({r["baseline_id"] for r in rows}), client_id=client_id)
    for r in rows:
        d = details.get(r["step_id"]) or {}
        r["evidence_score"], r["evidence_rule"] = d.get("evidence_score"), d.get("evidence_rule") or ""
        r["evidence_how"] = d.get("evidence_how") or ""


def _destination_names(client_id: str = None) -> Dict[Tuple[str, str], Dict]:
    """``(siem_id, space)`` -> the name and colour this tenant gave that destination."""
    if not client_id:
        return {}
    from app.services.database import get_database_service
    return {
        (d.get("id"), d.get("space") or "default"): {
            "name": d.get("name") or d.get("label") or d.get("space"), "color": d.get("color"),
        }
        for d in get_database_service().get_client_siems(client_id) or []
    }


def _step_blind_spots(step_ids: List[str], system_id: str, client_id: str = None) -> Dict[str, List[BlindSpot]]:
    """``step_id`` -> this system's known gap / N/A marks on it, oldest first."""
    frag, params = _cf("", client_id)
    ph = ",".join("?" for _ in step_ids)
    with _get_conn() as conn:
        rows = conn.execute(
            f"SELECT {_bs_cols()} FROM blind_spots WHERE entity_type = 'tactic' AND entity_id IN ({ph})" + frag
            + " ORDER BY created_at",
            list(step_ids) + params,
        ).fetchall()
    out: Dict[str, List[BlindSpot]] = {}
    for r in rows:
        b = _bs_from_row(r)
        if b.system_id == system_id:
            out.setdefault(b.entity_id, []).append(b)
    return out


def _recorded_rule_names(step_ids: List[str]) -> Dict[Tuple[str, str], str]:
    """``(step_id, rule_id)`` -> the rule's name when it was mapped or relinked, newest last. What a
    mapping whose rule TIDE can no longer find is called, rather than its id."""
    ph = ",".join("?" for _ in step_ids)
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                f"SELECT step_id, rule_id, rule_name FROM technique_events WHERE step_id IN ({ph}) "
                "AND event IN ('rule_mapped', 'rule_relinked') AND rule_id IS NOT NULL AND rule_name IS NOT NULL "
                "ORDER BY created_at",
                list(step_ids),
            ).fetchall()
    except Exception:
        return {}
    return {(sid, rid): name for sid, rid, name in rows if name and name != rid}


def _step_detail_context(system_id: str, steps: List[PlaybookStep], client_id: str = None,
                         with_history: bool = True) -> Dict:
    """What the windows of ``steps`` on one system share, loaded once: which destinations count,
    what is applied here, each mapped rule as it is now, the marks, the dashboards, reports and
    logs, and (for the window) the history."""
    dets = [d for st in steps for d in st.detections]
    step_ids = [st.id for st in steps]
    standing, counted_scopes, undefined = _counted_scope_resolver(system_id, dets, client_id=client_id)

    # What a rule looks like right now, per destination -- the mapping names one, so look it up
    # by (rule_id, siem_id, space) and never by rule_id alone.
    rules_now: Dict[Tuple[str, str, str], object] = {}
    dest_names: Dict[Tuple[str, str], Dict] = {}
    try:
        from app.services.database import get_database_service
        _db = get_database_service()
        for d in dets:
            if d.siem_id and d.rule_ref and (d.source or "manual") != "sigma":
                key = (d.rule_ref, d.siem_id, d.space or "default")
                if key not in rules_now:
                    rules_now[key] = _db.get_rule_by_id(d.rule_ref, key[2], siem_id=d.siem_id, client_id=client_id)
        dest_names = _destination_names(client_id)
    except Exception:
        logger.warning("Rule/destination lookup failed for the step window", exc_info=True)

    system = get_system(system_id, client_id=client_id)
    return {
        "system_id": system_id,
        "system_name": system.name if system else "",
        "standing": standing, "counted_scopes": counted_scopes, "undefined": undefined,
        "applied_ids": _applied_detection_ids(system_id, client_id=client_id),
        "blind_spots": _step_blind_spots(step_ids, system_id, client_id=client_id),
        "watched": get_step_coverage(step_ids),
        "hardening": _step_hardening(step_ids, system_id),
        "has_hardening_source": _has_sca(system_id),
        "rules_now": rules_now, "dest_names": dest_names,
        "recorded_names": _recorded_rule_names(step_ids),
        "baseline_names": {pid: _playbook_name(pid) for pid in {st.playbook_id for st in steps}},
        "history": {sid: get_technique_history(sid, system_id, client_id=client_id) for sid in step_ids}
                   if with_history else None,
    }


def _step_hardening(step_ids: List[str], system_id: str) -> Dict[str, List[Dict]]:
    """Each technique's hardening checks on this system (wazuh_assets.step_hardening); {} on a tenant
    without the table."""
    from app.services import wazuh_assets
    try:
        with _get_conn() as conn:
            return wazuh_assets.step_hardening(conn, step_ids, system_id)
    except Exception:
        logger.debug("No hardening checks for the technique window", exc_info=True)
        return {}


def _has_sca(system_id: str) -> bool:
    """Whether any of the system's devices has SCA results to name checks from."""
    try:
        with _get_conn() as conn:
            if "host_sca_policies" not in {r[0] for r in conn.execute("SELECT table_name FROM duckdb_tables()").fetchall()}:
                return False
            return bool(conn.execute("SELECT 1 FROM host_sca_policies p JOIN hosts h ON h.id = p.host_id WHERE h.system_id = ? LIMIT 1",
                                     [system_id]).fetchone())
    except Exception:
        return False


def add_technique_hardening(step_id: str, system_id: str, policy_id: str, check_id: str, note: str = "",
                            actor: str = None, client_id: str = None) -> bool:
    """Name a hardening check on a technique on this system, in its history. False when the check isn't on
    the system's devices or is already named."""
    from app.services import wazuh_assets
    with _get_conn() as conn:
        row = wazuh_assets.add_step_hardening(conn, step_id, system_id, policy_id, check_id, note, actor)
        if not row:
            return False
        _record_technique_event(conn, "hardening_added", step_id=step_id, system_id=system_id, source="wazuh",
                                reason=note or None, detail=_hardening_label(row), actor=actor, client_id=client_id)
    return True


def remove_technique_hardening(hardening_id: str, step_id: str, system_id: str, actor: str = None,
                               client_id: str = None) -> bool:
    from app.services import wazuh_assets
    with _get_conn() as conn:
        row = wazuh_assets.remove_step_hardening(conn, hardening_id, step_id, system_id)
        if not row:
            return False
        _record_technique_event(conn, "hardening_removed", step_id=step_id, system_id=system_id, source="wazuh",
                                detail=_hardening_label(row), actor=actor, client_id=client_id)
    return True


def _hardening_label(row: Dict) -> str:
    cis = ", ".join(row.get("cis_ids") or [])
    return f"CIS {cis}: {row.get('title')}" if cis else str(row.get("title") or "")


def _rule_display_name(rule, d, recorded: Dict[Tuple[str, str], str]) -> str:
    """A mapped rule's name as people know it: the rule's own, else the name it was mapped under.
    Never its id -- a mapping whose name was never recorded is called what it is."""
    name = (rule.name if rule else None) or d.note or recorded.get((d.step_id, d.rule_ref))
    if name:
        return name
    return "Unnamed rule" if _UUID_RE.match(d.rule_ref or "") else (d.rule_ref or "Unnamed rule")


def _step_detail(step: PlaybookStep, ctx: Dict) -> Dict:
    """One step's window on one system, from its own rows and the shared ``ctx``."""
    system_id, step_id = ctx["system_id"], step.id
    standing, applied_ids = ctx["standing"], ctx["applied_ids"]
    rules_now, dest_names = ctx["rules_now"], ctx["dest_names"]
    bs = ctx["blind_spots"].get(step_id, [])
    has_na = any(b.override_type == "na" for b in bs)
    has_gap = any(b.override_type == "gap" for b in bs)

    detections = []
    for d in step.detections:
        source = d.source or "manual"
        rule = rules_now.get((d.rule_ref, d.siem_id, d.space or "default")) if d.siem_id else None
        dest = dest_names.get((d.siem_id, d.space or "default")) if d.siem_id else None
        st = standing(d) if source != "sigma" else {"counts": False, "why_not": "", "effective": False, "problems": [], "rules": []}
        detections.append({
            "id": d.id,
            "source": source,
            "rule_ref": d.rule_ref,
            "note": d.note,
            **rule_card(rule, dest),
            "rule_id": d.rule_ref if rule else None,
            "name": (_rule_display_name(rule, d, ctx["recorded_names"]) if source != "sigma"
                     else d.note or d.rule_ref),
            "siem_id": d.siem_id,
            "space": d.space,
            # Mapped but pointing at a rule TIDE can't find, or at a destination this system
            # isn't measured on: both are worth saying out loud rather than hiding.
            "unresolved": source == "siem" and not rule,
            "unresolved_reason": (
                "" if source != "siem" or rule else
                "This mapping predates destination tracking, so it does not say which SIEM its rule is in."
                if not d.siem_id else
                f"The rule is no longer at {(dest or {}).get('name') or d.space or 'its destination'}: "
                "it was moved, renamed in the SIEM or deleted."
            ),
            # What Relink searches for: the rule's name (older mappings stored it as the rule id).
            "relink_query": d.note or ("" if _UUID_RE.match(d.rule_ref or "") else d.rule_ref),
            "counts": st["counts"],
            # Why it doesn't count: a key of NOT_COUNTED ("destination", "disabled", "deprecated").
            "why_not": st["why_not"],
            # Counts, but a Rule Monitoring finding stops it working: why (#79).
            "effective": st["effective"],
            "problems": st["problems"],
            # The copies of the rule that count here, by (rule_id, siem_id, space): a report's Rule health (#80).
            "counted_rules": st["rules"],
            "applied": d.id in applied_ids,
            "created_at": d.created_at,
            "created_by": d.created_by,
        })

    # Sigma entries are suggestions carried over from the template, not detection: they are listed
    # apart and never count.
    live = [x for x in detections if x["source"] != "sigma"]
    for x in live:
        x["evidence"] = _evidence(x)
    sigma_refs = [x for x in detections if x["source"] == "sigma"]
    is_applied = any(x["applied"] and x["counts"] for x in live)
    working = any(x["applied"] and x["counts"] and x["effective"] for x in live)
    watched = ctx["watched"].get(step_id, [])
    status = _technique_status(is_applied, has_gap, has_na, bool(watched))

    technique_ids = []
    for t in step.techniques:
        tid = normalize_technique_id(t.technique_id)
        if tid and tid not in technique_ids:
            technique_ids.append(tid)
    primary = normalize_technique_id(step.technique_id)
    if primary and primary not in technique_ids:
        technique_ids.append(primary)

    history = (ctx["history"] or {}).get(step_id, [])

    # The header ring: the strongest rule actually protecting this system, from the scores
    # app/scoring.py already gave each rule. A covered technique shows it; a partly covered one
    # (rules beside known gaps, #92) shows it in the share its rules make up; a known gap with
    # nothing covering, or N/A, has none -- the mark decides, so a rule score would contradict it.
    gaps = sum(1 for b in bs if b.override_type != "na")
    partial = _partly_covered(status, is_applied, bool(watched))
    covering = [x for x in live if x["counts"] and x["applied"]]
    # The ring is the strongest rule that works; only when none does, the strongest that counts.
    protecting = [x for x in covering if x["score"] is not None and x["effective"]] or \
        [x for x in covering if x["score"] is not None]
    best = max(protecting, key=lambda x: x["score"]) if (status == "green" or partial) and protecting else None
    evidence = best["score"] if best else None
    how = ""
    if best and partial:
        evidence = partial_score(best["score"], len(covering), gaps)
        how = _ring_how(best["name"], best["score"], len(covering), gaps)

    return {
        "step": step,
        "system_id": system_id,
        "system_name": ctx["system_name"],
        "as_of": datetime.now(),
        "status": status,
        # Why it is marked: the N/A's reason (it decides), else each known gap's.
        "blind_spot_reason": "; ".join(b.reason for b in bs if (b.override_type == "na") == has_na and b.reason),
        "override_type": "na" if has_na else ("gap" if has_gap else ""),
        "technique_ids": technique_ids,
        "techniques": _technique_names(technique_ids, canonical_tactic(step.tactic) if step.tactic else ""),
        # Covered only by a dashboard, report or log: watched, but nothing alerts.
        "non_alerting": status == "green" and not is_applied,
        # Covered only by rules a Rule Monitoring finding stops working (#79), and why.
        "not_effective": _not_effective(status, partial, is_applied, working, bool(watched)),
        "not_effective_why": _not_effective_why(covering) if not working else [],
        # Dashboards, reports and logs watching it (non-alerting coverage).
        "watched": watched,
        # Hardening checks named on it (Wazuh SCA / CIS): mitigation beside coverage, never counted in it.
        "hardening": ctx.get("hardening", {}).get(step_id, []),
        "has_hardening_source": ctx.get("has_hardening_source", False),
        "risk_labels": {"priority": dict(STEP_PRIORITIES), "category": dict(STEP_CATEGORIES),
                        "coverage_kind": dict(COVERAGE_KINDS)},
        "detections": live,
        "sigma_refs": sigma_refs,
        "mapped_count": len(live),
        "uncounted_count": sum(1 for x in live if not x["counts"]),
        "coverage_undefined": ctx["undefined"],
        "counted_destinations": sorted(ctx["counted_scopes"]),
        "tactic": canonical_tactic(step.tactic),
        "baseline_name": ctx["baseline_names"].get(step.playbook_id, ""),
        # This system's known gap / N/A, with what is needed to remove it.
        "blind_spots": [
            {"id": b.id, "reason": b.reason, "override_type": b.override_type or "gap",
             "created_by": b.created_by, "created_at": b.created_at,
             "review_by": b.review_by, "review_due": b.review_due,
             "updated_by": b.updated_by, "updated_at": b.updated_at}
            for b in bs
        ],
        "review_due": any(b.review_due for b in bs),
        "partial": partial,
        "gap_count": gaps,
        "evidence_score": evidence,
        "evidence_rule": best["name"] if best else "",
        "evidence_how": how,
        # Newest first, as Recent activity is in the rule window.
        "history": history,
        "history_users": sorted({h["actor"] for h in history if h["actor"]}),
    }


def _canonical_actors(history: List[Dict]) -> None:
    """Show each history row under its user's username, whether it stored their username, email
    or full name."""
    if not any(h["actor"] for h in history):
        return
    from app.services.database import get_database_service
    aliases = get_database_service().get_actor_aliases()
    for h in history:
        if h["actor"]:
            h["actor"] = aliases.get(" ".join(h["actor"].lower().split()), h["actor"])


def _rule_telemetry(rule) -> Dict:
    """Where a rule reads from and whether its fields exist there (the rule's own index patterns
    and the field-mapping check sync stored with it). A '?' is unknown, never missing (§9)."""
    raw = rule.raw_data if isinstance(rule.raw_data, dict) else {}
    index = raw.get("index") or []
    indexes = [str(i) for i in (index if isinstance(index, list) else [index]) if i]
    ok = missing = unknown = 0
    missing_fields = []
    for row in rule.field_mappings or []:
        if not isinstance(row, (list, tuple)) or len(row) < 3:
            continue
        if row[2] in ("Yes", True):
            ok += 1
        elif row[2] == "?":
            unknown += 1
        elif row[2] == "N/A":          # scoring.NOT_NEEDED: a field the rule doesn't need (#128)
            continue
        else:
            missing += 1
            missing_fields.append(f"{row[1]} ({row[0]})")
    return {"indexes": indexes, "ok": ok, "missing": missing, "unknown": unknown,
            "missing_fields": missing_fields}


def rule_card(rule, dest: Optional[Dict]) -> Dict:
    """What a rule card (components/window_ui.html: rule_card) shows about a rule as it is now --
    state, score, validation, field check -- and its destination's name and colour. Shared by a
    baseline technique's Coverage and the MITRE technique window's Your rules."""
    return {
        "enabled": rule.enabled if rule else None,
        "score": rule.score if rule else None,
        "deprecated": bool(rule and rule.deprecated),
        "validation_status": rule.validation_status if rule else None,
        "validation_date": rule.validation_date if rule else None,
        "validated_by": rule.validated_by if rule else None,
        "telemetry": _rule_telemetry(rule) if rule else None,
        "destination": (dest or {}).get("name"),
        "destination_color": (dest or {}).get("color"),
    }


def _score_tone(pct: int) -> str:
    return "success" if pct >= 80 else "warning" if pct >= 50 else "danger"


def _validation_note(status: Optional[str]) -> str:
    return {"expired": " Its validation has expired.", "never": " It has never been validated."}.get(status or "", "")


def own_score_evidence(x: Dict) -> Dict:
    """The score ring of a rule card with no system to judge it against (the MITRE technique
    window): the rule's own score (app/scoring.py)."""
    if x["score"] is None:
        return {"pct": 0, "tone": "muted", "applicable": False, "how": "This rule has no score yet."}
    pct = max(0, min(100, int(x["score"])))
    where = f" at {x['destination']}" if x["destination"] else ""
    how = f"Rule score {pct}%{where}." + _validation_note(x["validation_status"])
    return {"pct": pct, "tone": _score_tone(pct), "applicable": True, "how": how}


def _evidence(x: Dict) -> Dict:
    """How far one mapped rule is evidence for this technique on this system, for the score ring
    on its card: the rule's own score (app/scoring.py) when it counts and is applied here, else
    n/a with the reason -- never a zero that reads as a bad rule."""
    where = f" at {x['destination']}" if x["destination"] else ""
    if x["unresolved"]:
        why = f"Needs relinking. {x['unresolved_reason']}"
    elif x["source"] == "manual":
        why = "Recorded by hand, not a SIEM rule, so it has no score."
    elif not x["rule_id"]:
        why = "This rule is no longer in TIDE."
    elif not x["counts"] and x.get("why_not") in ("disabled", "deprecated"):
        why = f"The rule is {x['why_not']}{where}, so it covers nothing here."
    elif not x["counts"]:
        why = f"Mapped{where}, which this system is not measured on."
    elif not x["applied"]:
        why = "Mapped, but not applied to this system."
    elif not x.get("effective", True):
        why = (f"Applied to this system{where}, but not effective: {'; '.join(x['problems'])}. "
               f"Its rule score is {x['score']}%.")
    else:
        why = f"Applied to this system{where}. Its rule score is {x['score']}%."
    scored = x["score"] is not None and x["counts"] and x["applied"] and not x["unresolved"]
    pct = max(0, min(100, int(x["score"] or 0))) if scored else 0
    tone = _score_tone(pct) if scored else "muted"
    return {"pct": pct, "tone": tone, "applicable": scored, "how": why + _validation_note(x["validation_status"])}


STEP_PRIORITIES = [("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")]
STEP_CATEGORIES = [
    ("identity", "Identity"), ("endpoint", "Endpoint"), ("network", "Network"),
    ("cloud_saas", "Cloud & SaaS"), ("container", "Container"), ("impex", "IMPEX (Import/Export)"),
    ("email", "Email"), ("secops", "SecOps"), ("ot_ics", "OT/ICS"),
]
# Non-alerting coverage a technique can have on a system, besides mapped rules: each is watched,
# but nothing alerts -- a person has to look. Any one of them makes the technique covered. A hunt
# (#130) is a library hunt or the client's own ES|QL query, run from its card.
COVERAGE_KINDS = [("dashboard", "Dashboard"), ("report", "Report"), ("log", "Log"), ("hunt", "Hunt")]
HUNT_SOURCES = {"elastic": "Elastic hunt", "sigma": "Sigma hunt"}


def _risk_fields(values) -> Dict[str, str]:
    return {k: (v or "") for k, v in zip(("priority", "category"), values)}


def _source_fields(values) -> Dict[str, str]:
    return {k: (v or "") for k, v in zip(("source_library", "source_rule_id"), values)}


def _technique_status(covered: bool, has_gap: bool, has_na: bool, non_alerting: bool = False) -> str:
    """A technique shows its lowest setting. Not applicable wins -- a rule there doesn't apply,
    but the mark says the risk was considered, and it is left out of the score. A known gap
    wins over a mapped rule: the rule is on record, but the gap is what is true. Then covered
    -- by a counted rule, or by a dashboard, report or log (non-alerting) -- then nothing."""
    if has_na:
        return "grey"
    if has_gap:
        return "amber"
    return "green" if covered or non_alerting else "red"


def _partly_covered(status: str, covered: bool, non_alerting: bool = False) -> bool:
    """Partial coverage (#92): known gaps beside coverage that counts (a rule, or a dashboard, report
    or log). Its status stays amber, as Non-alerting is a kind of green, so everything that counts
    known gaps -- the Known gaps card, Covered, the Dashboard, reports, the history -- still does."""
    return status == "amber" and (covered or non_alerting)


def _not_effective(status: str, partial: bool, applied: bool, working: bool, watched: bool) -> bool:
    """Covered, or partly, only through rules that count but that a Rule Monitoring finding stops
    working (#79): no rule that works and no dashboard, report or log covers it."""
    return (status == "green" or partial) and applied and not working and not watched


def _uncounted_why(uncounted: int, disabled: int) -> str:
    """Why a technique's mapped rules that don't count, don't: disabled (or deprecated), or only at
    a destination the system doesn't count, or both."""
    if not uncounted:
        return ""
    if disabled == uncounted:
        return "disabled or deprecated, so they cover nothing" if uncounted > 1 else "disabled or deprecated, so it covers nothing"
    if not disabled:
        return "only at a destination this system does not count toward coverage"
    return "disabled, or only at a destination this system does not count toward coverage"


def _not_effective_why(covering: List[Dict]) -> List[str]:
    """Why each rule covering a technique isn't effective: "<rule>: <finding>; <finding>"."""
    return [f"{x['name']}: {'; '.join(x['problems'])}" for x in covering if not x.get("effective", True) and x["problems"]]


def partial_score(strongest: int, rules: int, gaps: int) -> int:
    """A partly covered technique's ring: its strongest counted rule's score in the share of its
    coverage its rules make up, beside its known gaps: 50 with one gap is 25, with two 17."""
    return int(strongest * rules / (rules + gaps) + 0.5) if rules + gaps else strongest


def _ring_how(rule: str, strongest: int, rules: int, gaps: int) -> str:
    """What a partly covered technique's ring says when hovered."""
    return (f"Partial coverage: the strongest rule protecting this system, {rule}, scored {strongest}%; "
            f"with {rules} rule{'s' if rules != 1 else ''} and {gaps} known gap{'s' if gaps != 1 else ''} it counts "
            f"{strongest} × {rules} ÷ {rules + gaps} = {partial_score(strongest, rules, gaps)}")


def update_step_risks(step_id: str, system_id: str, *, priority: str, category: str,
                      actor: str = None, client_id: str = None) -> None:
    """Save a system technique's priority and category, recorded in its history."""
    priority = priority if priority in dict(STEP_PRIORITIES) else ""
    category = category if category in dict(STEP_CATEGORIES) else ""
    before = get_playbook_step(step_id)
    if not before:
        raise ValueError("Technique not found")
    labels = {**dict(STEP_PRIORITIES), **dict(STEP_CATEGORIES), "": "not set"}
    changed = [f"{name} {labels.get(old, old)} → {labels.get(new, new)}" for name, old, new in (
        ("priority", before.priority, priority), ("category", before.category, category),
    ) if old != new]
    with _get_conn() as conn:
        conn.execute("UPDATE playbook_steps SET priority = ?, category = ? WHERE id = ?", [priority, category, step_id])
        if changed:
            _record_technique_event(conn, "risks_edited", step_id=step_id, system_id=system_id,
                                    detail="Changed " + "; ".join(changed), actor=actor, client_id=client_id)


def get_step_coverage(step_ids: List[str]) -> Dict[str, List[Dict]]:
    """``step_id`` -> its dashboards, reports, logs and hunts, oldest first. A hunt also has its
    ``hunt_ref`` (a library hunt, "elastic/<id>" or "sigma/<id>"), ``hunt_query_no``, ``query`` (the
    client's own ES|QL), ``source_label`` and its last run (``last_run_at``, ``last_run_hits``: None
    when there was nothing to search, ``last_run_on``). Empty for a tenant DB that has not got the
    table yet; a table from before a hunt could be coverage (migration 116) gives its dashboards,
    reports and logs, never nothing."""
    if not step_ids:
        return {}
    ph = ",".join("?" for _ in step_ids)
    out: Dict[str, List[Dict]] = {}
    base = "id, step_id, kind, title, url, rationale, created_by, created_at"
    with _get_conn() as conn:
        rows = None
        for columns in (base + ", hunt_ref, hunt_query_no, query, last_run_at, last_run_hits, last_run_on",
                        base + ", '', 0, '', NULL, NULL, ''"):
            try:
                rows = conn.execute(f"SELECT {columns} FROM step_coverage WHERE step_id IN ({ph}) "
                                    "ORDER BY created_at, title", list(step_ids)).fetchall()
                break
            except Exception:
                continue
        if rows is None:
            return {}
    labels = dict(COVERAGE_KINDS)
    for cid, sid, kind, title, url, why, by, at, ref, query_no, query, run_at, hits, run_on in rows:
        out.setdefault(sid, []).append({
            "id": cid, "kind": kind, "kind_label": labels.get(kind, kind), "title": title, "url": url or "",
            "rationale": why or "", "created_by": by, "created_at": at, "hunt_ref": ref or "",
            "hunt_query_no": query_no or 0, "query": query or "",
            "source_label": HUNT_SOURCES.get((ref or "").split("/")[0], "Your query") if kind == "hunt" else "",
            "last_run_at": run_at, "last_run_hits": hits, "last_run_on": run_on or ""})
    return out


def _coverage_fields(kind: str, title: str, url: str, rationale: str, query: str = "",
                     hunt_ref: str = "") -> Tuple[str, str, str, str]:
    """A dashboard, report, log or hunt's title, link, rationale and (a hunt of the client's own) ES|QL
    query, cleaned. It needs a title; the link is optional and must be a web address. A hunt is a
    library hunt (``hunt_ref``) or an ES|QL query."""
    title, url, rationale = (title or "").strip(), (url or "").strip(), (rationale or "").strip()
    query = (query or "").strip() if kind == "hunt" and not hunt_ref else ""
    if kind not in dict(COVERAGE_KINDS):
        raise ValueError("Choose a dashboard, report, log or hunt.")
    if not title:
        raise ValueError("Give it a title, so it can be told apart from the others.")
    if url and not re.match(r"^https?://", url, re.I):
        raise ValueError("The link must be a web address starting http:// or https://.")
    if kind == "hunt" and hunt_ref and hunt_ref.split("/")[0] not in HUNT_SOURCES:
        raise ValueError("That isn't one of the hunts built into TIDE.")
    if kind == "hunt" and not hunt_ref and not re.match(r"(?is)\s*from\s+\S", query):
        raise ValueError("Give its ES|QL query, starting FROM and the index patterns it searches.")
    return title, url, rationale, query


def add_step_coverage(step_id: str, system_id: str, *, kind: str, title: str, url: str = "", rationale: str = "",
                      query: str = "", hunt_ref: str = "", hunt_query_no: int = 0,
                      actor: str = None, client_id: str = None) -> None:
    """Record a dashboard, report, log or hunt watching this technique on this system."""
    hunt_ref = (hunt_ref or "").strip() if kind == "hunt" else ""
    title, url, rationale, query = _coverage_fields(kind, title, url, rationale, query, hunt_ref)
    from app.services.database import DatabaseService
    with _get_conn() as conn:
        DatabaseService.add_step_hunt_columns(conn)
        conn.execute(
            "INSERT INTO step_coverage (step_id, system_id, kind, title, url, rationale, created_by, hunt_ref, "
            "hunt_query_no, query) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [step_id, system_id, kind, title, url, rationale, actor, hunt_ref, int(hunt_query_no or 0) if hunt_ref else 0,
             query],
        )
        _record_technique_event(conn, "coverage_added", step_id=step_id, system_id=system_id,
                                detail=f"{dict(COVERAGE_KINDS)[kind]}: {title}", reason=rationale or None,
                                actor=actor, client_id=client_id)


def update_step_coverage(coverage_id: str, step_id: str, system_id: str, *, kind: str, title: str, url: str = "",
                         rationale: str = "", query: str = "", actor: str = None, client_id: str = None) -> bool:
    """Change one dashboard, report, log or hunt on this technique on this system, recording what
    changed. A hunt stays a hunt, and a library hunt the hunt it is; a hunt of the client's own can
    have its query changed. False if it is not on this technique."""
    labels = dict(COVERAGE_KINDS)
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT kind, title, url, rationale, hunt_ref, query FROM step_coverage WHERE id = ? AND step_id = ? AND system_id = ?",
            [coverage_id, step_id, system_id],
        ).fetchone()
        if not row:
            return False
        if (row[0] == "hunt") != (kind == "hunt"):
            raise ValueError("A hunt stays a hunt, and a dashboard, report or log can't become one: add it anew.")
        title, url, rationale, query = _coverage_fields(kind, title, url, rationale, query, row[4] or "")
        changed = [name for name, old, new in (
            ("type", row[0], kind), ("title", row[1], title), ("link", row[2] or "", url), ("rationale", row[3] or "", rationale),
            ("query", row[5] or "", query),
        ) if old != new]
        if not changed:
            return True
        conn.execute("UPDATE step_coverage SET kind = ?, title = ?, url = ?, rationale = ?, query = ? WHERE id = ?",
                     [kind, title, url, rationale, query, coverage_id])
        _record_technique_event(conn, "coverage_edited", step_id=step_id, system_id=system_id,
                                detail=f"{labels[kind]}: {title} (changed {', '.join(changed)})",
                                reason=rationale or None, actor=actor, client_id=client_id)
    return True


def get_step_coverage_item(coverage_id: str, step_id: str, system_id: str) -> Optional[Dict]:
    """One dashboard, report, log or hunt on this technique on this system (as ``get_step_coverage``
    gives it), or None."""
    with _get_conn() as conn:
        found = conn.execute("SELECT 1 FROM step_coverage WHERE id = ? AND step_id = ? AND system_id = ?",
                             [coverage_id, step_id, system_id]).fetchone()
    if not found:
        return None
    return next((c for c in get_step_coverage([step_id]).get(step_id, []) if c["id"] == coverage_id), None)


def record_hunt_run(coverage_id: str, step_id: str, system_id: str, *, hits: Optional[int], on: str,
                    actor: str = None, client_id: str = None) -> None:
    """A hunt on this technique was run: when, how many hits (None: there was nothing to search) and
    where, on its card and in the technique's history."""
    with _get_conn() as conn:
        row = conn.execute("SELECT title FROM step_coverage WHERE id = ? AND step_id = ? AND system_id = ? AND kind = 'hunt'",
                           [coverage_id, step_id, system_id]).fetchone()
        if not row:
            return
        conn.execute("UPDATE step_coverage SET last_run_at = now(), last_run_hits = ?, last_run_on = ? WHERE id = ?",
                     [hits, on, coverage_id])
        found = "nothing to search" if hits is None else f"{hits} hit{'' if hits == 1 else 's'}"
        _record_technique_event(conn, "hunt_run", step_id=step_id, system_id=system_id,
                                detail=f"Hunt: {row[0]}, on {on}: {found}", actor=actor, client_id=client_id)


def remove_step_coverage(coverage_id: str, step_id: str, system_id: str, actor: str = None,
                         client_id: str = None) -> bool:
    """Remove one dashboard, report, log or hunt from this technique on this system."""
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT kind, title FROM step_coverage WHERE id = ? AND step_id = ? AND system_id = ?",
            [coverage_id, step_id, system_id],
        ).fetchone()
        if not row:
            return False
        conn.execute("DELETE FROM step_coverage WHERE id = ?", [coverage_id])
        _record_technique_event(conn, "coverage_removed", step_id=step_id, system_id=system_id,
                                detail=f"{dict(COVERAGE_KINDS).get(row[0], row[0])}: {row[1]}",
                                actor=actor, client_id=client_id)
    return True


def _technique_names(technique_ids: List[str], prefer_tactic: str = "") -> List[Dict]:
    """``[{id, name, tactic}]`` for ATT&CK ids, in the order given, for pills with names. A
    technique under several tactics shows ``prefer_tactic`` (the one it was picked under) when
    that is one of them, else its first."""
    if not technique_ids:
        return []
    found: Dict[str, Tuple[str, str]] = {}
    tactics: Dict[str, set] = {}
    try:
        ph = ",".join("?" for _ in technique_ids)
        with _get_conn() as conn:
            for tid, name, tactic in conn.execute(
                f"SELECT id, name, tactic FROM mitre_techniques WHERE id IN ({ph})", technique_ids,
            ).fetchall():
                found[str(tid).upper()] = (name or "", canonical_tactic(tactic) if tactic else "")
            if prefer_tactic:
                for tid, short in conn.execute(
                    "SELECT mt.id, t.shortname FROM mitre_techniques mt "
                    "JOIN mitre_technique_tactics mtt ON mtt.technique_stix_id = mt.stix_id AND LOWER(mtt.domain) = LOWER(mt.domain) "
                    "JOIN mitre_tactics t ON t.stix_id = mtt.tactic_stix_id AND LOWER(t.domain) = LOWER(mtt.domain) "
                    f"WHERE mt.id IN ({ph})", technique_ids,
                ).fetchall():
                    tactics.setdefault(str(tid).upper(), set()).add(canonical_tactic(short))
    except Exception:
        logger.warning("ATT&CK names unavailable for %s", technique_ids, exc_info=True)

    def tactic_of(t: str) -> str:
        return prefer_tactic if prefer_tactic in tactics.get(t, ()) else found.get(t, ("", ""))[1]
    return [{"id": t, "name": found.get(t, ("", ""))[0], "tactic": tactic_of(t)} for t in technique_ids]


def _playbook_name(playbook_id: Optional[str]) -> str:
    if not playbook_id:
        return ""
    with _get_conn() as conn:
        row = conn.execute("SELECT name FROM playbooks WHERE id = ?", [playbook_id]).fetchone()
    return row[0] if row else ""


def get_rule_coverage(rule_id: str, siem_id: str, space: str, linked: List[Dict] = None,
                      client_id: str = None) -> List[Dict]:
    """The baseline techniques this rule covers, grouped by baseline, for the rule window.

    A mapping names the destination that was picked; a rule copied onward by Move still covers
    it (coverage follows ``rule_links``), so mappings made to a linked copy are included and
    marked with the destination they were made at. A mapping recorded before destinations were
    tracked, against this rule id, is included too, flagged as needing relinking.

    ``linked`` is the rule window's own ``get_rule_links_bulk`` entry for this rule.
    """
    anchors = [(rule_id, siem_id, space or "default", None)]
    for l in linked or []:
        if not l.get("missing"):
            anchors.append((l["rule_id"], l["siem_id"], l.get("space") or "default", l.get("destination_name")))
    pred = " OR ".join("(sd.rule_ref = ? AND sd.siem_id = ? AND sd.space = ?)" for _ in anchors)
    params = [v for a in anchors for v in a[:3]]
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT sd.step_id, sd.rule_ref, sd.siem_id, sd.space, ps.title, ps.tactic, ps.step_number, "
            "ps.playbook_id, p.name FROM step_detections sd "
            "JOIN playbook_steps ps ON ps.id = sd.step_id JOIN playbooks p ON p.id = ps.playbook_id "
            f"WHERE {pred} OR (sd.rule_ref = ? AND sd.siem_id IS NULL)",
            params + [rule_id],
        ).fetchall()
        playbook_ids = sorted({r[7] for r in rows})
        systems: Dict[str, List[Dict]] = {}
        if playbook_ids:
            ph = ",".join("?" for _ in playbook_ids)
            for pb_id, sys_id, sys_name in conn.execute(
                "SELECT sb.playbook_id, s.id, s.name FROM system_baselines sb "
                f"JOIN systems s ON s.id = sb.system_id WHERE sb.playbook_id IN ({ph}) ORDER BY s.name",
                playbook_ids,
            ).fetchall():
                systems.setdefault(pb_id, []).append({"id": sys_id, "name": sys_name})

    via = {(a[0], a[1], a[2]): a[3] for a in anchors}
    baselines: Dict[str, Dict] = {}
    for step_id, ref, sid, sp, title, tactic, number, pb_id, pb_name in rows:
        b = baselines.setdefault(pb_id, {"id": pb_id, "name": pb_name, "systems": systems.get(pb_id, []),
                                         "techniques": {}})
        entry = {
            "step_id": step_id, "title": title, "tactic": canonical_tactic(tactic),
            "step_number": number or 0,
            "via": via.get((ref, sid, sp or "default")) if sid else None,
            "needs_relinking": not sid,
        }
        seen = b["techniques"].get(step_id)
        # One row per technique; a direct mapping beats one made through a link or a legacy one.
        if not seen or (seen["via"] or seen["needs_relinking"]) and not (entry["via"] or entry["needs_relinking"]):
            b["techniques"][step_id] = entry
    out = []
    for b in sorted(baselines.values(), key=lambda x: (x["name"] or "").lower()):
        b["techniques"] = sorted(b["techniques"].values(), key=lambda t: (t["step_number"], t["title"] or ""))
        out.append(b)
    return out


def attack_plain_text(text: Optional[str]) -> str:
    """ATT&CK's STIX description as readable prose: markdown links become their text, and the
    "(Citation: ...)" markers -- references into a bibliography TIDE doesn't show -- are dropped."""
    import re
    out = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text or "")
    out = re.sub(r"\(Citation:[^)]*\)", "", out)
    out = re.sub(r"<code>(.*?)</code>", r"\1", out)
    return re.sub(r"[ \t]{2,}", " ", out).replace(" .", ".").strip()


def canonical_tactic(raw: Optional[str]) -> str:
    """A baseline step's free-text tactic as the ATT&CK tactic it means, or "Other".

    Steps are typed by hand and imported from several places, so the same tactic turns up as
    "Resource Dev", "resource-development", "TA0005" or blank. Grouping and ATT&CK ordering need
    one name. Anything that isn't a tactic is kept as typed (title-cased if typed in lower case).
    """
    from app.attack_tactics import tactic_name
    text = " ".join((raw or "").split())
    if not text:
        return "Other"
    return tactic_name(text) or (text.title() if text == text.lower() else text)


def tactic_sort_key(tactic: str, mode: str = "attack"):
    """ATT&CK kill-chain order (unknown tactics after ATT&CK's, A-Z, then Other), or plain A-Z."""
    from app.attack_tactics import ORDER
    if mode == "alpha":
        return (0, tactic.lower())
    if tactic in ORDER:
        return (ORDER.index(tactic), "")
    return (len(ORDER) + (1 if tactic == "Other" else 0), tactic.lower())


def group_system_steps(steps: List[Dict], group_by: List[str], tactic_sort: str = "attack") -> List[Dict]:
    """Nest already-sorted steps into collapsible groups: by baseline, by tactic, or tactics
    within each baseline. Each group carries its own covered/scored counts. Step order inside a
    group is preserved, so the chosen sort still applies within it."""
    def counts(rows):   # a template's rows have no status: none are scored
        scored = [r for r in rows if r.get("status") not in (None, "grey")]
        covered = sum(1 for r in scored if r["status"] == "green")
        effective = sum(1 for r in scored if r["status"] == "green" and not r.get("not_effective"))
        return {"total": len(rows), "scored": len(scored), "covered": covered, "effective": effective,
                "pct": round(covered / len(scored) * 100) if scored else None}

    def by(rows, field, order_key):
        buckets: Dict[str, List[Dict]] = {}
        labels: Dict[str, str] = {}
        for r in rows:
            k = r[field]
            buckets.setdefault(k, []).append(r)
            labels[k] = r["baseline_name"] if field == "baseline_id" else r["tactic"]
        keys = sorted(buckets, key=lambda k: order_key(labels[k]))
        kind = "baseline" if field == "baseline_id" else "tactic"
        return [{"key": k, "kind": kind, "label": labels[k], "steps": buckets[k], **counts(buckets[k])} for k in keys]

    by_tactic = lambda rows: by(rows, "tactic", lambda t: tactic_sort_key(t, tactic_sort))  # noqa: E731
    if "baseline" in group_by:
        groups = by(steps, "baseline_id", lambda n: (n or "").lower())
        if "tactic" in group_by:
            for g in groups:
                g["groups"] = by_tactic(g["steps"])
        return groups
    if "tactic" in group_by:
        return by_tactic(steps)
    return []


def get_system_steps(system_id: str, client_id: str = None, search: str = "", tactic=None,
                     status: str = "", mapping: str = "", baseline_id: str = "",
                     tactic_sort: str = "attack", sort_name: str = "") -> Dict:
    """Every step across this system's baselines, flattened and filtered, plus its own totals.

    Flat rather than nested baseline > tactic > step: the question a system's owner asks is
    "where are my gaps", which is a property of steps, and three levels of accordion between
    them and the answer is what the old page made them click through.

    ``baseline_id`` is a filter, and leaves the totals whole.
    """
    baselines = get_system_baselines(system_id, client_id=client_id)
    steps, tactics, baseline_names = [], [], []
    for bl in baselines:
        if bl["playbook_name"] not in baseline_names:
            baseline_names.append(bl["playbook_name"])
        for st in bl["tactics"]:
            row = dict(st)
            row["baseline_id"] = bl["playbook_id"]
            row["baseline_name"] = bl["playbook_name"]
            row["coverage_undefined"] = bl.get("coverage_undefined", False)
            row["tactic"] = canonical_tactic(row.get("tactic"))
            steps.append(row)
            if row["tactic"] not in tactics:
                tactics.append(row["tactic"])

    totals = step_totals(steps)

    if status == "partial":           # Partial coverage: the known gaps with coverage beside them
        steps = [s for s in steps if s.get("partial")]
    elif status == "not_effective":   # covered only by rules that don't work (#79)
        steps = [s for s in steps if s.get("not_effective")]
    elif status:
        steps = [s for s in steps if s["status"] == status]
    if mapping == "unmapped":
        steps = [s for s in steps if not s.get("mapped_count")]
    elif mapping == "mapped":
        steps = [s for s in steps if s.get("mapped_count")]
    elif mapping == "uncounted":
        steps = [s for s in steps if s.get("uncounted_count")]
    steps = filter_steps(steps, search, tactic, baseline_id, tactic_sort, sort_name)
    tactics.sort(key=lambda t: tactic_sort_key(t, "attack"))
    return {
        "steps": steps, "totals": totals, "tactics": tactics,
        "baselines": [{"id": b["playbook_id"], "name": b["playbook_name"], "description": b["playbook_description"],
                       "applied_at": b["applied_at"]} for b in baselines],
        "coverage_undefined": all(b.get("coverage_undefined") for b in baselines) if baselines else False,
    }


def step_totals(steps: List[Dict]) -> Dict[str, int]:
    """The system page's metric strip for these techniques: Covered is ``covered / (total - na)``,
    Effective ``effective / (total - na)``: covered, less those covered only by rules a Rule
    Monitoring finding stops working (``not_effective``, partly covered ones included) (#79).
    ``gap`` counts every technique with a known gap, ``partial`` those of them partly covered;
    ``none_critical`` those with no coverage whose priority is Critical (No coverage shows red)."""
    return {
        "total": len(steps),
        "covered": sum(1 for s in steps if s["status"] == "green"),
        "effective": sum(1 for s in steps if s["status"] == "green" and not s.get("not_effective")),
        "not_effective": sum(1 for s in steps if s.get("not_effective")),
        "gap": sum(1 for s in steps if s["status"] == "amber"),
        "partial": sum(1 for s in steps if s.get("partial")),
        "na": sum(1 for s in steps if s["status"] == "grey"),
        "none": sum(1 for s in steps if s["status"] == "red"),
        "none_critical": sum(1 for s in steps if s["status"] == "red" and s.get("priority") == "critical"),
        "unmapped": sum(1 for s in steps if not s.get("mapped_count")),
        "uncounted": sum(1 for s in steps if s.get("uncounted_count")),
    }


def _step_row(step, baseline_id: str, baseline_name: str) -> Dict:
    """A template technique as the technique grid's row (a system's rows add coverage to this)."""
    ids = [t.technique_id for t in step.techniques] or ([step.technique_id] if step.technique_id else [])
    return {
        "step_id": step.id, "title": step.title, "description": step.description,
        "tactic": canonical_tactic(step.tactic), "display_technique_ids": ids,
        "step_number": step.step_number, "priority": step.priority, "category": step.category,
        "category_label": dict(STEP_CATEGORIES).get(step.category, ""),
        "baseline_id": baseline_id, "baseline_name": baseline_name,
    }


def filter_steps(steps: List[Dict], search: str = "", tactic=None, baseline_id: str = "",
                 tactic_sort: str = "attack", sort_name: str = "") -> List[Dict]:
    """The technique grid's search, tactic and baseline filters and its sorts, shared by a system's
    techniques and the templates'. Tactic first (kill-chain order by default -- an attack tree
    reads in sequence), then name if asked, else the baseline's own order."""
    q = SearchQuery(search)
    if q:
        steps = [s for s in steps if q.matches(s.get("title"), s.get("description"), s.get("display_technique_ids") or [])]
    wanted = {tactic} if isinstance(tactic, str) else set(tactic or [])
    wanted.discard("")
    if wanted:
        steps = [s for s in steps if s["tactic"] in wanted]
    if baseline_id:
        steps = [s for s in steps if s["baseline_id"] == baseline_id]
    # Stable sorts, applied innermost first.
    steps.sort(key=lambda s: ((s.get("baseline_name") or "").lower(), s.get("step_number") or 0))
    if sort_name in ("asc", "desc"):
        steps.sort(key=lambda s: (s.get("title") or "").lower(), reverse=sort_name == "desc")
    if tactic_sort in ("attack", "alpha"):
        steps.sort(key=lambda s: tactic_sort_key(s["tactic"], tactic_sort))
    return steps


def get_template_steps(client_id: str = None, search: str = "", tactic=None, baseline_id: str = "",
                       tactic_sort: str = "attack", sort_name: str = "") -> Dict:
    """Every template's techniques, flattened, filtered and sorted like a system's (the Baselines
    page shows them the same way), with the whole set's totals. Templates carry no coverage."""
    templates = [get_template(b["id"], client_id=client_id) for b in get_baselines_overview(client_id=client_id)]
    templates = [t for t in templates if t]
    steps = [_step_row(st, t.id, t.name) for t in templates for st in t.tactics]
    tactics = sorted({s["tactic"] for s in steps}, key=lambda t: tactic_sort_key(t, "attack"))
    totals = {"templates": len(templates), "total": len(steps), "tactics": len(tactics),
              "unmapped": sum(1 for s in steps if not s["display_technique_ids"])}
    return {
        "steps": filter_steps(steps, search, tactic, baseline_id, tactic_sort, sort_name),
        "totals": totals, "tactics": tactics,
        "baselines": [{"id": t.id, "name": t.name, "description": t.description, "count": len(t.tactics)}
                      for t in templates],
    }


def get_template_step_detail(step_id: str, client_id: str = None) -> Optional[Dict]:
    """One template technique, for its window: no coverage and no history, as a template has
    neither until it is applied to a system."""
    owner = get_step_owner(step_id)
    if not owner or owner["system_id"] or (client_id and owner["client_id"] != client_id):
        return None
    step = get_playbook_step(step_id)
    ids = [t.technique_id for t in step.techniques] or ([step.technique_id] if step.technique_id else [])
    tactic = canonical_tactic(step.tactic)
    return {
        "step": step, "tactic": tactic, "technique_ids": ids,
        "techniques": _technique_names(ids, tactic if step.tactic else ""),
        "baseline_id": owner["playbook_id"], "baseline_name": _playbook_name(owner["playbook_id"]),
        "risk_labels": {"priority": dict(STEP_PRIORITIES), "category": dict(STEP_CATEGORIES)},
    }


def get_system_baselines(
    system_id: str,
    playbook_ids: Optional[List[str]] = None,
    include_detection_details: bool = True,
    client_id: str = None,
) -> List[Dict]:
    """Return playbooks applied to a system with step-level RAG coverage."""
    query = (
        "SELECT sb.id, sb.playbook_id, sb.applied_at, p.name, p.description "
        "FROM system_baselines sb JOIN playbooks p ON p.id = sb.playbook_id "
        "WHERE sb.system_id = ?"
    )
    params: List[str] = [system_id]
    if client_id:
        query += " AND p.client_id = ?"
        params.append(client_id)
    if playbook_ids:
        placeholders = ",".join("?" for _ in playbook_ids)
        query += f" AND sb.playbook_id IN ({placeholders})"
        params.extend(playbook_ids)
    query += " ORDER BY p.name"

    with _get_conn() as conn:
        rows = conn.execute(query, params).fetchall()

    # Get applied detections for this system's hosts (by step_detection ID)
    hosts = list_hosts(system_id, client_id=client_id)
    host_ids = {h.id for h in hosts}

    # Build set of step_detection IDs that have been applied to at least one host
    applied_step_det_ids: set = set()
    if host_ids:
        with _get_conn() as conn2:
            hp = ",".join("?" for _ in host_ids)
            ad_rows = conn2.execute(
                f"SELECT DISTINCT detection_id FROM applied_detections WHERE host_id IN ({hp})",
                list(host_ids),
            ).fetchall()
            applied_step_det_ids = {r[0] for r in ad_rows}

    # Also include system-level applied detections (for systems with no hosts)
    with _get_conn() as conn2:
        sys_ad = conn2.execute(
            "SELECT DISTINCT detection_id FROM applied_detections WHERE system_id = ? AND host_id IS NULL",
            [system_id],
        ).fetchall()
        applied_step_det_ids |= {r[0] for r in sys_ad}

    # Load blind spots for all tactics in one pass
    all_step_blind_spots = _load_all_blind_spots("tactic")

    # Load per-technique coverage data only when rich detection details are requested.
    if include_detection_details:
        try:
            from app.services.database import get_database_service
            _db = get_database_service()
            covered_ttps = _db.get_all_covered_ttps(client_id=client_id)
            ttp_rule_counts = _db.get_ttp_rule_counts(client_id=client_id)
        except Exception:
            covered_ttps = set()
            ttp_rule_counts = {}
    else:
        covered_ttps = set()
        ttp_rule_counts = {}

    # Which destinations count toward THIS system, resolved once for every step below.
    _all_steps_by_pb = {row[1]: _get_playbook_steps(row[1]) for row in rows}
    _all_dets = [d for sts in _all_steps_by_pb.values() for st in sts for d in st.detections]
    # Dashboards, reports and logs watching each step (non-alerting coverage), in one query.
    _watched = get_step_coverage([st.id for sts in _all_steps_by_pb.values() for st in sts])
    standing, counted_scopes, coverage_undefined = _counted_scope_resolver(
        system_id, _all_dets, client_id=client_id,
    )

    result = []
    for sb_id, pb_id, applied_at, pb_name, pb_desc in rows:
        steps = _all_steps_by_pb[pb_id]
        step_results = []
        covered = 0
        effective_covered = 0
        gap_count = 0
        na_count = 0
        for step in steps:
            # Check blind spots — distinguish gap vs na
            step_bs = all_step_blind_spots.get(step.id, [])
            sys_blind_spots = [bs for bs in step_bs if bs.system_id == system_id]
            has_na = any(bs.override_type == "na" for bs in sys_blind_spots)
            has_gap = any(bs.override_type == "gap" for bs in sys_blind_spots)
            bs_reason = "; ".join(bs.reason for bs in sys_blind_spots     # the N/A's (it decides), else each gap's
                                  if (bs.override_type == "na") == has_na and bs.reason)
            review_by = min((bs.review_by for bs in sys_blind_spots if bs.review_by), default=None)

            # A detection counts for this step only if it is applied to a host on this system AND
            # its rule lives, enabled, somewhere this system is actually graded on (§4.3). A rule
            # sitting only in staging, or switched off, protects nothing, so it must not read as
            # covered here. One that counts is effective unless Rule Monitoring finds it can't work.
            judged = [(d, standing(d)) for d in step.detections if (d.source or 'manual') != 'sigma']
            step_det_ids = {d.id for d, st in judged if st["counts"]}
            is_applied = bool(step_det_ids & applied_step_det_ids) if step_det_ids else False
            working = bool({d.id for d, st in judged if st["counts"] and st["effective"]} & applied_step_det_ids)
            # Mapped but not counted: there IS a rule for this step, it just isn't anywhere this
            # system is graded on, or is disabled there. Shown distinctly rather than as "nothing here".
            uncounted_count = sum(1 for _d, st in judged if not st["counts"])
            disabled_count = sum(1 for _d, st in judged if st["why_not"] in ("disabled", "deprecated"))
            problems = list(dict.fromkeys(p for d, st in judged if st["counts"] and d.id in applied_step_det_ids
                                          for p in st["problems"]))
            # How many rules are mapped to *this step* -- every one of them, counted or not, so
            # the card can say "2 rules, 1 not counted" rather than quietly showing 1. Deliberately
            # separate from the per-technique rule counts below, which are tenant-wide ("some rule
            # somewhere carries this tag") and were being rendered on step cards as if they meant
            # the same thing.
            mapped_count = len(step_det_ids) + uncounted_count

            status = _technique_status(is_applied, has_gap, has_na, bool(_watched.get(step.id)))
            partial = _partly_covered(status, is_applied, bool(_watched.get(step.id)))
            not_effective = _not_effective(status, partial, is_applied, working, bool(_watched.get(step.id)))
            if status == "green":
                covered += 1
                effective_covered += 0 if not_effective else 1
            elif status == "grey":
                na_count += 1
            elif status == "amber":
                gap_count += 1

            # Build normalized tagged techniques for display/heatmap consumers.
            normalized_tagged = []
            for t in step.techniques:
                tid = normalize_technique_id(t.technique_id)
                if tid and tid not in normalized_tagged:
                    normalized_tagged.append(tid)
            primary_tid = normalize_technique_id(step.technique_id)
            if primary_tid and primary_tid not in normalized_tagged:
                normalized_tagged.append(primary_tid)

            # Split detections into applied/unapplied for this system
            step_applied = []
            step_unapplied = []
            if include_detection_details:
                for d in step.detections:
                    if (d.source or "manual") == "sigma":
                        continue  # sigma rules are not appliable
                    # The mapping names its own rule and destination: a rule id is only a rule
                    # together with the SIEM and space it was picked from, never looked up alone.
                    label = d.rule_ref or d.note or "Rule"
                    entry = {"id": d.id, "rule_ref": d.rule_ref, "note": d.note, "label": label,
                             "display_label": d.note or label,
                             "rule_id": d.rule_ref or None, "siem_id": d.siem_id, "space": d.space}
                    if d.id in applied_step_det_ids:
                        step_applied.append(entry)
                    else:
                        step_unapplied.append(entry)

            step_results.append({
                "step_id": step.id,
                "step_number": step.step_number,
                "title": step.title,
                "tactic": (step.tactic or "Other"),
                "technique_id": normalize_technique_id(step.technique_id),
                "display_technique_ids": normalized_tagged,
                "display_technique": normalized_tagged[0] if normalized_tagged else "",
                "description": step.description,
                "status": status,
                # Covered only by a dashboard, report or log: watched, but nothing alerts.
                "non_alerting": status == "green" and not is_applied,
                # Known gaps beside coverage that counts: amber, labelled Partial coverage (#92).
                "partial": partial,
                # Covered, or partly, only by rules a Rule Monitoring finding stops working (#79).
                "not_effective": not_effective,
                "not_effective_why": problems if not_effective else [],
                "gap_count": sum(1 for bs in sys_blind_spots if bs.override_type != "na"),
                "priority": step.priority,
                "category": step.category,
                "blind_spot_reason": bs_reason,
                "override_type": "na" if has_na else ("gap" if has_gap else ""),
                "review_by": review_by,
                "review_due": bool(review_by and review_by <= date.today()),
                "mapped_count": mapped_count,
                "uncounted_count": uncounted_count,
                "disabled_count": disabled_count,
                "uncounted_why": _uncounted_why(uncounted_count, disabled_count),
                # Tenant-wide: how many rules anywhere carry this step's techniques. A prompt to go
                # looking, never a statement about this step. `rule_count`/`has_detection` below are
                # the same number per technique and are named for the technique, not the step.
                "suggestion_count": max(
                    [ttp_rule_counts.get(tid.upper(), 0) for tid in normalized_tagged] or [0]
                ),
                "techniques": [
                    {
                        "technique_id": normalize_technique_id(t.technique_id),
                        "has_detection": normalize_technique_id(t.technique_id).upper() in covered_ttps,
                        "rule_count": ttp_rule_counts.get(normalize_technique_id(t.technique_id).upper(), 0),
                    }
                    for t in step.techniques
                    if normalize_technique_id(t.technique_id)
                ],
                "detections": [{"id": d.id, "rule_ref": d.rule_ref, "note": d.note} for d in step.detections],
                "applied_dets": step_applied,
                "unapplied_dets": step_unapplied,
            })
        total = len(steps)
        # New math: Green / (Total - Grey) * 100
        scored = total - na_count
        pct = round(covered / scored * 100) if scored else (100 if total else 0)
        # Effective: covered by a rule that works, or by a dashboard, report or log (#79).
        effective_pct = round(effective_covered / scored * 100) if scored else (100 if total else 0)
        result.append({
            "baseline_id": sb_id,
            "playbook_id": pb_id,
            "playbook_name": pb_name,
            "playbook_description": pb_desc or "",
            "applied_at": applied_at,
            # True when nobody has said which destinations count for this system. The percentage
            # is still computed, but callers must present it as unanswered rather than as a score:
            # an unanswered question is not a gap.
            "coverage_undefined": coverage_undefined,
            "counted_destinations": sorted(counted_scopes),
            "tactics": step_results,
            "total_steps": total,
            "covered_steps": covered,
            "effective_steps": effective_covered,
            "gap_steps": gap_count,
            "na_steps": na_count,
            "coverage_pct": pct,
            "effective_pct": effective_pct,
        })
    return result


def _get_all_rule_names() -> Dict[str, str]:
    """Return {rule_name_lower: rule_id} for all detection rules."""
    try:
        with _get_conn() as conn:
            rows = conn.execute("SELECT rule_id, name FROM detection_rules").fetchall()
        return {r[1].lower(): r[0] for r in rows if r[1]}
    except Exception:
        return {}


def _get_applied_rule_names_for_hosts(host_ids: set) -> set:
    """Return a set of lowercased rule names / rule_refs applied to any of the given hosts."""
    if not host_ids:
        return set()
    try:
        with _get_conn() as conn:
            # Get detection_ids with at least one applied_detection for these hosts
            placeholders = ",".join("?" for _ in host_ids)
            applied_det_ids = conn.execute(
                f"SELECT DISTINCT detection_id FROM applied_detections WHERE host_id IN ({placeholders})",
                list(host_ids),
            ).fetchall()
            det_ids = [r[0] for r in applied_det_ids]
            if not det_ids:
                return set()
            # Get vuln_detection rule_refs and notes for these detection IDs
            placeholders2 = ",".join("?" for _ in det_ids)
            vuln_rows = conn.execute(
                f"SELECT rule_ref, note FROM vuln_detections WHERE id IN ({placeholders2})",
                det_ids,
            ).fetchall()
            names = set()
            for rule_ref, note in vuln_rows:
                if rule_ref:
                    names.add(rule_ref.lower())
                    resolved = _resolve_rule_ref(rule_ref)
                    if resolved:
                        names.add(resolved.lower())
                if note:
                    names.add(note.lower())
            # Also pull in detection_rules names from the applied chain
            dr_rows = conn.execute(
                "SELECT DISTINCT dr.name FROM detection_rules dr "
                "JOIN vuln_detections vd ON vd.rule_ref = dr.rule_id "
                f"WHERE vd.id IN ({placeholders2})",
                det_ids,
            ).fetchall()
            for (name,) in dr_rows:
                if name:
                    names.add(name.lower())
            # Also check step_detections (tactic detections applied to hosts)
            step_rows = conn.execute(
                f"SELECT rule_ref, note FROM step_detections WHERE id IN ({placeholders2})",
                det_ids,
            ).fetchall()
            for rule_ref, note in step_rows:
                if rule_ref:
                    names.add(rule_ref.lower())
                    resolved = _resolve_rule_ref(rule_ref)
                    if resolved:
                        names.add(resolved.lower())
                if note:
                    names.add(note.lower())
        return names
    except Exception as exc:
        logger.warning(f"_get_applied_rule_names_for_hosts error: {exc}")
        return set()


def seed_default_playbooks():
    """Seed the two default playbooks if they don't already exist."""
    existing = list_playbooks()
    existing_names = {p.name for p in existing}

    if "Insider Threat (Data Exfiltration)" not in existing_names:
        pb = create_playbook("Insider Threat (Data Exfiltration)",
                             "Detect and respond to insider threat data exfiltration scenarios.")
        add_playbook_step(pb.id, 1, "Unauthorized Hardware Attachment", "T1200", "USB_Storage_Detected",
                          "Detect unauthorized USB or hardware device connections.", tactic="Initial Access")
        add_playbook_step(pb.id, 2, "Privilege Escalation via Auth Account", "T1078", "Admin_Logon_Anomaly",
                          "Detect anomalous admin logon events.", tactic="Privilege Escalation")
        add_playbook_step(pb.id, 3, "Data Compressed for Exfiltration", "T1560", "Archive_Tool_Execution",
                          "Detect execution of archive/compression tools.", tactic="Collection")
        add_playbook_step(pb.id, 4, "Data Transfer to External Device", "T1052", "Large_File_Copy_USB",
                          "Detect large file transfers to removable media.", tactic="Exfiltration")
        logger.info("Seeded default playbook: Insider Threat (Data Exfiltration)")

    if "Ransomware Precursor (Lateral Movement)" not in existing_names:
        pb = create_playbook("Ransomware Precursor (Lateral Movement)",
                             "Detect early indicators of ransomware lateral movement chains.")
        add_playbook_step(pb.id, 1, "Internal Net Service Scanning", "T1046", "Internal_Port_Scan_Detected",
                          "Detect internal network service scanning activity.", tactic="Discovery")
        add_playbook_step(pb.id, 2, "Lateral Movement via SMB/RPC", "T1021.002", "PsExec_Lateral_Movement",
                          "Detect lateral movement using PsExec or SMB/RPC services.", tactic="Lateral Movement")
        add_playbook_step(pb.id, 3, "Credential Dumping", "T1003", "LSASS_Memory_Access",
                          "Detect LSASS memory access for credential harvesting.", tactic="Credential Access")
        add_playbook_step(pb.id, 4, "Delete Backups / Inhibit Recovery", "T1490", "VSSAdmin_Shadow_Delete",
                          "Detect backup deletion via VSSAdmin or similar tools.", tactic="Impact")
        logger.info("Seeded default playbook: Ransomware Precursor (Lateral Movement)")

    # Backfill tactics on existing steps that are missing them
    _backfill_step_tactics()


def _backfill_step_tactics():
    """Assign tactics to existing playbook steps that have technique_id but no tactic."""
    # Map technique prefixes to tactics based on known MITRE mappings
    _TECHNIQUE_TACTIC_MAP = {
        "T1200": "Initial Access", "T1078": "Privilege Escalation",
        "T1560": "Collection", "T1052": "Exfiltration",
        "T1046": "Discovery", "T1021": "Lateral Movement",
        "T1003": "Credential Access", "T1490": "Impact",
        "T1190": "Initial Access", "T1566": "Initial Access",
        "T1059": "Execution", "T1053": "Execution",
        "T1547": "Persistence", "T1098": "Persistence",
        "T1548": "Privilege Escalation", "T1134": "Privilege Escalation",
        "T1070": "Stealth", "T1027": "Stealth",
        "T1110": "Credential Access", "T1558": "Credential Access",
        "T1083": "Discovery", "T1018": "Discovery",
        "T1071": "Command and Control", "T1105": "Command and Control",
        "T1048": "Exfiltration", "T1041": "Exfiltration",
    }
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, technique_id FROM playbook_steps WHERE (tactic IS NULL OR tactic = '') AND technique_id != ''"
        ).fetchall()
        for step_id, tech_id in rows:
            base_tech = tech_id.split(".")[0] if tech_id else ""
            tactic = _TECHNIQUE_TACTIC_MAP.get(tech_id, _TECHNIQUE_TACTIC_MAP.get(base_tech, "Other"))
            conn.execute("UPDATE playbook_steps SET tactic = ? WHERE id = ?", [tactic, step_id])
        if rows:
            logger.info(f"Backfilled tactics on {len(rows)} playbook steps")


# ---------------------------------------------------------------------------
# Step-level CRUD (multi-technique, multi-detection)
# ---------------------------------------------------------------------------

def add_step_technique(step_id: str, technique_id: str, client_id: str = None) -> StepTechnique:
    normalized_technique_id = normalize_technique_id(technique_id)
    if not normalized_technique_id:
        raise ValueError("technique_id is required")

    with _get_conn() as conn:
        dup = conn.execute(
            "SELECT id FROM step_techniques WHERE step_id = ? AND technique_id = ?",
            [step_id, normalized_technique_id],
        ).fetchone()
        if dup:
            return StepTechnique(id=dup[0], step_id=step_id, technique_id=normalized_technique_id)
        r = conn.execute(
            "INSERT INTO step_techniques (step_id, technique_id) VALUES (?, ?) RETURNING id",
            [step_id, normalized_technique_id],
        ).fetchone()
    return StepTechnique(id=r[0], step_id=step_id, technique_id=normalized_technique_id)


def _destination_name(siem_id: Optional[str], space: Optional[str], client_id: Optional[str]) -> Optional[str]:
    if not siem_id:
        return None
    try:
        from app.services.database import get_database_service
        for d in get_database_service().get_client_siems(client_id) or [] if client_id else []:
            if d.get("id") == siem_id and (d.get("space") or "default") == (space or "default"):
                return d.get("name") or d.get("label") or space
    except Exception:
        logger.warning("Destination name unavailable for %s/%s", siem_label(siem_id), space, exc_info=True)
    return space


def _record_technique_event(conn, event: str, *, step_id: str = None, system_id: str = None,
                            baseline_id: str = None, detection_id: str = None, rule_id: str = None,
                            siem_id: str = None, space: str = None, source: str = None,
                            reason: str = None, detail: str = None, actor: str = None,
                            client_id: str = None) -> None:
    """Append one row to the technique history. Rule name, destination and score are captured
    as they are now, so the history still reads correctly after a rename, move or rescore. A
    step's event is filed under the system and baseline that own the step (record a removal
    before the step goes); a template's steps have no history.

    Never raises: history is a record of the change, not a condition of it.
    """
    try:
        if step_id and not baseline_id:
            owner = conn.execute(
                "SELECT p.system_id, p.id FROM playbook_steps s JOIN playbooks p ON p.id = s.playbook_id "
                "WHERE s.id = ?", [step_id],
            ).fetchone()
            if owner:
                system_id, baseline_id = system_id or owner[0], owner[1]
        if step_id and not system_id:
            return
        rule_name, score = None, None
        if rule_id:
            if siem_id:
                row = conn.execute(
                    "SELECT name, score FROM detection_rules WHERE rule_id = ? AND siem_id = ? AND space = ?",
                    [rule_id, siem_id, space or "default"],
                ).fetchone()
            else:
                row = None
            rule_name, score = (row[0], row[1]) if row else (None, None)
        conn.execute(
            "INSERT INTO technique_events (event, step_id, system_id, baseline_id, detection_id, rule_id, "
            "siem_id, space, rule_name, destination, score, source, reason, detail, actor, client_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [event, step_id, system_id, baseline_id, detection_id, rule_id, siem_id, space,
             rule_name or detail if event in ("rule_mapped", "rule_unmapped") else rule_name,
             _destination_name(siem_id, space, client_id), score, source, reason,
             None if event in ("rule_mapped", "rule_unmapped") else detail, actor, client_id],
        )
    except Exception:
        logger.warning("Could not record technique event %s for step %s", event, step_id, exc_info=True)


_EVENT_KIND = {
    "rule_mapped": "rules", "rule_unmapped": "rules", "rule_relinked": "rules", "coverage_added": "rules", "coverage_edited": "rules", "coverage_removed": "rules", "hunt_run": "rules",
    "gap_added": "gaps", "gap_removed": "gaps", "na_added": "gaps", "na_removed": "gaps",
    "gap_edited": "gaps", "na_edited": "gaps",
    "sigma_dismissed": "technique", "sigma_restored": "technique",
    "hardening_added": "hardening", "hardening_removed": "hardening",
    "technique_added": "technique", "technique_edited": "technique", "risks_edited": "technique",
    "siem_coverage": "coverage", "siem_counted": "coverage", "siem_uncounted": "coverage",
}
# A system's changes to which destinations count: one event per destination since 6.2.4
# (siem_counted / siem_uncounted, with its siem_id and space), one by name only before.
_SIEM_EVENTS = ("siem_coverage", "siem_counted", "siem_uncounted")


def get_technique_history(step_id: str, system_id: str, client_id: str = None) -> List[Dict]:
    """Everything that changed this technique on this system, newest first: rules mapped and
    removed, known gaps and N/A, edits to the technique itself, and the system's SIEM coverage
    changes (which can move every technique)."""
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, event, step_id, system_id, rule_id, siem_id, space, rule_name, destination, "
            "score, source, reason, detail, actor, source_ref, created_at FROM technique_events "
            "WHERE system_id = ? AND (step_id = ? OR (step_id IS NULL AND event IN (?, ?, ?))) "
            "ORDER BY created_at DESC",
            [system_id, step_id, *_SIEM_EVENTS],
        ).fetchall()
    cols = ["id", "event", "step_id", "system_id", "rule_id", "siem_id", "space", "rule_name",
            "destination", "score", "source", "reason", "detail", "actor", "source_ref", "created_at"]
    out = []
    for r in rows:
        e = dict(zip(cols, r))
        e["kind"] = _EVENT_KIND.get(e["event"], "other")
        e["system_scoped"] = e["system_id"] is not None
        e["reconstructed"] = e["source_ref"] is not None
        out.append(e)
    _canonical_actors(out)
    return out


def add_step_detection(step_id: str, rule_ref: str, note: str = "", source: str = "manual",
                       client_id: str = None, siem_id: str = None, space: str = None,
                       created_by: str = None) -> StepDetection:
    """Map a rule to a step.

    ``siem_id``/``space`` record which destination's copy was picked. They are the caller's to
    supply and are stored exactly as given -- resolving the mapping onward to the rule's other
    destinations is a read-time concern (``rule_links``), deliberately not baked in here, so the
    stored row always says what the person actually chose.
    """
    with _get_conn() as conn:
        logical_row = conn.execute(
            "SELECT id FROM logical_rule_identities WHERE canonical_rule_id = ? "
            "ORDER BY created_at LIMIT 1",
            [rule_ref],
        ).fetchone()
        logical_rule_id = logical_row[0] if logical_row else None
        r = conn.execute(
            "INSERT INTO step_detections (step_id, rule_ref, logical_rule_id, note, source, "
            "siem_id, space, created_at, created_by) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?) "
            "RETURNING id, step_id, rule_ref, note, source, siem_id, space, created_at, created_by",
            [step_id, rule_ref, logical_rule_id, note, source, siem_id, space, created_by],
        ).fetchone()
        _record_technique_event(
            conn, "rule_mapped", step_id=step_id, detection_id=r[0], rule_id=rule_ref,
            siem_id=siem_id, space=space, source=source, detail=note or rule_ref,
            actor=created_by, client_id=client_id,
        )
    return StepDetection(id=r[0], step_id=r[1], rule_ref=r[2] or "", note=r[3] or "",
                         source=r[4] or "manual", siem_id=r[5], space=r[6],
                         created_at=r[7], created_by=r[8])


def relink_step_detection(detection_row_id: str, *, rule_ref: str, siem_id: str, space: str, note: str = "",
                          actor: str = None, client_id: str = None, conn=None) -> bool:
    """Point an existing rule mapping at a rule copy that exists, keeping the mapping itself (its
    id, so where it is applied, and its history). For a mapping whose rule TIDE can no longer find
    at the destination it names -- one made before destinations were recorded, one that stored
    the rule's name, or one whose rule has moved. ``conn`` lets a repair script pass its own
    connection to a tenant DB. False if the mapping does not exist."""
    def _relink(c) -> bool:
        old = c.execute("SELECT step_id, rule_ref, siem_id, space, note FROM step_detections WHERE id = ?",
                        [detection_row_id]).fetchone()
        if not old:
            return False
        logical = c.execute("SELECT id FROM logical_rule_identities WHERE canonical_rule_id = ? ORDER BY created_at LIMIT 1",
                            [rule_ref]).fetchone()
        c.execute("UPDATE step_detections SET rule_ref = ?, siem_id = ?, space = ?, note = ?, logical_rule_id = ? WHERE id = ?",
                  [rule_ref, siem_id, space, note or old[4], logical[0] if logical else None, detection_row_id])
        was = old[4] or old[1]
        was_at = _destination_name(old[2], old[3], client_id) if old[2] else "no destination recorded"
        _record_technique_event(c, "rule_relinked", step_id=old[0], detection_id=detection_row_id, rule_id=rule_ref,
                                siem_id=siem_id, space=space, source="siem", detail=f"was {was} ({was_at})",
                                actor=actor, client_id=client_id)
        return True
    if conn is not None:
        return _relink(conn)
    with _get_conn() as c:
        return _relink(c)


def remove_step_detection(detection_row_id: str, client_id: str = None, actor: str = None) -> bool:
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT step_id, rule_ref, siem_id, space, source, note FROM step_detections WHERE id = ?",
            [detection_row_id],
        ).fetchone()
        cnt = conn.execute("DELETE FROM step_detections WHERE id = ?", [detection_row_id]).rowcount
        conn.execute("DELETE FROM applied_detections WHERE detection_id = ?", [detection_row_id])
        if row and cnt:
            _record_technique_event(
                conn, "rule_unmapped", step_id=row[0], detection_id=detection_row_id, rule_id=row[1],
                siem_id=row[2], space=row[3], source=row[4], detail=row[5] or row[1],
                actor=actor, client_id=client_id,
            )
    return cnt > 0


def attack_id_suggestions(system_id: str, client_id: str = None, include_disabled: bool = False) -> Dict[str, Any]:
    """Map rules by ATT&CK id… (a system's Baselines ⋮): each of this system's techniques with no rule
    mapped and not N/A, with the rules carrying one of its ATT&CK ids (the same exact match as the
    rule picker's suggestions and a card's "N to consider"), Wazuh's and Elastic's, current and enabled
    (``include_disabled``: disabled ones too), at the destinations the system counts (every destination
    of the client while it counts none). Enabled first, then the best scored. Nothing is mapped here, and
    nothing is ticked by default: a person ticks which to map (``map_rules_by_attack``).

    ``{"items": [{step, rules: [{key, rule_id, siem_id, space, name, score, enabled, wazuh, destination,
    color}]}], "destinations": [names], "undefined": the system counts no destination yet}``."""
    from app.services.database import get_database_service
    counted = set(get_system_coverage_destinations(system_id, client_id=client_id))
    linked = get_database_service().get_client_siems(client_id) or [] if client_id else []
    allowed = {(d["id"], d.get("space") or "default"): d for d in linked
               if not counted or (d["id"], d.get("space") or "default") in counted}
    out: Dict[str, Any] = {"items": [], "undefined": not counted,
                           "destinations": [d.get("name") or d.get("space") for d in allowed.values()]}
    if not allowed:
        return out
    steps = [s for s in get_system_steps(system_id, client_id=client_id)["steps"]
             if not s.get("mapped_count") and s.get("status") != "grey"]
    if not steps:
        return out
    pairs = sorted(allowed)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT rule_id, siem_id, space, name, score, mitre_ids, COALESCE(enabled, 0) = 1, rule_type = 'wazuh' "
            "FROM detection_rules r WHERE NOT COALESCE(deprecated, false) "
            + ("" if include_disabled else "AND COALESCE(enabled, 0) = 1 ") +
            "AND EXISTS (SELECT 1 FROM (SELECT unnest(?::VARCHAR[]) AS s, unnest(?::VARCHAR[]) AS sp) x "
            "WHERE x.s = r.siem_id AND x.sp = r.space)",
            [[p[0] for p in pairs], [p[1] for p in pairs]],
        ).fetchall()
    by_id: Dict[str, List[Dict]] = {}
    for rule_id, siem_id, space, name, score, mitre_ids, enabled, wazuh in rows:
        dest = allowed[(siem_id, space)]
        rule = {"key": f"{rule_id}|{siem_id}|{space}", "rule_id": rule_id, "siem_id": siem_id, "space": space,
                "name": name or rule_id, "score": score, "enabled": enabled, "wazuh": wazuh,
                "destination": dest.get("name") or space, "color": dest.get("color")}
        for mid in mitre_ids or []:
            by_id.setdefault(str(mid).upper(), []).append(rule)
    for step in steps:
        rules, seen = [], set()
        for tid in step.get("display_technique_ids") or []:
            for rule in by_id.get(str(tid).upper(), []):
                if rule["key"] not in seen:
                    seen.add(rule["key"])
                    rules.append(rule)
        if rules:
            rules.sort(key=lambda r: (not r["enabled"], -(r["score"] or 0), r["name"].lower(), r["destination"]))
            out["items"].append({"step": step, "rules": rules})
    return out


def map_rules_by_attack(system_id: str, picks: List[str], client_id: str = None, actor: str = None) -> int:
    """Map the ticked suggestions of ``attack_id_suggestions`` (``"<step_id>|<rule key>"`` each), each
    as a rule mapped by hand from the technique's window: the destination's copy, in the technique's
    history, applied to the system, and unmapped as any other. A pick that isn't a suggestion now
    (mapped since, or not one of this system's) is left out; a disabled rule ticked with Include disabled
    rules is one. Returns how many were mapped."""
    offered = {f"{item['step']['step_id']}|{rule['key']}": (item["step"]["step_id"], rule)
               for item in attack_id_suggestions(system_id, client_id=client_id, include_disabled=True)["items"]
               for rule in item["rules"]}
    mapped = 0
    for pick in dict.fromkeys(picks):
        if pick not in offered:
            continue
        step_id, rule = offered[pick]
        det = add_step_detection(step_id, rule["rule_id"], note=rule["name"], source="siem", client_id=client_id,
                                 siem_id=rule["siem_id"], space=rule["space"], created_by=actor)
        apply_detection(det.id, system_id=system_id, client_id=client_id)
        mapped += 1
    return mapped


def parse_technique_ids(raw: str) -> List[str]:
    """ATT&CK ids typed as free text ("T1003, t1059.001 T1078"): normalised, de-duplicated and
    kept in the order given. Anything that is not a technique id is ignored."""
    out: List[str] = []
    for part in re.split(r"[\s,;]+", raw or ""):
        tid = normalize_technique_id(part)
        if tid and tid not in out:
            out.append(tid)
    return out


def get_step_owner(step_id: str) -> Optional[Dict]:
    """Which baseline a step is in: ``{playbook_id, system_id, client_id}``, where system_id is
    None for a template's step. None if there is no such step."""
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT p.id, p.system_id, p.client_id FROM playbook_steps s "
            "JOIN playbooks p ON p.id = s.playbook_id WHERE s.id = ?",
            [step_id],
        ).fetchone()
    return {"playbook_id": row[0], "system_id": row[1], "client_id": row[2]} if row else None


def _set_step_techniques(conn, step_id: str, technique_ids: List[str]) -> None:
    conn.execute("DELETE FROM step_techniques WHERE step_id = ?", [step_id])
    for tid in technique_ids:
        conn.execute("INSERT INTO step_techniques (step_id, technique_id) VALUES (?, ?)", [step_id, tid])
    conn.execute("UPDATE playbook_steps SET technique_id = ? WHERE id = ?",
                 [technique_ids[0] if technique_ids else "", step_id])


def add_technique(playbook_id: str, *, title: str, tactic: str = "", description: str = "",
                  technique_ids: List[str] = (), actor: str = None, client_id: str = None) -> PlaybookStep:
    """Add a technique at the end of a template, or of a system's own baseline (where it is
    recorded in the technique's history)."""
    with _get_conn() as conn:
        number = conn.execute(
            "SELECT COALESCE(MAX(step_number), 0) + 1 FROM playbook_steps WHERE playbook_id = ?", [playbook_id],
        ).fetchone()[0]
        step_id = conn.execute(
            "INSERT INTO playbook_steps (playbook_id, step_number, title, technique_id, required_rule, description, tactic) "
            "VALUES (?, ?, ?, '', '', ?, ?) RETURNING id",
            [playbook_id, number, title, description, tactic],
        ).fetchone()[0]
        _set_step_techniques(conn, step_id, list(technique_ids))
        _record_technique_event(conn, "technique_added", step_id=step_id, detail=title,
                                actor=actor, client_id=client_id)
    return get_playbook_step(step_id)


def update_technique(step_id: str, *, title: str, tactic: str, description: str,
                     technique_ids: List[str], actor: str = None, client_id: str = None) -> Optional[PlaybookStep]:
    """Edit a technique's title, tactic, description and ATT&CK ids. On a system's own baseline
    the edit is recorded in the technique's history, naming what changed."""
    before = get_playbook_step(step_id)
    if not before:
        return None
    old_ids = [t.technique_id for t in before.techniques] or ([before.technique_id] if before.technique_id else [])
    changed = [label for label, old, new in (
        ("title", before.title, title),
        # "execution" from a Sigma rule and "Execution" from the form are the same tactic
        ("tactic", canonical_tactic(before.tactic) if before.tactic else "", canonical_tactic(tactic) if tactic else ""),
        ("description", before.description, description), ("ATT&CK", old_ids, list(technique_ids)),
    ) if old != new]
    with _get_conn() as conn:
        conn.execute("UPDATE playbook_steps SET title = ?, tactic = ?, description = ? WHERE id = ?",
                     [title, tactic, description, step_id])
        _set_step_techniques(conn, step_id, list(technique_ids))
        if changed:
            _record_technique_event(conn, "technique_edited", step_id=step_id,
                                    detail="Changed " + ", ".join(changed), actor=actor, client_id=client_id)
    return get_playbook_step(step_id)


def get_playbook_step(step_id: str, client_id: str = None) -> Optional[PlaybookStep]:
    """Get a single step with its techniques and detections.
    client_id accepted for API compatibility; steps are scoped via their parent playbook."""
    with _get_conn() as conn:
        r = conn.execute(
            "SELECT id, playbook_id, step_number, title, technique_id, required_rule, description, tactic, "
            "priority, category, source_library, source_rule_id "
            "FROM playbook_steps WHERE id = ?",
            [step_id],
        ).fetchone()
    if not r:
        return None
    step = PlaybookStep(
        id=r[0], playbook_id=r[1], step_number=r[2], title=r[3],
        technique_id=r[4] or "", required_rule=r[5] or "", description=r[6] or "",
        tactic=r[7] or "", **_risk_fields(r[8:10]), **_source_fields(r[10:12]),
    )
    step.techniques = _main_first(_get_step_techniques(step_id), step.technique_id)
    step.detections = _get_step_detections(step_id)
    return step


# ---------------------------------------------------------------------------
# Negative Coverage / Known Blind Spots
# ---------------------------------------------------------------------------

def add_blind_spot(entity_type: str, entity_id: str, reason: str,
                   system_id: str = None, host_id: str = None,
                   created_by: str = "", override_type: str = "gap",
                   client_id: str = None, review_by: Optional[date] = None) -> BlindSpot:
    """Record a known blind spot (negative coverage).
    override_type: 'gap' (amber/known gap) or 'na' (grey/not applicable).
    review_by: when the mark should be looked at again (None = no date)."""
    if override_type not in ("gap", "na"):
        override_type = "gap"
    cols = ["entity_type", "entity_id", "system_id", "host_id", "reason", "created_by", "override_type", "review_by"]
    vals = [entity_type, entity_id, system_id, host_id, reason, created_by, override_type, review_by]
    if client_id:
        cols.append("client_id")
        vals.append(client_id)
    with _get_conn() as conn:
        r = conn.execute(
            f"INSERT INTO blind_spots ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)}) "
            f"RETURNING {_bs_cols()}",
            vals,
        ).fetchone()
        if entity_type == "tactic":
            _record_technique_event(
                conn, "na_added" if override_type == "na" else "gap_added", step_id=entity_id,
                system_id=system_id, reason=reason, detail=_review_note(review_by),
                actor=created_by or None, client_id=client_id,
            )
    return _bs_from_row(r)


def _review_note(review_by: Optional[date]) -> Optional[str]:
    return f"Review by {review_by.isoformat()}" if review_by else None


def update_blind_spot(blind_spot_id: str, reason: str, override_type: str,
                      review_by: Optional[date] = None, actor: str = None,
                      client_id: str = None) -> Optional[BlindSpot]:
    """Edit a known gap / N/A mark in place: its type, reason and review date. The history
    records what it was changed from, so the previous reasoning is never lost."""
    if override_type not in ("gap", "na"):
        override_type = "gap"
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        before = conn.execute(
            f"SELECT {_bs_cols()} FROM blind_spots WHERE id = ?" + frag, [blind_spot_id] + params,
        ).fetchone()
        if not before:
            return None
        old = _bs_from_row(before)
        r = conn.execute(
            "UPDATE blind_spots SET reason = ?, override_type = ?, review_by = ?, "
            "updated_at = now(), updated_by = ? WHERE id = ?" + frag + f" RETURNING {_bs_cols()}",
            [reason, override_type, review_by, actor or "", blind_spot_id] + params,
        ).fetchone()
        new = _bs_from_row(r)
        if old.entity_type == "tactic":
            label = {"gap": "Known gap", "na": "Not applicable"}
            changes = []
            if old.override_type != new.override_type:
                changes.append(f"{label[old.override_type]} → {label[new.override_type]}")
            if old.reason != new.reason:
                changes.append(f"was: {old.reason}")
            if old.review_by != new.review_by:
                changes.append(_review_note(new.review_by) or "Review date cleared")
            if changes:
                _record_technique_event(
                    conn, "na_edited" if new.override_type == "na" else "gap_edited",
                    step_id=old.entity_id, system_id=old.system_id, reason=new.reason,
                    detail="; ".join(changes), actor=actor, client_id=client_id,
                )
    return new


def remove_blind_spot(blind_spot_id: str, client_id: str = None, actor: str = None) -> bool:
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT entity_type, entity_id, system_id, reason, COALESCE(override_type, 'gap') "
            "FROM blind_spots WHERE id = ?" + frag, [blind_spot_id] + params,
        ).fetchone()
        cnt = conn.execute("DELETE FROM blind_spots WHERE id = ?" + frag, [blind_spot_id] + params).rowcount
        if row and cnt and row[0] == "tactic":
            _record_technique_event(
                conn, "na_removed" if row[4] == "na" else "gap_removed", step_id=row[1],
                system_id=row[2], reason=row[3], actor=actor, client_id=client_id,
            )
    return cnt > 0


def get_blind_spots(entity_type: str, entity_id: str, client_id: str = None) -> List[BlindSpot]:
    """Get all blind spots for a given entity (CVE or step)."""
    frag, params = _cf("", client_id)
    with _get_conn() as conn:
        rows = conn.execute(
            f"SELECT {_bs_cols()} FROM blind_spots WHERE entity_type = ? AND entity_id = ?" + frag
            + " ORDER BY created_at",
            [entity_type, entity_id] + params,
        ).fetchall()
    return [_bs_from_row(r) for r in rows]


def get_blind_spots_for_system(system_id: str) -> List[BlindSpot]:
    """Get all blind spots affecting a system (by system_id or by host_id belonging to system)."""
    with _get_conn() as conn:
        rows = conn.execute(
            f"SELECT {_bs_cols()} FROM blind_spots WHERE system_id = ? ORDER BY created_at",
            [system_id],
        ).fetchall()
        host_rows = conn.execute(
            f"SELECT {_bs_cols('bs')} FROM blind_spots bs JOIN hosts h ON h.id = bs.host_id "
            "WHERE h.system_id = ? ORDER BY bs.created_at",
            [system_id],
        ).fetchall()
    all_rows = {r[0]: r for r in rows}
    for r in host_rows:
        all_rows[r[0]] = r
    return [_bs_from_row(r) for r in all_rows.values()]


# ---------------------------------------------------------------------------
# Cross-Tenant Baseline Cloning
# ---------------------------------------------------------------------------

def clone_baseline_cross_tenant(
    source_client_id: str,
    target_client_id: str,
    baseline_id: str,
) -> Dict:
    """Clone a baseline (playbook + steps + techniques + detections) from one
    tenant's database into another.  All rows receive fresh UUIDs so the
    clone is completely independent of the source.

    Returns a dict with the new playbook id and name.
    """
    import uuid
    import duckdb
    from app.services.tenant_manager import resolve_tenant_db_path, is_multi_db_mode
    from app.config import get_settings

    if source_client_id == target_client_id:
        raise ValueError("Source and target clients must be different.")

    settings = get_settings()
    multi_db = is_multi_db_mode()

    if multi_db:
        src_path = resolve_tenant_db_path(source_client_id, settings.data_dir)
        tgt_path = resolve_tenant_db_path(target_client_id, settings.data_dir)
        if not src_path or not tgt_path:
            raise ValueError("Both clients must have tenant databases.")
        src = duckdb.connect(src_path)
        tgt = duckdb.connect(tgt_path)
    else:
        # Single DB — use a single shared connection
        src = _get_conn().__enter__()
        tgt = src

    try:
        result = _clone_baseline_inner(src, tgt, baseline_id, target_client_id)
    finally:
        if multi_db:
            src.close()
            tgt.close()
        else:
            src.__exit__(None, None, None)

    logger.info(
        f"Baseline cloned from client {client_label(source_client_id)} to "
        f"{client_label(target_client_id)} as '{result['name']}' (new id={result['id']})"
    )
    return result


def _clone_baseline_inner(src, tgt, baseline_id: str, target_client_id: str) -> Dict:
    """Core cloning logic shared by both single-DB and multi-DB paths. Only a template can be
    cloned; a system's own copy belongs to that system."""
    pb = src.execute(
        "SELECT name FROM playbooks WHERE id = ? AND system_id IS NULL",
        [baseline_id],
    ).fetchone()
    if not pb:
        raise ValueError("Baseline not found in source tenant.")
    clone_name = f"{pb[0]} (clone)"
    new_pb_id, steps = _copy_playbook(src, tgt, baseline_id, name=clone_name, client_id=target_client_id)
    return {"id": new_pb_id, "name": clone_name, "steps": steps}
