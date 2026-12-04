"""
API routes for the Asset Inventory / CVE Mapping module (Phase 2: Enterprise).

Page routes (HTML):
  GET  /systems                    Systems dashboard
  GET  /systems/{id}               System detail (devices list)
  GET  /hosts/{host_id}            Device detail (packages + CVE matches)
  GET  /cve-overview               Global CVE overview (all KEV, stats, import)
  GET  /cve/{cve_id}               CVE detail with MITRE techniques + detection

API routes (HTMX / JSON):
  POST   /api/inventory/systems              Create system
  PUT    /api/inventory/systems/{id}         Update system
  DELETE /api/inventory/systems/{id}         Delete system
  POST   /api/inventory/systems/{id}/hosts   Create device in system
  DELETE /api/inventory/hosts/{id}           Delete device
  POST   /api/inventory/systems/{id}/nessus-upload  Upload Nessus XML
  POST   /api/inventory/nessus-upload        Upload Nessus XML (with system_id query param)
  POST   /api/inventory/hosts/{id}/software  Add package to device
  DELETE /api/inventory/software/{sw_id}     Delete package

  GET    /api/inventory/hosts/{id}/cve-matches     CVE matches for device (partial)
  GET    /api/inventory/cve-overview-partial        KEV table (HTMX reload)
  GET    /api/inventory/cve-overview-cards          its cards, filtered and sorted, 50 at a time
  POST   /api/inventory/feed/cisa                   Ingest CISA KEV blob (file upload)
  GET    /api/inventory/cve/{cve_id}/detect          Get detection for a CVE
  POST   /api/inventory/cve/{cve_id}/detect          Mark CVE as detected
  DELETE /api/inventory/cve/{cve_id}/detect          Unmark detection
  GET    /api/inventory/inventory-stats-partial      Dashboard stats partial (inventory)
  GET    /api/inventory/cve-stats-partial            Dashboard stats partial (CVE overview)
"""

from __future__ import annotations
import logging
import json
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlencode
from html import escape
from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from app.api.deps import ActiveClient, CurrentUser, RequireUser
from app.inventory_engine import (
    get_system_steps, in_client,
    add_classification, add_cve_technique_override, add_host, add_host_software,
    add_software, add_system,
    add_cve_detection, remove_cve_detection, get_cve_detections,
    apply_detection, remove_applied_detection, remove_detection_for_system,
    delete_classification, delete_host, delete_software, delete_system,
    edit_host, edit_software, edit_system,
    get_all_cve_overview, get_classification_color, get_cve_detail, get_cve_overview_stats,
    get_host, get_host_summaries, get_host_vulnerabilities,
    get_inventory_stats, get_software, get_system, get_system_summaries,
    get_system_vulnerabilities, get_rules_for_cve_techniques, get_all_siem_rules,
    ingest_cisa_feed, list_classifications, list_host_software, list_hosts, list_software,
    list_systems, parse_nessus_xml, remove_cve_technique_override,
    save_mitre_cve_map,
    build_system_report_data, build_cve_report_data, build_baseline_report_data,
    # Baselines
    list_playbooks, get_playbook, get_template, get_baselines_overview, count_system_baselines,
    create_playbook, delete_playbook, update_playbook,
    add_playbook_step, delete_playbook_step,
    apply_baseline, remove_baseline, get_system_baselines, create_system_baseline, link_system_baseline,
    # Techniques (steps)
    add_step_technique, add_step_detection, relink_step_detection, remove_step_detection,
    get_playbook_step, get_step_owner, add_technique, update_technique, parse_technique_ids,
    canonical_tactic,
    normalize_technique_id,
    # Blind Spots
    add_blind_spot, remove_blind_spot, get_blind_spots, update_blind_spot,
    list_cve_detections, _load_applied_detections, _enrich_detections_with_applied,
)
from app.models.inventory import HostCreate, HostUpdate, SoftwareCreate, SoftwareUpdate, SystemCreate, SystemUpdate, MITRE_TACTICS, PlaybookStep
from app.services.database import get_database_service, rule_json_keys

from app.log import client_label, system_label, baseline_label

logger = logging.getLogger(__name__)
router = APIRouter(tags=["inventory"])


def _templates(request: Request):
    return request.app.state.templates


def _render(name: str, request: Request, ctx: dict):
    """The app's render_template (main.py): the active client, the client switcher's list and the
    sidebar's state (its Simulation entry among them), as every other page gets them."""
    return request.app.state.render_template(name, request, ctx)



def _gone_redirect(request: Request, fallback_url: str = "/") -> Response:
    """Return a redirect instead of a hard 404 when a resource is not found
    in the current tenant's DB (e.g. after a client switch).
    Handles both HTMX partial requests and full-page loads."""
    if request.headers.get("HX-Request"):
        return HTMLResponse(content="", headers={"HX-Redirect": fallback_url})
    return RedirectResponse(url=fallback_url, status_code=302)


# ---------------------------------------------------------------------------
# Page routes
# ---------------------------------------------------------------------------

@router.get("/systems", response_class=HTMLResponse)
def page_systems(request: Request, user: CurrentUser, client_id: ActiveClient):
    summaries = get_system_summaries(client_id=client_id)
    systems = [s.system for s in summaries]  # for Nessus modal dropdown
    return _render("pages/inventory/systems.html", request, {
        "active_page": "systems", "summaries": summaries, "systems": systems, "user": user,
        "classifications": list_classifications(client_id=client_id), "clf_colors": _clf_color_map(client_id=client_id),
        # The cards' filters, kept in the address by systems.js (#119): a reload or a link shows the same.
        "sf": {k: request.query_params.get(k, "") for k in ("q", "classification", "risk")},
    })


_STEP_VIEWS = ("cards", "table")
_TACTIC_SORTS = ("attack", "alpha", "off")


def _step_grid_filters(request: Request) -> Dict[str, Any]:
    """The system page's technique filters, read from the query string. Shared by the page (so a
    reload or a shared link restores the same view) and the grid endpoint (so they never drift)."""
    q = request.query_params
    tactic_sort = q.get("tactic_sort", "")
    view = q.get("view", "")
    return {
        "search": q.get("search", ""),
        "tactic": [t for t in q.getlist("tactic") if t],
        # Empty means "not chosen in the URL": the page fills it from the browser's remembered
        # choice before the grid first loads, and the grid endpoint falls back to the default.
        "tactic_sort": tactic_sort if tactic_sort in _TACTIC_SORTS else "",
        "sort_name": q.get("sort_name", "") if q.get("sort_name") in ("asc", "desc") else "",
        "status": q.get("status", ""),
        "mapping": q.get("mapping", ""),
        "baseline_id": q.get("baseline_id", ""),
        "group": [g for g in q.getlist("group") if g in ("baseline", "tactic", "none")],
        "view": view if view in _STEP_VIEWS else "",
        "technique": q.get("technique", ""),
    }


def _system_baseline_or_none(system_id: str, baseline_id: str, client_id: str):
    """One of this system's own baselines (its copy of a template, or one it started), else None.
    A template, or another system's baseline, is never managed through this system."""
    pb = get_playbook(baseline_id, client_id=client_id) if baseline_id else None
    return pb if pb and pb.system_id == system_id else None


def _system_page(request: Request, system, user, client_id: str):
    """The system page, where all of its baselines are managed."""
    from app.inventory_engine import system_wazuh_figures
    from app.services import attack_detection
    from app.services.report_generator import CLASSIFICATION_OPTIONS
    with get_database_service().get_connection() as conn:
        device_platforms = attack_detection.system_platforms(conn, system.id)["from_devices"]
    return _render("pages/inventory/system_detail.html", request, {
        "platform_options": attack_detection.PLATFORMS, "device_platforms": device_platforms,   # Edit system
        "wazuh_destinations": _wazuh_destinations(client_id),
        "hardening": _system_hardening(system.id),
        "wazuh": system_wazuh_figures(system.id, client_id=client_id),   # the strip's Vulnerabilities and Hardening cards
        "active_page": "systems", "system": system, "system_id": system.id,
        "host_summaries": get_host_summaries(system.id, client_id=client_id), "user": user,
        "classifications": list_classifications(client_id=client_id), "clf_colors": _clf_color_map(client_id=client_id),
        "classification_options": CLASSIFICATION_OPTIONS,
        "filters": _step_grid_filters(request),
        # Rollups for the metric strip, and the tactic/baseline lists for the filters; the grid
        # loads over htmx with the filters applied.
        **get_system_steps(system.id, client_id=client_id),
    })


@router.get("/systems/{system_id}", response_class=HTMLResponse)
def page_system_detail(request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient):
    system = get_system(system_id, client_id=client_id)
    if not system:
        return _gone_redirect(request, "/systems")
    return _system_page(request, system, user, client_id)


@router.get("/systems/{system_id}/baselines/{baseline_id}")
def page_system_baseline(system_id: str, baseline_id: str, user: CurrentUser):
    """Old address of a page that no longer exists: a system's baselines are managed on the
    system page. Kept so bookmarks land there, filtered to that baseline."""
    return RedirectResponse(url=f"/systems/{system_id}?baseline_id={quote(baseline_id)}", status_code=301)


@router.get("/hosts/{host_id}", response_class=HTMLResponse)
def page_host_detail(request: Request, host_id: str, user: CurrentUser, client_id: ActiveClient):
    host = get_host(host_id, client_id=client_id)
    if not host:
        return _gone_redirect(request, "/systems")
    system = get_system(host.system_id, client_id=client_id)
    software = list_host_software(host_id, client_id=client_id)
    vulns = get_host_vulnerabilities(host_id, client_id=client_id)
    clf_color = get_classification_color(system.classification, client_id=client_id) if system and system.classification else None
    wazuh_vulns = wazuh_agent = wazuh_alerts = hardening = None
    if host.source == "wazuh":          # Wazuh's own findings, beside the matches made from packages
        from app.services import wazuh_assets
        with get_database_service().get_connection() as conn:
            wazuh_vulns = wazuh_assets.host_vulnerabilities(conn, host_id)
            wazuh_agent = wazuh_assets.host_counts(conn, [host_id]).get(host_id)
            wazuh_alerts = wazuh_assets.host_alerts(conn, host_id)
            hardening = wazuh_assets.host_hardening(conn, host_id)
    return _render("pages/inventory/host_detail.html", request, {
        "active_page": "systems", "host": host, "system": system,
        "software": software, "vulns": vulns, "user": user,
        "clf_color": clf_color, "wazuh_vulns": wazuh_vulns, "wazuh_agent": wazuh_agent, "wazuh_alerts": wazuh_alerts,
        "hardening": hardening,
    })


def _system_hardening(system_id: str) -> list:
    """The system's Hardening section (wazuh_assets.system_hardening); [] when it has no Wazuh devices."""
    from app.services import wazuh_assets
    try:
        with get_database_service().get_connection() as conn:
            return wazuh_assets.system_hardening(conn, system_id)
    except Exception:
        logger.debug("No hardening for system %s", system_label(system_id), exc_info=True)
        return []


@router.get("/api/systems/{system_id}/steps/{step_id}/hardening-checks", response_class=HTMLResponse)
def api_technique_hardening_checks(request: Request, system_id: str, step_id: str, user: CurrentUser,
                                   client_id: ActiveClient, q: str = Query("")):
    """The checks a technique can name (Hardening checks › Add hardening check): those whose Wazuh ATT&CK ids
    include one of the technique's first, then any matching ``q``."""
    from app.services import wazuh_assets
    _system_step_or_404(system_id, step_id, client_id)
    step = get_playbook_step(step_id, client_id=client_id)
    ids = [t.technique_id for t in step.techniques] + ([step.technique_id] if step.technique_id else [])
    with get_database_service().get_connection() as conn:
        found = wazuh_assets.offered_checks(conn, system_id, ids, q)
        named = {(h["policy_id"], h["check_id"]) for h in wazuh_assets.step_hardening(conn, [step_id], system_id).get(step_id, [])}
    return _render("partials/technique_hardening_options.html", request,
                   {**found, "named": named, "query": q, "step_url": f"/api/systems/{system_id}/steps/{step_id}"})


@router.post("/api/systems/{system_id}/steps/{step_id}/hardening", response_class=HTMLResponse)
def api_add_technique_hardening(request: Request, system_id: str, step_id: str, user: RequireUser, client_id: ActiveClient,
                                policy_id: str = Form(...), check_id: str = Form(...), note: str = Form("")):
    """Name a hardening check on this technique on this system, then return its window."""
    from app.inventory_engine import add_technique_hardening
    _system_step_or_404(system_id, step_id, client_id)
    add_technique_hardening(step_id, system_id, policy_id, check_id, note, actor=_actor(user), client_id=client_id)
    return _step_modal_response(request, system_id, step_id, client_id)


@router.delete("/api/systems/{system_id}/steps/{step_id}/hardening/{hardening_id}", response_class=HTMLResponse)
def api_remove_technique_hardening(request: Request, system_id: str, step_id: str, hardening_id: str, user: RequireUser,
                                   client_id: ActiveClient):
    from app.inventory_engine import remove_technique_hardening
    _system_step_or_404(system_id, step_id, client_id)
    remove_technique_hardening(hardening_id, step_id, system_id, actor=_actor(user), client_id=client_id)
    return _step_modal_response(request, system_id, step_id, client_id)


def _wazuh_destinations(client_id: str) -> list:
    """The client's Wazuh destinations, as Wazuh agents… lists them."""
    from app.services.siem_kinds import is_wazuh
    return [{"siem_id": d["id"], "space": d.get("space") or "*", "name": d.get("name") or d.get("label"),
             "color": d.get("color")} for d in (get_database_service().get_client_siems(client_id) or []) if is_wazuh(d)]


def _wazuh_agents_dialog(request: Request, system_id: str, client_id: str, problems=None):
    from app.services import wazuh_assets
    with get_database_service().get_connection() as conn:
        taken = wazuh_assets.system_sources(conn, system_id)
    destinations = [dict(d, taken=(d["siem_id"], d["space"]) in taken, pattern=taken.get((d["siem_id"], d["space"]), ""))
                    for d in _wazuh_destinations(client_id)]
    return _render("partials/system_wazuh_agents_dialog.html", request,
                   {"system_id": system_id, "destinations": destinations, "problems": problems or []})


@router.get("/api/systems/{system_id}/wazuh-agents", response_class=HTMLResponse)
def api_wazuh_agents_dialog(request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient):
    """Wazuh agents…: which of the client's Wazuh destinations supply this system's devices."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    return _wazuh_agents_dialog(request, system_id, client_id)


@router.post("/api/systems/{system_id}/wazuh-agents", response_class=HTMLResponse)
async def api_wazuh_agents_save(request: Request, system_id: str, user: RequireUser, client_id: ActiveClient):
    """Save the setting, read the agents now (devices, vulnerabilities, alerts), then reload the page; a
    read that fails leaves the dialog open saying why, the setting saved."""
    from starlette.concurrency import run_in_threadpool
    from app.services import wazuh_assets
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    form = await request.form()
    allowed = {(d["siem_id"], d["space"]) for d in _wazuh_destinations(client_id)}
    sources = {}
    for value in form.getlist("take"):
        siem_id, _, space = str(value).partition("|")
        if (siem_id, space) in allowed:
            sources[(siem_id, space)] = str(form.get(f"pattern:{siem_id}|{space}") or "").strip()[:200]
    db = get_database_service()
    with db.get_connection() as conn:
        wazuh_assets.save_system_sources(conn, system_id, sources)
    problems = await run_in_threadpool(wazuh_assets.refresh_system, db, client_id, system_id)
    logger.info("Wazuh agents of system %s set to %d destination(s) by %s", system_label(system_id, client_id),
                len(sources), user.username)
    if problems:
        return _wazuh_agents_dialog(request, system_id, client_id, problems)
    return _system_page_reload()


@router.get("/cve-overview", response_class=HTMLResponse)
def page_cve_overview(request: Request, user: CurrentUser, client_id: ActiveClient):
    cves = get_all_cve_overview(client_id=client_id)
    stats = get_cve_overview_stats(cves=cves, client_id=client_id)
    return _render("pages/inventory/cve_overview.html", request, {
        "active_page": "cve_overview", "cves": cves,
        "matched_count": stats.matched_count,
        "stats": stats, "user": user,
    })


@router.get("/cve/{cve_id}", response_class=HTMLResponse)
def page_cve_detail(request: Request, cve_id: str, user: CurrentUser, client_id: ActiveClient):
    from app.inventory_engine import get_cve_techniques
    from app.services.report_generator import CLASSIFICATION_OPTIONS
    cve = get_cve_detail(cve_id, client_id=client_id)
    if not cve:
        return _gone_redirect(request, "/cve-overview")
    technique_rules = get_rules_for_cve_techniques(cve_id, client_id=client_id)
    techniques = get_cve_techniques(cve_id, client_id=client_id)
    # Group affected hosts by system for the template
    systems_map: dict = {}
    for h in cve.affected_hosts:
        if h.system_id not in systems_map:
            systems_map[h.system_id] = {"system_id": h.system_id, "system_name": h.system_name, "hosts": []}
        systems_map[h.system_id]["hosts"].append(h)
    grouped_systems = sorted(systems_map.values(), key=lambda s: s["system_name"])
    # Get all systems for "apply to system" dropdown
    all_systems = list_systems(client_id=client_id)
    cve_blind_spots = get_blind_spots("cve", cve_id, client_id=client_id)
    return _render("pages/inventory/cve_detail.html", request, {
        "active_page": "cve_overview", "cve": cve, "user": user,
        "cve_id": cve.cve_id,
        "techniques": techniques,
        "detections": cve.detections,
        "technique_rules": technique_rules,
        "all_siem_rules": get_all_siem_rules(client_id=client_id),
        "grouped_systems": grouped_systems,
        "all_systems": all_systems,
        "classification_options": CLASSIFICATION_OPTIONS,
        "blind_spots": cve_blind_spots,
    })


# ---------------------------------------------------------------------------
# CVE MITRE Technique Override API
# ---------------------------------------------------------------------------

@router.post("/api/inventory/cve/{cve_id}/techniques", response_class=HTMLResponse)
async def api_add_cve_technique(request: Request, cve_id: str, user: RequireUser, client_id: ActiveClient):
    """Add a manual MITRE technique override for a CVE. Re-renders the MITRE section."""
    from app.inventory_engine import get_cve_techniques
    form = await request.form()
    technique_id = (form.get("technique_id") or "").strip().upper()
    if not technique_id:
        raise HTTPException(status_code=422, detail="technique_id is required")
    add_cve_technique_override(cve_id, technique_id, client_id=client_id)
    cve = get_cve_detail(cve_id, client_id=client_id)
    technique_rules = get_rules_for_cve_techniques(cve_id, client_id=client_id)
    techniques = get_cve_techniques(cve_id, client_id=client_id)
    return _render("partials/cve_mitre_section.html", request, {
        "cve": cve, "cve_id": cve_id,
        "techniques": techniques,
        "technique_rules": technique_rules, "user": user,
    })


@router.delete("/api/inventory/cve/{cve_id}/techniques/{technique_id}", response_class=HTMLResponse)
async def api_remove_cve_technique(request: Request, cve_id: str, technique_id: str, user: RequireUser, client_id: ActiveClient):
    """Remove a manual MITRE technique override for a CVE. Re-renders the MITRE section."""
    from app.inventory_engine import get_cve_techniques
    remove_cve_technique_override(cve_id, technique_id, client_id=client_id)
    cve = get_cve_detail(cve_id, client_id=client_id)
    technique_rules = get_rules_for_cve_techniques(cve_id, client_id=client_id)
    techniques = get_cve_techniques(cve_id, client_id=client_id)
    return _render("partials/cve_mitre_section.html", request, {
        "cve": cve, "cve_id": cve_id,
        "techniques": techniques,
        "technique_rules": technique_rules, "user": user,
    })


# ---------------------------------------------------------------------------
# Classification API
# ---------------------------------------------------------------------------

def _clf_color_map(client_id: str = None) -> dict:
    """Return {name: color} dict for all classifications."""
    return {c.name: c.color for c in list_classifications(client_id=client_id)}


@router.get("/api/inventory/classifications", response_class=HTMLResponse)
def api_list_classifications(request: Request, user: CurrentUser, client_id: ActiveClient):
    return _render("partials/classification_list.html", request, {
        "classifications": list_classifications(client_id=client_id), "user": user,
    })


@router.post("/api/inventory/classifications", response_class=HTMLResponse)
async def api_add_classification(request: Request, user: RequireUser, client_id: ActiveClient):
    form = await request.form()
    name = (form.get("name") or "").strip()
    color = (form.get("color") or "#6b7280").strip()
    if not name:
        raise HTTPException(status_code=422, detail="Name is required")
    try:
        add_classification(name, color, client_id=client_id)
    except Exception:
        raise HTTPException(status_code=409, detail="Classification already exists")
    return _render("partials/classification_list.html", request, {
        "classifications": list_classifications(client_id=client_id), "user": user,
    })


@router.delete("/api/inventory/classifications/{cls_id}", response_class=HTMLResponse)
def api_delete_classification(request: Request, cls_id: str, user: RequireUser, client_id: ActiveClient):
    ok = delete_classification(cls_id, client_id=client_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Classification not found")
    return _render("partials/classification_list.html", request, {
        "classifications": list_classifications(client_id=client_id), "user": user,
    })


# ---------------------------------------------------------------------------
# System API
# ---------------------------------------------------------------------------

@router.post("/api/inventory/systems", response_class=HTMLResponse)
async def api_create_system(request: Request, user: RequireUser, client_id: ActiveClient):
    form = await request.form()
    data = SystemCreate(
        name=(form.get("name") or "").strip(),
        description=form.get("description") or None,
        classification=form.get("classification") or None,
    )
    if not data.name:
        raise HTTPException(status_code=422, detail="Name is required")
    system = add_system(data, client_id=client_id)
    summaries = get_system_summaries(client_id=client_id)
    systems = [s.system for s in summaries]
    return _render("partials/system_cards.html", request, {
        "summaries": summaries, "systems": systems, "user": user,
        "clf_colors": _clf_color_map(client_id=client_id),
        "toast": f"System '{system.name}' created.",
    })


@router.put("/api/inventory/systems/{system_id}", response_class=HTMLResponse)
async def api_update_system(request: Request, system_id: str, user: RequireUser, client_id: ActiveClient):
    from app.services.attack_detection import PLATFORMS
    form = await request.form()
    chosen = set(form.getlist("platforms"))
    data = SystemUpdate(
        name=form.get("name") or None,
        description=form.get("description") or None,
        classification=form.get("classification") or None,
        # A multiple select sends nothing when none is ticked: platforms_shown says the form had it.
        platforms=[p for p in PLATFORMS if p in chosen] if form.get("platforms_shown") else None,
    )
    system = edit_system(system_id, data, client_id=client_id)
    if not system:
        raise HTTPException(status_code=404, detail="System not found")
    summaries = get_system_summaries(client_id=client_id)
    systems = [s.system for s in summaries]
    return _render("partials/system_cards.html", request, {
        "summaries": summaries, "systems": systems, "user": user,
        "clf_colors": _clf_color_map(client_id=client_id),
    })


@router.delete("/api/inventory/systems/{system_id}", response_class=HTMLResponse)
def api_delete_system(request: Request, system_id: str, user: RequireUser, client_id: ActiveClient):
    ok = delete_system(system_id, client_id=client_id)
    if not ok:
        raise HTTPException(status_code=404, detail="System not found")
    summaries = get_system_summaries(client_id=client_id)
    systems = [s.system for s in summaries]
    return _render("partials/system_cards.html", request, {
        "summaries": summaries, "systems": systems, "user": user,
        "clf_colors": _clf_color_map(client_id=client_id),
        "toast": "System deleted.",
    })


# ---------------------------------------------------------------------------
# Device API
# ---------------------------------------------------------------------------

@router.post("/api/inventory/systems/{system_id}/hosts", response_class=HTMLResponse)
async def api_create_host(request: Request, system_id: str, user: RequireUser, client_id: ActiveClient):
    if not get_system(system_id, client_id=client_id):
        raise HTTPException(status_code=404, detail="System not found")
    form = await request.form()
    data = HostCreate(
        name=(form.get("name") or "").strip(),
        ip_address=form.get("ip_address") or None,
        os=form.get("os") or None,
        hardware_vendor=form.get("hardware_vendor") or None,
        model=form.get("model") or None,
        source="manual",
    )
    if not data.name:
        raise HTTPException(status_code=422, detail="Device name is required")
    add_host(system_id, data, client_id=client_id)
    host_summaries = get_host_summaries(system_id, client_id=client_id)
    sys = get_system(system_id, client_id=client_id)
    return _render("partials/host_list.html", request, {
        "system_id": system_id, "host_summaries": host_summaries, "user": user,
        "sys_classification": sys.classification if sys else None,
        "sys_clf_color": get_classification_color(sys.classification, client_id=client_id) if sys and sys.classification else None,
    })


@router.put("/api/inventory/hosts/{host_id}", response_class=HTMLResponse)
async def api_update_host(request: Request, host_id: str, user: RequireUser, client_id: ActiveClient):
    """Edit device name, IP, OS etc.  Returns the device detail header partial."""
    form = await request.form()
    data = HostUpdate(
        name=(form.get("name") or "").strip() or None,
        ip_address=form.get("ip_address") or None,
        os=form.get("os") or None,
        hardware_vendor=form.get("hardware_vendor") or None,
        model=form.get("model") or None,
    )
    host = edit_host(host_id, data, client_id=client_id)
    if not host:
        raise HTTPException(status_code=404, detail="Device not found")
    system = get_system(host.system_id, client_id=client_id)
    software = list_host_software(host_id, client_id=client_id)
    vulns = get_host_vulnerabilities(host_id, client_id=client_id)
    clf_color = get_classification_color(system.classification, client_id=client_id) if system and system.classification else None
    return _render("partials/host_header.html", request, {
        "host": host, "system": system, "software": software, "vulns": vulns, "user": user,
        "clf_color": clf_color,
    })


@router.delete("/api/inventory/hosts/{host_id}", response_class=HTMLResponse)
def api_delete_host(
    request: Request, host_id: str, user: RequireUser, client_id: ActiveClient,
    system_id: str = Query(...),
):
    ok = delete_host(host_id, client_id=client_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found")
    host_summaries = get_host_summaries(system_id, client_id=client_id)
    sys = get_system(system_id, client_id=client_id)
    return _render("partials/host_list.html", request, {
        "system_id": system_id, "host_summaries": host_summaries, "user": user,
        "sys_classification": sys.classification if sys else None,
        "sys_clf_color": get_classification_color(sys.classification, client_id=client_id) if sys and sys.classification else None,
    })


# ---------------------------------------------------------------------------
# Nessus Upload (per-system endpoint)
# ---------------------------------------------------------------------------

@router.post("/api/inventory/systems/{system_id}/nessus-upload", response_class=HTMLResponse)
async def api_nessus_upload_by_system(
    request: Request, system_id: str, user: RequireUser, client_id: ActiveClient,
    file: UploadFile = File(...),
):
    if not get_system(system_id, client_id=client_id):
        raise HTTPException(status_code=404, detail="System not found")
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    filename = file.filename or ""
    if not (filename.endswith(".nessus") or filename.endswith(".xml")):
        raise HTTPException(status_code=422, detail="File must be .nessus or .xml")
    try:
        hosts_created, records_inserted, warnings = parse_nessus_xml(content, system_id, client_id=client_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    host_summaries = get_host_summaries(system_id, client_id=client_id)
    sys_obj = get_system(system_id, client_id=client_id)
    return _render("partials/host_list.html", request, {
        "system_id": system_id, "host_summaries": host_summaries, "user": user,
        "nessus_hosts": hosts_created, "nessus_records": records_inserted,
        "nessus_warnings": warnings,
        "sys_classification": sys_obj.classification if sys_obj else None,
        "sys_clf_color": get_classification_color(sys_obj.classification, client_id=client_id) if sys_obj and sys_obj.classification else None,
    })


@router.post("/api/inventory/nessus-upload", response_class=HTMLResponse)
async def api_nessus_upload_global(
    request: Request, user: RequireUser, client_id: ActiveClient,
    file: UploadFile = File(...),
    system_id: str = Form(...),
    new_env_name: Optional[str] = Form(None),
):
    """Global Nessus upload: user selects the system from the modal.
    Passing system_id='__new__' creates a new system using new_env_name."""
    if system_id == "__new__":
        env_name = (new_env_name or "").strip()
        if not env_name:
            raise HTTPException(status_code=422, detail="System name is required when creating a new one")
        new_sys = add_system(SystemCreate(name=env_name), client_id=client_id)
        system = new_sys
    else:
        system = get_system(system_id, client_id=client_id)
        if not system:
            raise HTTPException(status_code=404, detail="System not found")
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    filename = file.filename or ""
    if not (filename.endswith(".nessus") or filename.endswith(".xml")):
        raise HTTPException(status_code=422, detail="File must be .nessus or .xml")
    try:
        hosts_created, records_inserted, warnings = parse_nessus_xml(content, system.id, client_id=client_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    summaries = get_system_summaries(client_id=client_id)
    systems = [s.system for s in summaries]
    return _render("partials/system_cards.html", request, {
        "summaries": summaries, "systems": systems, "user": user,
        "clf_colors": _clf_color_map(client_id=client_id),
        "toast": (f"Nessus import complete: {hosts_created} device(s), "
                  f"{records_inserted} package record(s) added to {system.name}."),
    })


# ---------------------------------------------------------------------------
# Device Packages API
# ---------------------------------------------------------------------------

@router.post("/api/inventory/hosts/{host_id}/software", response_class=HTMLResponse)
async def api_add_host_software(request: Request, host_id: str, user: RequireUser, client_id: ActiveClient):
    host = get_host(host_id, client_id=client_id)
    if not host:
        raise HTTPException(status_code=404, detail="Device not found")
    form = await request.form()
    data = SoftwareCreate(
        name=(form.get("name") or "").strip(),
        version=form.get("version") or None,
        vendor=form.get("vendor") or None,
        cpe=form.get("cpe") or None,
        source="manual",
    )
    if not data.name:
        raise HTTPException(status_code=422, detail="Package name is required")
    add_host_software(host_id, host.system_id, data, client_id=client_id)
    software = list_host_software(host_id, client_id=client_id)
    vulns = get_host_vulnerabilities(host_id, client_id=client_id)
    return _render("partials/host_software.html", request, {
        "host": host, "software": software, "vulns": vulns, "user": user,
    })


@router.put("/api/inventory/software/{software_id}", response_class=HTMLResponse)
async def api_update_software(
    request: Request, software_id: str, user: RequireUser, client_id: ActiveClient,
    host_id: str = Query(None),
):
    """Edit a software record (name, version, vendor, CPE)."""
    form = await request.form()
    data = SoftwareUpdate(
        name=(form.get("name") or "").strip() or None,
        version=form.get("version") or None,
        vendor=form.get("vendor") or None,
        cpe=form.get("cpe") or None,
    )
    sw = edit_software(software_id, data, client_id=client_id)
    if not sw:
        raise HTTPException(status_code=404, detail="Software not found")
    h_id = host_id or sw.host_id
    if h_id:
        host = get_host(h_id, client_id=client_id)
        software = list_host_software(h_id, client_id=client_id)
        vulns = get_host_vulnerabilities(h_id, client_id=client_id)
        return _render("partials/host_software.html", request, {
            "host": host, "software": software, "vulns": vulns, "user": user,
        })
    return _render("partials/host_software.html", request, {"software": [], "user": user})


@router.delete("/api/inventory/software/{software_id}", response_class=HTMLResponse)
def api_delete_software(
    request: Request, software_id: str, user: RequireUser, client_id: ActiveClient,
    host_id: str = Query(None), system_id: str = Query(None),
):
    delete_software(software_id, client_id=client_id)
    if host_id:
        host = get_host(host_id, client_id=client_id)
        software = list_host_software(host_id, client_id=client_id)
        vulns = get_host_vulnerabilities(host_id, client_id=client_id)
        return _render("partials/host_software.html", request, {
            "host": host, "software": software, "vulns": vulns, "user": user,
        })
    software = list_software(system_id, client_id=client_id) if system_id else []
    vulns = get_system_vulnerabilities(system_id, client_id=client_id) if system_id else []
    return _render("partials/software_list.html", request, {
        "system_id": system_id, "software": software, "vulns": vulns, "user": user,
    })


# ---------------------------------------------------------------------------
# CVE Partials
# ---------------------------------------------------------------------------

@router.get("/api/inventory/hosts/{host_id}/cve-matches", response_class=HTMLResponse)
def api_host_cve_matches(request: Request, host_id: str, user: CurrentUser, client_id: ActiveClient):
    host = get_host(host_id, client_id=client_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    vulns = get_host_vulnerabilities(host_id, client_id=client_id)
    return _render("partials/host_cve_matches.html", request, {
        "host": host, "vulns": vulns, "user": user,
    })


# ── CVE Overview's list: filtered and sorted here, 50 cards at a time ──
CVE_PAGE = 50
_CVE_SORTS = ("cve_id", "name", "vendor", "date_added", "due_date", "matched")


def _cve_number(cve) -> tuple:
    """CVE-2024-12345 as (2024, 12345), so 12345 sorts after 9999."""
    parts = (cve.cve_id or "").split("-")
    try:
        return int(parts[1]), int(parts[2])
    except (IndexError, ValueError):
        return 0, 0


_CVE_SORT_KEYS = {
    "cve_id": _cve_number,
    "name": lambda c: (c.vulnerability_name or "").lower(),
    "vendor": lambda c: ((c.vendor_project or "").lower(), (c.product or "").lower()),
    "date_added": lambda c: c.date_added or "",
    "due_date": lambda c: c.due_date or "",
    "matched": lambda c: (bool(c.affected_hosts), _cve_number(c)),
}


def _cve_coverage(cve) -> str:
    """A CVE's card colour and Coverage: unaffected or available (rules, but no device has it), and on
    your devices detected (every affected device covered), partial or nocover."""
    if not cve.affected_hosts:
        return "available" if cve.detections else "unaffected"
    if not cve.detections:
        return "nocover"
    covered = sum(1 for h in cve.affected_hosts if h.coverage_status == "amber")
    return "detected" if covered >= len(cve.affected_hosts) else "partial" if covered else "nocover"


def cve_overview_view(cves, params) -> dict:
    """The cards the filter bar asks for (``params``: search, matched, system and coverage, each
    repeated, "none" for none ticked, sort, dir, offset), 50 from ``offset``, with how many match and
    the address of the next 50. Partly covered CVEs count as Has rules."""
    from app.services.search_query import SearchQuery
    q = SearchQuery(params.get("search"))
    systems, coverage = set(params.getlist("system")), set(params.getlist("coverage"))
    sort = params.get("sort") if params.get("sort") in _CVE_SORTS else "cve_id"
    try:
        offset = max(0, int(params.get("offset") or 0))
    except ValueError:
        offset = 0
    rows = []
    for c in cves:
        status = _cve_coverage(c)
        system_ids = list(dict.fromkeys(h.system_id for h in c.affected_hosts))
        if params.get("matched") == "matched" and not c.affected_hosts:
            continue
        if systems and not systems & set(system_ids):
            continue
        if coverage and ("detected" if status == "partial" else status) not in coverage:
            continue
        if not q.matches(c.cve_id, c.vulnerability_name, c.short_description, c.vendor_project, c.product):
            continue
        rows.append({"cve": c, "status": status, "system_ids": system_ids})
    rows.sort(key=lambda r: _CVE_SORT_KEYS[sort](r["cve"]), reverse=params.get("dir") != "asc")
    nxt = offset + CVE_PAGE
    query = [(k, v) for k, v in params.multi_items() if k != "offset"] + [("offset", nxt)]
    return {"rows": rows[offset:nxt], "shown": len(rows), "offset": offset,
            "next_url": f"/api/inventory/cve-overview-cards?{urlencode(query)}" if nxt < len(rows) else ""}


def _cve_table(request: Request, user, client_id: str, toast: Optional[str] = None) -> HTMLResponse:
    """CVE Overview's filter bar and first 50 cards, newest CVE first, or as the page's address asks
    (its filters kept there by cve_overview.js, #119); after an upload, every CVE."""
    from app.inventory_engine import list_systems
    from starlette.datastructures import QueryParams
    cves = get_all_cve_overview(client_id=client_id)
    params = request.query_params if request.method == "GET" else QueryParams("")
    sort = params.get("sort") if params.get("sort") in _CVE_SORTS else "cve_id"
    ctx = {"cves": cves, "matched_count": sum(1 for c in cves if c.affected_hosts), "user": user,
           "systems": list_systems(client_id=client_id), "view": cve_overview_view(cves, params),
           "cf": {"search": params.get("search", ""), "matched": params.get("matched", ""),
                  "system": params.getlist("system"), "coverage": params.getlist("coverage"),
                  "sort": f"{sort}:{'asc' if params.get('dir') == 'asc' else 'desc'}"}}
    if toast:
        ctx["toast"] = toast
    return _render("partials/cve_overview_table.html", request, ctx)


@router.get("/api/inventory/cve-overview-partial", response_class=HTMLResponse)
def api_cve_overview_partial(request: Request, user: CurrentUser, client_id: ActiveClient):
    return _cve_table(request, user, client_id)


@router.get("/api/inventory/cve-overview-cards", response_class=HTMLResponse)
def api_cve_overview_cards(request: Request, user: CurrentUser, client_id: ActiveClient):
    """CVE Overview's cards for its filter bar (cve_overview.js), or the next 50 as the list's end
    scrolls into view."""
    view = cve_overview_view(get_all_cve_overview(client_id=client_id), request.query_params)
    return _render("partials/cve_overview_cards.html", request, {"view": view, "user": user, "oob": not view["offset"]})


# ---------------------------------------------------------------------------
# CVE Detection (add / remove detection entries)
# ---------------------------------------------------------------------------

@router.post("/api/inventory/cve/{cve_id}/detect", response_class=HTMLResponse)
async def api_add_detection(request: Request, cve_id: str, user: RequireUser, client_id: ActiveClient):
    """Add a new detection entry for a CVE."""
    form = await request.form()
    rule_ref = (form.get("rule_ref") or "").strip() or None
    note = (form.get("note") or "").strip() or None
    source = (form.get("source") or "manual").strip()
    if not rule_ref and not note:
        raise HTTPException(status_code=422, detail="rule_ref or note is required")
    add_cve_detection(cve_id, rule_ref=rule_ref, note=note, source=source, client_id=client_id)
    detections = get_cve_detections(cve_id, client_id=client_id)
    technique_rules = get_rules_for_cve_techniques(cve_id, client_id=client_id)
    return _render("partials/cve_detection_badge.html", request, {
        "cve_id": cve_id.upper(),
        "detections": detections,
        "technique_rules": technique_rules,
        "all_siem_rules": get_all_siem_rules(client_id=client_id),
        "user": user,
    })


@router.delete("/api/inventory/cve/{cve_id}/detect/{detection_id}", response_class=HTMLResponse)
async def api_remove_detection(request: Request, cve_id: str, detection_id: str, user: RequireUser, client_id: ActiveClient):
    """Remove a single detection entry by its ID."""
    remove_cve_detection(detection_id, client_id=client_id)
    detections = get_cve_detections(cve_id, client_id=client_id)
    technique_rules = get_rules_for_cve_techniques(cve_id, client_id=client_id)
    return _render("partials/cve_detection_badge.html", request, {
        "cve_id": cve_id.upper(),
        "detections": detections,
        "technique_rules": technique_rules,
        "all_siem_rules": get_all_siem_rules(client_id=client_id),
        "user": user,
    })


# ---------------------------------------------------------------------------
# CVE Detection Application (Tier 3: apply / unapply to systems or hosts)
# ---------------------------------------------------------------------------

@router.post("/api/inventory/cve/{cve_id}/detect/{detection_id}/apply", response_class=HTMLResponse)
async def api_apply_detection(request: Request, cve_id: str, detection_id: str, user: RequireUser, client_id: ActiveClient):
    """Apply a detection rule to a system or host. Re-renders the affected hosts section."""
    form = await request.form()
    system_id = (form.get("system_id") or "").strip() or None
    host_id = (form.get("host_id") or "").strip() or None
    if not system_id and not host_id:
        raise HTTPException(status_code=422, detail="system_id or host_id is required")
    apply_detection(detection_id, system_id=system_id, host_id=host_id, client_id=client_id)
    return _render_cve_affected_section(request, cve_id, user, client_id=client_id)


@router.delete("/api/inventory/applied-detection/{applied_id}", response_class=HTMLResponse)
async def api_remove_applied_detection(request: Request, applied_id: str, user: RequireUser, client_id: ActiveClient,
                                       cve_id: str = Query(...)):
    """Remove an applied detection. Re-renders the affected hosts section."""
    remove_applied_detection(applied_id, client_id=client_id)
    return _render_cve_affected_section(request, cve_id, user, client_id=client_id)


@router.delete("/api/inventory/cve/{cve_id}/detect/{detection_id}/apply-system/{system_id}", response_class=HTMLResponse)
async def api_remove_detection_for_system(request: Request, cve_id: str, detection_id: str, system_id: str, user: RequireUser, client_id: ActiveClient):
    """Remove an applied detection from all hosts in a system."""
    remove_detection_for_system(detection_id, system_id, client_id=client_id)
    return _render_cve_affected_section(request, cve_id, user, client_id=client_id)


def _render_cve_affected_section(request: Request, cve_id: str, user, client_id: str = None):
    """Helper: re-render the affected devices section for a CVE."""
    cve = get_cve_detail(cve_id, client_id=client_id)
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found")
    systems_map: dict = {}
    for h in cve.affected_hosts:
        if h.system_id not in systems_map:
            systems_map[h.system_id] = {"system_id": h.system_id, "system_name": h.system_name, "hosts": []}
        systems_map[h.system_id]["hosts"].append(h)
    grouped_systems = sorted(systems_map.values(), key=lambda s: s["system_name"])
    return _render("partials/cve_affected_hosts.html", request, {
        "cve": cve, "cve_id": cve.cve_id,
        "detections": cve.detections,
        "grouped_systems": grouped_systems,
        "user": user,
    })


# ---------------------------------------------------------------------------
# Dashboard Stats Partials
# ---------------------------------------------------------------------------

@router.get("/api/inventory/inventory-stats-partial", response_class=HTMLResponse)
def api_inventory_stats(request: Request, user: CurrentUser, client_id: ActiveClient):
    stats = get_inventory_stats(client_id=client_id)
    return _render("partials/inventory_metrics.html", request, {
        "stats": stats, "user": user,
    })


@router.get("/api/inventory/cve-stats-partial", response_class=HTMLResponse)
def api_cve_stats(request: Request, user: CurrentUser, client_id: ActiveClient):
    stats = get_cve_overview_stats(client_id=client_id)
    return _render("partials/cve_metrics.html", request, {
        "stats": stats, "user": user,
    })


# ---------------------------------------------------------------------------
# CISA KEV Feed Ingest
# ---------------------------------------------------------------------------

@router.delete("/api/inventory/feed/cisa", response_class=HTMLResponse)
async def api_reset_kev_override(request: Request, user: RequireUser, client_id: ActiveClient):
    """Delete the KEV override file so the system/dockerfile KEV is used instead."""
    from app.config import get_settings
    import os
    settings = get_settings()
    path = settings.cisa_kev_override_path
    removed = False
    if path and os.path.exists(path):
        os.remove(path)
        removed = True
    return _cve_table(request, user, client_id,
                      "KEV override removed — using system catalogue." if removed else "No override file found.")

@router.post("/api/inventory/feed/cisa", response_class=HTMLResponse)
async def api_ingest_cisa(
    request: Request, user: RequireUser, client_id: ActiveClient,
    file: Optional[UploadFile] = File(None),
):
    if file:
        raw = await file.read()
    else:
        raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="No data received")
    try:
        count = ingest_cisa_feed(raw)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return _cve_table(request, user, client_id, f"CISA KEV feed ingested: {count} vulnerabilities loaded.")


# ---------------------------------------------------------------------------
# MITRE CVE Mapping Upload (airgap-safe: file stored locally)
# ---------------------------------------------------------------------------

@router.post("/api/inventory/feed/mitre-mapping", response_class=HTMLResponse)
async def api_upload_mitre_mapping(
    request: Request, user: RequireUser, client_id: ActiveClient,
    file: Optional[UploadFile] = File(None),
):
    """Upload a CVE→ATT&CK mapping JSON file (airgap-safe offline update).
    Accepted formats:
      {\"CVE-xxxx-yyyy\": [\"T1190\", ...], ...}   — CVE-keyed
      {\"T1190\": [\"CVE-xxxx-yyyy\", ...], ...}   — technique-keyed (auto-inverted)
    """
    if file:
        raw = await file.read()
    else:
        raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="No data received")
    try:
        count = save_mitre_cve_map(raw)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return HTMLResponse(
        f"<div class='alert alert-success mt-sm' data-reload-after='1500'>"
        f"Mapping updated: {count} entries saved. Reloading page to apply…</div>"
    )


# ---------------------------------------------------------------------------
# Baselines — Page + API routes
# ---------------------------------------------------------------------------


@router.get("/baselines", response_class=HTMLResponse)
def page_baselines(request: Request, user: CurrentUser, client_id: ActiveClient):
    """The templates, shown the way a system's page shows its baselines: every template's
    techniques in one grid, with the same search, filters, grouping and technique window --
    without coverage, which a template only has once applied to a system."""
    from app.inventory_engine import get_template_steps
    return _render("pages/inventory/baselines.html", request, {
        "active_page": "baselines", "user": user, "filters": _step_grid_filters(request),
        "system_baselines": count_system_baselines(client_id=client_id),
        **get_template_steps(client_id=client_id),
    })


@router.get("/baselines/{baseline_id}")
def page_baseline_detail(baseline_id: str, user: CurrentUser):
    """Old address of a template's page: templates are on the Baselines page. Kept so bookmarks
    land there, filtered to that template. Temporary (307), like the MITRE pages' old addresses,
    so a browser never caches where it goes."""
    return RedirectResponse(url=f"/baselines?baseline_id={quote(baseline_id)}&group=baseline", status_code=307)


@router.get("/api/baselines/steps", response_class=HTMLResponse)
def api_template_steps_grid(request: Request, user: CurrentUser, client_id: ActiveClient):
    """The templates' filtered, sorted and optionally grouped technique grid (or table). Grouped
    by baseline, a template with no techniques yet still shows, so it can be managed."""
    from app.inventory_engine import get_template_steps, group_system_steps
    f = _step_grid_filters(request)
    tactic_sort = f["tactic_sort"] or "attack"
    data = get_template_steps(client_id=client_id, search=f["search"], tactic=f["tactic"],
                              baseline_id=f["baseline_id"], tactic_sort=tactic_sort, sort_name=f["sort_name"])
    groups = group_system_steps(data["steps"], f["group"], tactic_sort)
    narrowed = f["search"] or f["tactic"]
    if "baseline" in f["group"] and not narrowed:
        shown = {g["key"] for g in groups}
        groups += [{"key": b["id"], "kind": "baseline", "label": b["name"], "steps": [], "groups": [], "total": 0}
                   for b in data["baselines"]
                   if b["id"] not in shown and (not f["baseline_id"] or b["id"] == f["baseline_id"])]
        groups.sort(key=lambda g: (g["label"] or "").lower())
    return _render("partials/system_steps_grid.html", request, {
        **data, "template": True, "groups": groups, "view": f["view"] or "cards",
        "tactic_sort": tactic_sort, "sort_name": f["sort_name"],
    })


@router.get("/api/baselines/steps-metrics", response_class=HTMLResponse)
def api_template_steps_metrics(request: Request, user: CurrentUser, client_id: ActiveClient):
    """The Baselines page's metric strip: whole-set totals, never the filtered grid's."""
    from app.inventory_engine import get_template_steps
    return _render("partials/template_steps_metrics.html", request, {
        **get_template_steps(client_id=client_id), "system_baselines": count_system_baselines(client_id=client_id),
    })


@router.get("/api/baselines/{baseline_id}/manage", response_class=HTMLResponse)
def api_template_manage(request: Request, baseline_id: str, user: CurrentUser, client_id: ActiveClient,
                        show: str = Query("edit")):
    """One of a template's dialogs, from its ⋮ on the Baselines page: ``show`` ``edit`` (its name
    and description), ``apply`` (to a system), ``import`` (techniques into it) or ``export``."""
    pb = get_template(baseline_id, client_id=client_id)
    if not pb:
        raise HTTPException(status_code=404, detail="Baseline not found")
    # Applying changes a system, so it is offered only to those who may edit systems.
    can_apply = user is None or user.can_write("coverage")
    show = show if show in ("edit", "apply", "import", "export") else "edit"
    return _render("partials/template_manage_dialog.html", request, {
        "baseline": pb, "show": show, "can_apply": can_apply,
        "systems": list_systems(client_id=client_id) if can_apply and show == "apply" else [],
    })


@router.post("/api/baselines", response_class=HTMLResponse)
def api_create_baseline(
    request: Request, user: RequireUser, client_id: ActiveClient,
    name: str = Form(...), description: str = Form(""),
):
    """A new, empty template: the Baselines page reloads showing it, ready for its techniques."""
    pb = create_playbook(name, description, client_id=client_id)
    resp = HTMLResponse("")
    resp.headers["HX-Redirect"] = f"/baselines?baseline_id={quote(pb.id)}&group=baseline"
    return resp


@router.post("/api/baselines/from-mitre/{kind}/{object_id}", response_class=HTMLResponse)
def api_create_baseline_from_mitre(
    request: Request, kind: str, object_id: str, user: RequireUser, client_id: ActiveClient,
    baseline_name: str = Form(""), description: str = Form(""), src: str = Form("enterprise"),
):
    """A new template with one technique per technique the ATT&CK group, software or campaign
    uses, each described by ATT&CK's procedure text for it. The Baselines page opens on it."""
    from app.inventory_engine import generate_baseline_from_actor
    from app.services import mitre_catalog as catalog

    spec = catalog.KINDS.get(kind)
    if kind not in catalog.BASELINE_KINDS or not spec:
        raise HTTPException(status_code=404, detail="A baseline can be made from a group, software or campaign.")
    db = get_database_service()
    _, detail = catalog.resolve_detail(db, spec.detail_kind, object_id, catalog.resolve_source(src)[0])
    techniques = [t for t in (detail or {}).get("techniques") or [] if t.get("id")]
    if not techniques:
        raise HTTPException(status_code=404, detail=f"No ATT&CK techniques for {object_id}.")

    uses = {}
    for t in techniques:
        tid, use = t["id"].strip().upper(), (t.get("use") or "").strip()
        if use and use not in uses.get(tid, []):
            uses.setdefault(tid, []).append(use)
    label = f"{detail['name']} ({detail['id']})"
    baseline = generate_baseline_from_actor(
        actor_name=detail["name"],
        ttps=[t["id"] for t in techniques],
        technique_tactic_map=db.get_technique_map(),
        technique_name_map=db.get_technique_names(),
        technique_description_map={tid: "\n\n".join(v) for tid, v in uses.items()},
        baseline_name=baseline_name,
        description=description.strip() or f"From the ATT&CK {spec.singular.lower()} {label}: "
                                            f"{len({t['id'].upper() for t in techniques})} techniques.",
        client_id=client_id,
    )
    logger.info("Baseline %s created from ATT&CK %s %s by %s", baseline_label({"id": baseline.id, "name": baseline.name}), spec.detail_kind,
                detail["id"], user.username)
    url = f"/baselines?baseline_id={quote(baseline.id)}&group=baseline"
    if request.headers.get("HX-Request") == "true":
        resp = HTMLResponse("")
        resp.headers["HX-Redirect"] = url
        return resp
    return RedirectResponse(url=url, status_code=303)


def _rules_for_baseline(library: str, q: str, technique: str, filters: dict):
    """(rules, how many were left out, what was filtered in words) for Create baseline."""
    from app.services import rule_baselines as rb

    filters = rb.picked(library, filters)
    with get_database_service().get_shared_connection() as conn:
        rules, left_out = rb.find(library, q, technique, filters, conn=conn)
        labels = rb.elastic_value_labels(conn) if library == "elastic" else None
    return filters, rules, left_out, rb.summary(library, q, technique, filters, labels)


@router.get("/api/baselines/from-rules/{library}", response_class=HTMLResponse)
def api_baseline_from_rules_dialog(
    request: Request, library: str, user: RequireUser, client_id: ActiveClient,
    q: str = "", technique: str = "",
):
    """Create baseline on the Sigma or Elastic page: what it would make from the rules the browser
    lists for its filters (sent as the browser sends them), a name and description to change, and
    the templates it could be added to instead."""
    from app.inventory_engine import template_names
    from app.services import rule_baselines as rb

    if library not in rb.LIBRARIES:
        raise HTTPException(status_code=404, detail="Baselines are made from the Sigma or Elastic rules.")
    query = {k: request.query_params.getlist(k) for k in request.query_params.keys()}
    filters, rules, left_out, parts = _rules_for_baseline(library, q, technique, query)
    return request.app.state.templates.TemplateResponse(request, "components/rule_baseline_dialog.html", {
        "library": library, "library_label": rb.LIBRARIES[library], "count": len(rules), "left_out": left_out,
        "warn": len(rules) >= rb.WARN_AT, "parts": parts, "q": q, "technique": technique, "filters": filters,
        "name": rb.suggested_name(library, parts), "description": rb.suggested_description(library, parts),
        "templates": template_names(client_id=client_id),
    })


@router.post("/api/baselines/from-rules/{library}", response_class=HTMLResponse)
def api_create_baseline_from_rules(
    request: Request, library: str, user: RequireUser, client_id: ActiveClient,
    q: str = Form(""), technique: str = Form(""), filters: str = Form("{}"),
    baseline_id: str = Form(""), baseline_name: str = Form(""), description: str = Form(""),
):
    """A template with one technique per rule the browser listed (``filters``: the browser's
    filters as JSON, as the dialog was shown with them), or those techniques added to the template
    ``baseline_id``. The Baselines page opens on it."""
    from app.inventory_engine import generate_baseline_from_rules
    from app.services import rule_baselines as rb

    if library not in rb.LIBRARIES:
        raise HTTPException(status_code=404, detail="Baselines are made from the Sigma or Elastic rules.")
    try:
        chosen = json.loads(filters or "{}")
    except ValueError:
        chosen = {}
    _, rules, _, _ = _rules_for_baseline(library, q, technique, chosen if isinstance(chosen, dict) else {})
    if not rules:
        raise HTTPException(status_code=400, detail="No rules match these filters, so there is nothing to make a baseline from.")
    if not baseline_id and not baseline_name.strip():
        raise HTTPException(status_code=400, detail="Give the new baseline a name.")
    baseline, added, skipped = generate_baseline_from_rules(
        rules, library, baseline_name=baseline_name, description=description,
        playbook_id=baseline_id, client_id=client_id,
    )
    if baseline is None:
        raise HTTPException(status_code=404, detail="That baseline isn't one of this client's templates.")
    logger.info("Baseline %s %s from %d %s rules (%d already in it) by %s",
                baseline_label({"id": baseline.id, "name": baseline.name}),
                "extended" if baseline_id else "created", added, library, skipped, user.username)
    resp = HTMLResponse("")
    resp.headers["HX-Redirect"] = f"/baselines?baseline_id={quote(baseline.id)}&group=baseline"
    return resp


def _decode_rule_raw_data(raw_data):
    if isinstance(raw_data, dict):
        return raw_data
    if isinstance(raw_data, str) and raw_data.strip():
        try:
            return json.loads(raw_data)
        except Exception:
            return {}
    return {}


def _rule_saved_object_id(rule_payload: dict) -> str:
    raw_data = _decode_rule_raw_data(rule_payload.get("raw_data"))
    return str(rule_payload.get("id") or raw_data.get("id") or "").strip()


def _rule_reference_keys(rule_payload: dict) -> set[str]:
    raw_data = _decode_rule_raw_data(rule_payload.get("raw_data"))
    keys = {
        str(rule_payload.get("id") or "").strip(),
        str(rule_payload.get("rule_id") or "").strip(),
        str(rule_payload.get("source_rule_id") or "").strip(),
    }
    if isinstance(raw_data, dict):
        keys.add(str(raw_data.get("id") or "").strip())
        keys.add(str(raw_data.get("rule_id") or "").strip())
        params = raw_data.get("params") if isinstance(raw_data.get("params"), dict) else {}
        keys.add(str(params.get("rule_id") or "").strip())
    return {key for key in keys if key}


def _rule_export_payloads_for_refs(conn, refs: set[str]) -> dict:
    wanted = {str(ref).strip() for ref in refs if str(ref or "").strip()}
    if not wanted:
        return {}
    rows = conn.execute("SELECT * FROM detection_rules ORDER BY siem_id, space, name").fetchall()
    columns = [item[0] for item in conn.description]
    found = {}
    seen_rules = set()
    for row in rows:
        payload = dict(zip(columns, row))
        matched_refs = wanted.intersection(_rule_reference_keys(payload))
        if not matched_refs:
            continue
        rule_key = (payload.get("rule_id"), payload.get("siem_id"), payload.get("space"))
        if rule_key in seen_rules:
            continue
        seen_rules.add(rule_key)
        # An exported rule is whole: what TIDE keeps in columns beside its JSON (its score detail, field
        # check lines, search time and last run) goes back into it, so an import has them.
        from app.services import rule_facts
        payload["raw_data"] = json.dumps(rule_facts.whole(_decode_rule_raw_data(payload.get("raw_data")), payload),
                                         default=str)
        for ref in matched_refs:
            found[ref] = payload
    return found


def _baseline_export_payload(baseline_id: str, client_id: str, include_rules: bool = True) -> dict:
    baseline = get_playbook(baseline_id, client_id=client_id)
    if not baseline:
        raise HTTPException(status_code=404, detail="Baseline not found")
    refs = set()
    steps = []
    for step in baseline.tactics or []:
        detections = [
            {"rule_ref": det.rule_ref, "note": det.note, "source": det.source}
            for det in (step.detections or [])
        ]
        refs.update(det["rule_ref"] for det in detections if det["rule_ref"])
        steps.append({
            "step_number": step.step_number,
            "title": step.title,
            "technique_id": step.technique_id,
            "required_rule": step.required_rule,
            "tactic": step.tactic,
            "description": step.description,
            "priority": step.priority,
            "category": step.category,
            "techniques": [tech.technique_id for tech in (step.techniques or [])],
            "detections": detections,
            **({"source_library": step.source_library, "source_rule_id": step.source_rule_id}
               if step.source_library else {}),
        })
    rules = []
    rules_by_ref = {}
    if include_rules:
        db = get_database_service()
        with db.get_connection() as conn:
            rules_by_ref = _rule_export_payloads_for_refs(conn, refs)
            for ref in sorted(refs):
                rule_payload = rules_by_ref.get(ref)
                if rule_payload:
                    rules.append(rule_payload)
    for step in steps:
        for detection in step.get("detections") or []:
            rule_payload = rules_by_ref.get(detection.get("rule_ref")) or {}
            display_name = rule_payload.get("name") or detection.get("note")
            if display_name:
                detection["display_name"] = display_name
    return {
        "tide_export_version": 1,
        "export_type": "baseline",
        "baseline_id": baseline.id,
        "baseline": {"name": baseline.name, "description": baseline.description},
        "steps": steps,
        "rules": rules,
    }


def _ensure_baseline_import_schema(client_id: str) -> None:
    db = get_database_service()
    with db.get_connection() as conn:
        try:
            conn.execute("ALTER TABLE step_detections ADD COLUMN IF NOT EXISTS logical_rule_id VARCHAR")
        except Exception:
            logger.debug("step_detections logical identity column repair failed for client %s", client_label(client_id), exc_info=True)


def _import_name(source_name: str, existing_names: set[str]) -> str:
    return f"{source_name} (copy)" if source_name in existing_names else source_name


@router.get("/api/baselines/{baseline_id}/export.json")
def export_baseline_json(
    baseline_id: str,
    client_id: ActiveClient,
    include_rules: bool = Query(True),
):
    payload = _baseline_export_payload(baseline_id, client_id, include_rules=include_rules)
    payload["include_rules"] = include_rules
    return Response(
        content=json.dumps(payload, default=str, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="baseline-{baseline_id}.json"'},
    )


@router.post("/api/baselines/import.json")
async def import_baseline_json(
    request: Request,
    user: RequireUser,
    client_id: ActiveClient,
    file: UploadFile = File(...),
    include_rules: bool = Form(False),
    conflict: str = Form("create"),
    target_baseline_id: str = Form(""),
):
    try:
        payload = json.loads((await file.read()).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid JSON export: {exc}")
    if payload.get("tide_export_version") != 1 or payload.get("export_type") != "baseline":
        raise HTTPException(status_code=422, detail="Unsupported TIDE baseline export")
    _ensure_baseline_import_schema(client_id)
    baseline_name = str((payload.get("baseline") or {}).get("name") or "Imported baseline")
    existing = [item for item in (get_baselines_overview(client_id=client_id) or []) if item.get("name") == baseline_name]
    if existing and conflict == "prompt":
        return JSONResponse(
            {"status": "conflict", "existing_id": existing[0].get("id"), "existing_name": baseline_name},
            status_code=409,
        )
    if conflict == "override" and target_baseline_id:
        # The current import remains copy-first; the target ID is returned so
        # the operator can explicitly choose the existing baseline in the UI.
        logger.info("Baseline import requested override for target %s", baseline_label(target_baseline_id, client_id))
    source_rules = payload.get("rules") or [] if include_rules else []
    db = get_database_service()
    imported_ids = {}
    logical_sources = []
    with db.get_connection() as conn:
        db._ensure_rule_key_columns(conn)   # imported rules fill kibana_rule_id / rule_language / rule_type / rule_updated_at
        for source in source_rules:
            original_id = str(source.get("rule_id") or source.get("source_rule_id") or "").strip()
            if not original_id:
                continue
            # Preserve the source Elastic ID across installations. The
            # logical TIDE identity layer handles later merges to a new ID.
            imported_id = original_id
            imported_ids[original_id] = original_id
            saved_object_id = _rule_saved_object_id(source)
            if saved_object_id:
                imported_ids[saved_object_id] = imported_id
            logical_sources.append((original_id, source.get("siem_id") or "imported", source.get("space") or ""))
            raw_data = source.get("raw_data") or {}
            if not isinstance(raw_data, str):
                raw_data = json.dumps(raw_data, default=str)
            conn.execute(
                """INSERT INTO detection_rules (
                    rule_id, siem_id, name, severity, author, enabled, space,
                    score, quality_score, meta_score, score_mapping, score_field_type,
                    score_search_time, score_language, score_note, score_override,
                    score_tactics, score_techniques, score_author, score_highlights,
                    last_updated, mitre_ids, raw_data, client_id, deprecated, source_rule_id,
                    kibana_rule_id, rule_language, rule_type, rule_updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, true, ?, ?, ?, ?, ?)
                ON CONFLICT (rule_id, siem_id, space) DO UPDATE SET
                    name = EXCLUDED.name, severity = EXCLUDED.severity,
                    author = EXCLUDED.author, enabled = EXCLUDED.enabled,
                    raw_data = EXCLUDED.raw_data, mitre_ids = EXCLUDED.mitre_ids,
                    kibana_rule_id = EXCLUDED.kibana_rule_id, rule_language = EXCLUDED.rule_language, rule_type = EXCLUDED.rule_type,
                    rule_updated_at = EXCLUDED.rule_updated_at,
                    deprecated = true, source_rule_id = EXCLUDED.source_rule_id
                """,
                [
                    imported_id, source.get("siem_id") or "imported", source.get("name") or original_id,
                    source.get("severity") or "low", source.get("author") or "Unknown",
                    int(bool(source.get("enabled", True))), source.get("space") or "",
                    source.get("score") or 0, source.get("quality_score") or 0, source.get("meta_score") or 0,
                    source.get("score_mapping") or 0, source.get("score_field_type") or 0,
                    source.get("score_search_time") or 0, source.get("score_language") or 0,
                    source.get("score_note") or 0, source.get("score_override") or 0,
                    source.get("score_tactics") or 0, source.get("score_techniques") or 0,
                    source.get("score_author") or 0, source.get("score_highlights") or 0,
                    source.get("last_updated"), source.get("mitre_ids") or [], raw_data,
                    client_id, original_id, *rule_json_keys(raw_data),
                ],
            )
        from app.services import rule_facts
        rule_facts.refresh(conn, logical_sources)      # the imported rules' facts, from the JSON just written
    for original_id, source_siem_id, source_space in logical_sources:
        db.ensure_logical_rule_identity(
            original_id, original_id, source_siem_id, source_space
        )
    baseline_info = payload.get("baseline") or {}
    if conflict == "override" and target_baseline_id:
        baseline = get_template(target_baseline_id, client_id=client_id)
        if not baseline:
            raise HTTPException(status_code=404, detail="Target baseline not found")
        with db.get_connection() as conn:
            step_ids = [row[0] for row in conn.execute(
                "SELECT id FROM playbook_steps WHERE playbook_id = ?", [baseline.id]
            ).fetchall()]
            if step_ids:
                placeholders = ",".join("?" for _ in step_ids)
                conn.execute(f"DELETE FROM step_detections WHERE step_id IN ({placeholders})", step_ids)
                conn.execute(f"DELETE FROM step_techniques WHERE step_id IN ({placeholders})", step_ids)
                conn.execute("DELETE FROM playbook_steps WHERE playbook_id = ?", [baseline.id])
            conn.execute(
                "UPDATE playbooks SET name = ?, description = ?, updated_at = now() WHERE id = ?",
                [baseline_info.get("name") or baseline.name, baseline_info.get("description") or "", baseline.id],
            )
    else:
        existing_names = {item.get("name") for item in (get_baselines_overview(client_id=client_id) or [])}
        imported_name = _import_name(baseline_info.get("name") or "Imported baseline", existing_names)
        baseline = create_playbook(
            imported_name,
            baseline_info.get("description") or "",
            client_id=client_id,
        )
    for step_data in payload.get("steps") or []:
        step = add_playbook_step(
            baseline.id,
            int(step_data.get("step_number") or 1),
            step_data.get("title") or "Imported step",
            technique_id=step_data.get("technique_id") or "",
            required_rule=imported_ids.get(step_data.get("required_rule") or "", ""),
            description=step_data.get("description") or "",
            tactic=step_data.get("tactic") or "",
            client_id=client_id,
            source_library=step_data.get("source_library") if step_data.get("source_library") in ("sigma", "elastic") else "",
            source_rule_id=str(step_data.get("source_rule_id") or "") if step_data.get("source_library") in ("sigma", "elastic") else "",
            priority=str(step_data.get("priority") or ""),
            category=str(step_data.get("category") or ""),
        )
        for technique_id in step_data.get("techniques") or []:
            add_step_technique(step.id, technique_id, client_id=client_id)
        # A template carries Sigma suggestions only; rule mappings are made on a system.
        for detection in step_data.get("detections") or []:
            if (detection.get("source") or "manual") != "sigma":
                continue
            add_step_detection(
                step.id,
                imported_ids.get(detection.get("rule_ref"), detection.get("rule_ref") or ""),
                note=detection.get("display_name") or detection.get("note") or "",
                source="sigma",
                client_id=client_id,
            )
    return {"status": "ok", "baseline_id": baseline.id, "imported_rules": len(imported_ids)}


@router.get("/api/systems/export.json")
def export_system_configuration(
    client_id: ActiveClient,
    include_baselines: bool = Query(True),
    include_rules: bool = Query(True),
    include_devices: bool = Query(False),
    system_ids: Optional[List[str]] = Query(None),
):
    """Export selected tenant systems, baselines, rules, and devices."""
    db = get_database_service()
    with db.get_connection() as conn:
        selected_ids = [value for value in (system_ids or []) if value]
        system_filter = ""
        system_params = []
        if selected_ids:
            placeholders = ",".join("?" for _ in selected_ids)
            system_filter = f" WHERE id IN ({placeholders})"
            system_params = selected_ids
        baseline_ids = []
        assignments = [
            {"system_id": row[0], "playbook_id": row[1], "applied_at": row[2]}
            for row in conn.execute(
                "SELECT system_id, playbook_id, applied_at FROM system_baselines"
                + (f" WHERE system_id IN ({','.join('?' for _ in selected_ids)})" if selected_ids else ""),
                system_params,
            ).fetchall()
        ]
        if include_baselines:
            baseline_ids = sorted({row["playbook_id"] for row in assignments})
        system_rows = conn.execute("SELECT * FROM systems ORDER BY name").fetchall()
        system_columns = [item[0] for item in conn.description]
        systems = [dict(zip(system_columns, row)) for row in system_rows]
        if selected_ids:
            systems = [system for system in systems if system.get("id") in selected_ids]
        if include_devices:
            for system in systems:
                hosts = conn.execute(
                    "SELECT id, name, ip_address, os, hardware_vendor, model, source "
                    "FROM hosts WHERE system_id = ? ORDER BY name",
                    [system["id"]],
                ).fetchall()
                system["hosts"] = []
                for host in hosts:
                    host_data = dict(zip(
                        ["id", "name", "ip_address", "os", "hardware_vendor", "model", "source"],
                        host,
                    ))
                    software = conn.execute(
                        "SELECT name, version, vendor, cpe, source FROM software_inventory "
                        "WHERE host_id = ? ORDER BY name",
                        [host_data["id"]],
                    ).fetchall()
                    host_data["software"] = [
                        dict(zip(["name", "version", "vendor", "cpe", "source"], item))
                        for item in software
                    ]
                    system["hosts"].append(host_data)
    baselines = (
        [_baseline_export_payload(item, client_id, include_rules=include_rules) for item in baseline_ids]
        if include_baselines else []
    )
    return Response(
        content=json.dumps({
            "tide_export_version": 1,
            "export_type": "system",
            "include_baselines": include_baselines,
            "include_rules": include_rules,
            "include_devices": include_devices,
            "systems": systems,
            "assignments": assignments,
            "baselines": baselines,
        }, default=str, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="tide-system-export.json"'},
    )


async def _import_baseline_payload(payload: dict, client_id: str, system_id: str = None,
                                   actor: str = None) -> str:
    """Create an imported baseline and return its new ID: a template, or -- given ``system_id``
    -- that system's own baseline, with its rule mappings applied to it. A template carries
    techniques and Sigma suggestions only, so any other mappings in the file are left out."""
    _ensure_baseline_import_schema(client_id)
    source_rules = payload.get("rules") or []
    db = get_database_service()
    imported_ids = {}
    logical_sources = []
    with db.get_connection() as conn:
        db._ensure_rule_key_columns(conn)   # imported rules fill kibana_rule_id / rule_language / rule_type / rule_updated_at
        for source in source_rules:
            original_id = str(source.get("rule_id") or source.get("source_rule_id") or "").strip()
            if not original_id:
                continue
            imported_id = original_id
            imported_ids[original_id] = original_id
            saved_object_id = _rule_saved_object_id(source)
            if saved_object_id:
                imported_ids[saved_object_id] = imported_id
            logical_sources.append((original_id, source.get("siem_id") or "imported", source.get("space") or ""))
            raw_data = source.get("raw_data") or {}
            if not isinstance(raw_data, str):
                raw_data = json.dumps(raw_data, default=str)
            conn.execute(
                """INSERT INTO detection_rules (
                    rule_id, siem_id, name, severity, author, enabled, space,
                    score, quality_score, meta_score, score_mapping, score_field_type,
                    score_search_time, score_language, score_note, score_override,
                    score_tactics, score_techniques, score_author, score_highlights,
                    last_updated, mitre_ids, raw_data, client_id, deprecated, source_rule_id,
                    kibana_rule_id, rule_language, rule_type, rule_updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, true, ?, ?, ?, ?, ?)
                ON CONFLICT (rule_id, siem_id, space) DO UPDATE SET
                    name = EXCLUDED.name, severity = EXCLUDED.severity,
                    author = EXCLUDED.author, enabled = EXCLUDED.enabled,
                    raw_data = EXCLUDED.raw_data, mitre_ids = EXCLUDED.mitre_ids,
                    kibana_rule_id = EXCLUDED.kibana_rule_id, rule_language = EXCLUDED.rule_language, rule_type = EXCLUDED.rule_type,
                    rule_updated_at = EXCLUDED.rule_updated_at,
                    deprecated = true, source_rule_id = EXCLUDED.source_rule_id
                """,
                [
                    imported_id, source.get("siem_id") or "imported", source.get("name") or original_id,
                    source.get("severity") or "low", source.get("author") or "Unknown",
                    int(bool(source.get("enabled", True))), source.get("space") or "",
                    source.get("score") or 0, source.get("quality_score") or 0, source.get("meta_score") or 0,
                    source.get("score_mapping") or 0, source.get("score_field_type") or 0,
                    source.get("score_search_time") or 0, source.get("score_language") or 0,
                    source.get("score_note") or 0, source.get("score_override") or 0,
                    source.get("score_tactics") or 0, source.get("score_techniques") or 0,
                    source.get("score_author") or 0, source.get("score_highlights") or 0,
                    source.get("last_updated"), source.get("mitre_ids") or [], raw_data,
                    client_id, original_id, *rule_json_keys(raw_data),
                ],
            )
        from app.services import rule_facts
        rule_facts.refresh(conn, logical_sources)      # the imported rules' facts, from the JSON just written
    for original_id, source_siem_id, source_space in logical_sources:
        db.ensure_logical_rule_identity(
            original_id, original_id, source_siem_id, source_space
        )
    baseline_info = payload.get("baseline") or {}
    imported_name = baseline_info.get("name") or "Imported baseline"
    if system_id:
        # As Apply names a second copy: "<name> (copy)" when the system has a baseline of that name.
        from app.inventory_engine import _unique_baseline_name
        with db.get_connection() as conn:
            imported_name = _unique_baseline_name(conn, system_id, imported_name)
    else:
        existing_names = {item.get("name") for item in (get_baselines_overview(client_id=client_id) or [])}
        imported_name = _import_name(imported_name, existing_names)
    baseline = create_playbook(
        imported_name,
        baseline_info.get("description") or "",
        client_id=client_id,
    )
    if system_id:
        with db.get_connection() as conn:
            conn.execute("UPDATE playbooks SET system_id = ? WHERE id = ?", [system_id, baseline.id])
            link_system_baseline(conn, system_id, baseline.id, client_id=client_id, actor=actor)
    for step_data in payload.get("steps") or []:
        step = add_playbook_step(
            baseline.id,
            int(step_data.get("step_number") or 1),
            step_data.get("title") or "Imported step",
            technique_id=step_data.get("technique_id") or "",
            required_rule=imported_ids.get(step_data.get("required_rule") or "", ""),
            description=step_data.get("description") or "",
            tactic=step_data.get("tactic") or "",
            client_id=client_id,
            source_library=step_data.get("source_library") if step_data.get("source_library") in ("sigma", "elastic") else "",
            source_rule_id=str(step_data.get("source_rule_id") or "") if step_data.get("source_library") in ("sigma", "elastic") else "",
            priority=str(step_data.get("priority") or ""),
            category=str(step_data.get("category") or ""),
        )
        for technique_id in step_data.get("techniques") or []:
            add_step_technique(step.id, technique_id, client_id=client_id)
        for detection in step_data.get("detections") or []:
            source = detection.get("source") or "manual"
            if source != "sigma" and not system_id:
                continue
            det = add_step_detection(
                step.id,
                imported_ids.get(detection.get("rule_ref"), detection.get("rule_ref") or ""),
                note=detection.get("display_name") or detection.get("note") or "",
                source=source,
                client_id=client_id,
            )
            if source != "sigma":
                apply_detection(det.id, system_id=system_id, client_id=client_id)
    return baseline.id


@router.post("/api/systems/import.json")
async def import_system_configuration(
    user: RequireUser,
    client_id: ActiveClient,
    file: UploadFile = File(...),
    include_baselines: bool = Form(True),
    include_rules: bool = Form(True),
    include_devices: bool = Form(False),
    conflict: str = Form("create"),
):
    """Import a system export as copies in the active tenant."""
    try:
        payload = json.loads((await file.read()).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid JSON export: {exc}")
    if payload.get("tide_export_version") != 1 or payload.get("export_type") != "system":
        raise HTTPException(status_code=422, detail="Unsupported TIDE system export")
    existing_system_names = {
        item.system.name for item in (get_system_summaries(client_id=client_id) or [])
    }
    incoming_names = [str(item.get("name") or "Imported system") for item in payload.get("systems") or []]
    conflicts = [name for name in incoming_names if name in existing_system_names]
    if conflicts and conflict == "prompt":
        return JSONResponse(
            {"status": "conflict", "names": conflicts},
            status_code=409,
        )

    system_ids = {}
    existing_systems = {
        summary.system.name: summary.system
        for summary in (get_system_summaries(client_id=client_id) or [])
    }
    for source in payload.get("systems") or []:
        source_name = str(source.get("name") or "Imported system")
        existing_system = existing_systems.get(source_name) if conflict == "override" else None
        if existing_system:
            created = edit_system(
                existing_system.id,
                SystemUpdate(
                    name=source_name,
                    description=source.get("description") or "",
                    classification=source.get("classification"),
                ),
                client_id=client_id,
            )
        else:
            created_name = _import_name(source_name, set(existing_systems))
            created = add_system(
                SystemCreate(
                    name=created_name,
                    description=source.get("description") or "",
                    classification=source.get("classification"),
                ),
                client_id=client_id,
            )
        system_ids[source.get("id")] = created.id
        if include_devices:
            for host in source.get("hosts") or []:
                imported_host = add_host(
                    created.id,
                    HostCreate(
                        name=host.get("name") or "Imported host",
                        ip_address=host.get("ip_address"),
                        os=host.get("os"),
                        hardware_vendor=host.get("hardware_vendor"),
                        model=host.get("model"),
                        source=host.get("source") or "manual",
                    ),
                    client_id=client_id,
                )
                for software in host.get("software") or []:
                    add_host_software(
                        imported_host.id,
                        created.id,
                        SoftwareCreate(
                            name=software.get("name") or "Imported software",
                            version=software.get("version"),
                            vendor=software.get("vendor"),
                            cpe=software.get("cpe"),
                            source=software.get("source") or "manual",
                        ),
                        client_id=client_id,
                    )

    # Each system gets its own baseline. A file exported before baselines belonged to systems
    # can list one baseline against several systems; each of them gets a full copy.
    payloads = {b.get("baseline_id"): b for b in payload.get("baselines") or []} if include_baselines else {}
    assignments_created = 0
    for assignment in payload.get("assignments") or [] if include_baselines else []:
        new_system_id = system_ids.get(assignment.get("system_id"))
        baseline_payload = payloads.get(assignment.get("playbook_id"))
        if not new_system_id or not baseline_payload:
            continue
        await _import_baseline_payload(
            baseline_payload if include_rules else {**baseline_payload, "rules": []},
            client_id, system_id=new_system_id, actor=_actor(user),
        )
        assignments_created += 1
    return {
        "status": "ok",
        "systems": len(system_ids),
        "baselines": assignments_created,
        "assignments": assignments_created,
    }


@router.post("/api/baselines/import", response_class=HTMLResponse)
async def api_import_baseline(
    request: Request, user: RequireUser, client_id: ActiveClient,
    file: UploadFile = File(...),
    name: str = Form(""),
    description: str = Form(""),
    baseline_id: str = Form(""),
):
    """Import a baseline from a CSV or Excel file.

    Expected columns (case-insensitive, flexible naming):
      Title | Tactic (Kill Chain Phase) | Technique (MITRE ID) | Description
    """
    import csv
    import io
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    filename = (file.filename or "").lower()

    # --- Parse rows from CSV or Excel ---
    if filename.endswith((".xlsx", ".xls")):
        try:
            import openpyxl
            wb = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True)
            ws = wb.active
            rows_iter = ws.iter_rows(values_only=True)
            raw_headers = next(rows_iter, None)
            if not raw_headers:
                raise HTTPException(status_code=422, detail="Excel file has no header row")
            headers = [str(h).strip().lower() if h else "" for h in raw_headers]
            data_rows = [
                {headers[i]: (str(cell).strip() if cell is not None else "")
                 for i, cell in enumerate(row) if i < len(headers)}
                for row in rows_iter
            ]
            wb.close()
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Failed to parse Excel file: {exc}")
    elif filename.endswith(".csv"):
        try:
            text = content.decode("utf-8-sig")
            reader = csv.DictReader(io.StringIO(text))
            headers = [h.strip().lower() for h in (reader.fieldnames or [])]
            reader.fieldnames = headers
            data_rows = [{k: (v.strip() if v else "") for k, v in row.items()} for row in reader]
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Failed to parse CSV file: {exc}")
    else:
        raise HTTPException(status_code=422, detail="File must be .csv, .xlsx, or .xls")

    if not data_rows:
        raise HTTPException(status_code=422, detail="File contains no data rows")

    # --- Map flexible column names to canonical fields ---
    def _find_col(candidates):
        for c in candidates:
            if c in headers:
                return c
        return None

    col_title = _find_col(["title", "name", "technique name", "technique_name"])
    col_tactic = _find_col(["tactic", "kill chain phase", "kill chain", "phase",
                            "kill_chain_phase", "mitre tactic", "mitre_tactic"])
    col_tech = _find_col(["technique", "technique id", "technique_id", "mitre id",
                          "mitre_id", "mitre technique", "mitre_technique", "att&ck id"])
    col_desc = _find_col(["description", "desc", "details", "notes", "note"])

    if not col_title and not col_tech:
        raise HTTPException(
            status_code=422,
            detail="Could not find a 'Title' or 'Technique' column. "
                   "Expected headers like: Title, Tactic, Technique, Description",
        )

    # --- Create or select baseline ---
    if baseline_id.strip():
        pb = get_playbook(baseline_id.strip(), client_id=client_id)
        if not pb:
            raise HTTPException(status_code=404, detail="Baseline not found")
        start_idx = len(pb.tactics) + 1
    else:
        if not name.strip():
            raise HTTPException(status_code=422, detail="Baseline name is required when creating a new baseline")
        pb = create_playbook(name.strip(), description.strip(), client_id=client_id)
        start_idx = 1

    from app.attack_tactics import tactic_name
    from app.inventory_engine import tactic_sort_key

    # Parse all valid rows first
    parsed_rows = []
    for row in data_rows:
        title = row.get(col_title, "") if col_title else ""
        technique_id = row.get(col_tech, "") if col_tech else ""
        raw_tactic = row.get(col_tactic, "") if col_tactic else ""
        desc = row.get(col_desc, "") if col_desc else ""

        # Skip completely empty rows
        if not title and not technique_id:
            continue

        # Fall back: use technique ID as title if title is blank
        if not title:
            title = technique_id

        # Infer and normalize MITRE technique tags from either Technique column or title text.
        if not technique_id and title:
            technique_id = title
        technique_id = normalize_technique_id(technique_id)

        # The ATT&CK name of the tactic it names ("defense_evasion", "TA0112"); anything else as typed
        tactic_val = (tactic_name(raw_tactic) or raw_tactic) if raw_tactic else ""

        parsed_rows.append((title, technique_id, tactic_val, desc))

    # Sort by kill chain phase order so step_numbers follow MITRE ordering
    parsed_rows.sort(key=lambda r: tactic_sort_key(r[2] or "Other"))

    imported = 0
    for idx, (title, technique_id, tactic_val, desc) in enumerate(parsed_rows, start=start_idx):
        add_playbook_step(pb.id, idx, title, technique_id, "", desc, tactic=tactic_val or None, client_id=client_id)
        imported += 1

    if imported == 0:
        if not baseline_id.strip():
            delete_playbook(pb.id, client_id=client_id)
        raise HTTPException(status_code=422, detail="No valid rows found in file")

    # The Baselines page, showing the template the techniques went into.
    resp = HTMLResponse("")
    resp.headers["HX-Redirect"] = f"/baselines?baseline_id={quote(pb.id)}&group=baseline"
    return resp


@router.delete("/api/baselines/{baseline_id}", response_class=HTMLResponse)
def api_delete_baseline(request: Request, baseline_id: str, user: RequireUser, client_id: ActiveClient):
    """Delete a template. Systems keep their own copies of it."""
    if not get_template(baseline_id, client_id=client_id):
        raise HTTPException(status_code=404, detail="Baseline not found")
    if not delete_playbook(baseline_id, client_id=client_id, actor=_actor(user)):
        raise HTTPException(status_code=404, detail="Baseline not found")
    resp = HTMLResponse("")
    resp.headers["HX-Redirect"] = "/baselines"
    return resp


@router.put("/api/baselines/{baseline_id}", response_class=HTMLResponse)
def api_update_baseline(
    request: Request, baseline_id: str, user: RequireUser, client_id: ActiveClient,
    name: str = Form(...), description: str = Form(""),
):
    if not get_template(baseline_id, client_id=client_id):
        raise HTTPException(status_code=404, detail="Baseline not found")
    update_playbook(baseline_id, name=name, description=description, client_id=client_id)
    # Reload the Baselines page as it was (its filters are in the address bar), so the new name
    # shows in the grid and the filter bar alike.
    resp = HTMLResponse("")
    resp.headers["HX-Refresh"] = "true"
    return resp


def _template_step_or_404(step_id: str, client_id: str) -> Dict[str, Any]:
    """The owner of a template's step. A system's step is edited from its system, never here."""
    owner = get_step_owner(step_id)
    if not owner or owner["system_id"] or not in_client(owner["client_id"], client_id):
        raise HTTPException(status_code=404, detail="Technique not found")
    return owner


def _technique_fields(title: str, tactic: str, description: str, technique_ids: str,
                      current_tactic: str = "") -> Dict[str, Any]:
    """The form's fields, cleaned. The tactic is the first ATT&CK row's (the picker sends it);
    with no rows at all, a technique keeps the tactic it had."""
    title = (title or "").strip()
    if not title:
        raise HTTPException(status_code=422, detail="A technique needs a title")
    tactic = (tactic or "").strip()
    return {"title": title, "tactic": canonical_tactic(tactic) if tactic else (current_tactic or ""),
            "description": (description or "").strip(), "technique_ids": parse_technique_ids(technique_ids)}


def _technique_picker_context(step=None) -> Dict[str, Any]:
    """What components/technique_form.html needs for its tactic -> technique rows (the same
    picker as the rule form), with the step's current ATT&CK ids preselected."""
    from app.api.rules import _build_technique_groups
    groups, _ = _build_technique_groups(get_database_service())
    for g in groups:
        g["tactic"] = canonical_tactic(g["tactic"])
    selected = []
    if step:
        selected = [t.technique_id for t in step.techniques] or ([step.technique_id] if step.technique_id else [])
    return {"technique_groups": groups, "selected_ids": selected}


def _actor(user) -> Optional[str]:
    return user.username if user else None


# ── A template's techniques, on the Baselines page: the same window as a system's technique,
# without Coverage or History (a template has neither until it is applied to a system). ──

def _template_window(request: Request, step_id: str, client_id: str, changed: bool = False):
    """The template technique window; ``changed`` tells the page to refresh its grid."""
    from app.inventory_engine import get_template_step_detail
    detail = get_template_step_detail(step_id, client_id=client_id)
    if not detail:
        return HTMLResponse('<div class="rm-empty">This technique no longer exists.</div>', status_code=404)
    resp = _render("components/template_step_modal.html", request,
                   {"detail": detail, **_how_to_detect(detail.get("technique_ids") or [])})
    if changed:
        resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.get("/api/baselines/techniques-new", response_class=HTMLResponse)
def api_new_template_technique_form(request: Request, user: CurrentUser, client_id: ActiveClient,
                                    baseline_id: str = Query("")):
    """The template technique window, blank, for a new technique in one of the templates."""
    templates = [{"id": b["id"], "name": b["name"]} for b in get_baselines_overview(client_id=client_id)]
    if not templates:
        raise HTTPException(status_code=404, detail="Create a template first")
    return _blank_technique_window(
        request, "components/template_step_modal.html", "/api/baselines/techniques", templates, baseline_id,
        "Added to this template only. Systems that already use it keep their own copy.")


@router.post("/api/baselines/techniques", response_class=HTMLResponse)
def api_add_template_technique(
    request: Request, user: RequireUser, client_id: ActiveClient,
    playbook_id: str = Form(...), title: str = Form(...), technique_ids: str = Form(""),
    description: str = Form(""), tactic: str = Form(""),
):
    """Add a technique to a template, then open it."""
    if not get_template(playbook_id, client_id=client_id):
        raise HTTPException(status_code=404, detail="Baseline not found")
    step = add_technique(playbook_id, **_technique_fields(title, tactic, description, technique_ids),
                         actor=_actor(user), client_id=client_id)
    return _template_window(request, step.id, client_id, changed=True)


@router.get("/api/baselines/tactics/{tactic_id}", response_class=HTMLResponse)
def api_template_technique_window(request: Request, tactic_id: str, user: CurrentUser, client_id: ActiveClient):
    """One template technique, in its window."""
    _template_step_or_404(tactic_id, client_id)
    return _template_window(request, tactic_id, client_id)


@router.get("/api/baselines/tactics/{tactic_id}/edit", response_class=HTMLResponse)
def api_edit_tactic_form(request: Request, tactic_id: str, user: CurrentUser, client_id: ActiveClient,
                         part: str = Query("")):
    """Edit a template technique in place, in its window: ``part`` 'description' (title and
    description) or 'mitre' (ATT&CK techniques). Save or Cancel returns the window."""
    _template_step_or_404(tactic_id, client_id)
    step = get_playbook_step(tactic_id)
    return _render("components/technique_form.html", request, {
        "step": step, **_technique_picker_context(step),
        "part": part if part in ("description", "mitre") else "",
        "action": f"/api/baselines/tactics/{tactic_id}", "method": "put", "target": "#modal-container",
        "cancel": f"/api/baselines/tactics/{tactic_id}",
        "note": "Changes this template only. Systems that already use it keep their own copy.",
    })


@router.put("/api/baselines/tactics/{tactic_id}", response_class=HTMLResponse)
def api_update_tactic(
    request: Request, tactic_id: str, user: RequireUser, client_id: ActiveClient,
    title: str = Form(...), tactic: str = Form(""), description: str = Form(""),
    technique_ids: str = Form(""),
):
    _template_step_or_404(tactic_id, client_id)
    current = get_playbook_step(tactic_id)
    update_technique(tactic_id, **_technique_fields(title, tactic, description, technique_ids, current.tactic),
                     actor=_actor(user), client_id=client_id)
    return _template_window(request, tactic_id, client_id, changed=True)


@router.put("/api/baselines/tactics/{tactic_id}/risks", response_class=HTMLResponse)
def api_template_technique_risks(
    request: Request, tactic_id: str, user: RequireUser, client_id: ActiveClient,
    priority: str = Form(""), category: str = Form(""),
):
    """A template technique's priority and category: copied to each system it is applied to."""
    from app.inventory_engine import update_step_risks
    _template_step_or_404(tactic_id, client_id)
    update_step_risks(tactic_id, None, priority=priority, category=category, actor=_actor(user), client_id=client_id)
    return _template_window(request, tactic_id, client_id, changed=True)


@router.delete("/api/baselines/tactics/{tactic_id}", response_class=HTMLResponse)
def api_delete_tactic(request: Request, tactic_id: str, user: RequireUser, client_id: ActiveClient):
    """Delete a technique from a template. Systems keep their own copies of it."""
    _template_step_or_404(tactic_id, client_id)
    delete_playbook_step(tactic_id, client_id=client_id)
    resp = HTMLResponse("")
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.get("/api/baselines/tactics/{tactic_id}/sigma", response_class=HTMLResponse)
def api_template_technique_sigma(request: Request, tactic_id: str, user: CurrentUser, client_id: ActiveClient,
                                 q: str = Query("")):
    _template_step_or_404(tactic_id, client_id)
    return _sigma_suggestions(request, tactic_id, q, f"/api/baselines/tactics/{tactic_id}")


@router.get("/api/baselines/tactics/{tactic_id}/elastic", response_class=HTMLResponse)
def api_template_technique_elastic(request: Request, tactic_id: str, user: CurrentUser, client_id: ActiveClient,
                                   q: str = Query("")):
    """Elastic rules for a template's technique (see _elastic_suggestions)."""
    _template_step_or_404(tactic_id, client_id)
    return _elastic_suggestions(request, user, tactic_id, q, f"/api/baselines/tactics/{tactic_id}")


@router.get("/api/baselines/tactics/{tactic_id}/sigma/convert", response_class=HTMLResponse)
def api_template_sigma_convert_form(request: Request, tactic_id: str, user: CurrentUser, client_id: ActiveClient,
                                    sigma_id: str = Query(...)):
    _template_step_or_404(tactic_id, client_id)
    return _sigma_convert_form(request, client_id, sigma_id, f"/api/baselines/tactics/{tactic_id}", template=True)


@router.post("/api/baselines/tactics/{tactic_id}/sigma/convert", response_class=HTMLResponse)
def api_template_sigma_convert(request: Request, tactic_id: str, user: RequireUser, client_id: ActiveClient,
                               sigma_id: str = Form(...), pipeline: str = Form("none")):
    _template_step_or_404(tactic_id, client_id)
    return _sigma_convert(request, user, client_id, sigma_id, pipeline, f"/api/baselines/tactics/{tactic_id}",
                          template=True)


@router.post("/api/baselines/{baseline_id}/apply/{system_id}", response_class=HTMLResponse)
def api_apply_baseline(request: Request, baseline_id: str, system_id: str, user: RequireUser, client_id: ActiveClient):
    try:
        copy = apply_baseline(system_id, baseline_id, client_id=client_id, actor=_actor(user))
    except ValueError as e:
        return HTMLResponse(str(e), status_code=400)
    if request.query_params.get("return") == "system-dialog":     # the system page's Add baseline
        return _system_page_reload()
    # From the template's page: show the system with its new copy.
    resp = HTMLResponse("")
    resp.headers["HX-Redirect"] = f"/systems/{system_id}?baseline_id={copy.playbook_id}"
    return resp


@router.delete("/api/baselines/{baseline_id}/apply/{system_id}", response_class=HTMLResponse)
def api_remove_baseline(request: Request, baseline_id: str, system_id: str, user: RequireUser, client_id: ActiveClient):
    """Remove a system's own baseline (``baseline_id`` is the system's copy, not the template), from
    its ⋮ on the system page, then reload the page."""
    try:
        remove_baseline(system_id, baseline_id, client_id=client_id, actor=_actor(user))
    except ValueError as e:
        return HTMLResponse(str(e), status_code=400)
    return _system_page_reload()


def _system_step_or_404(system_id: str, step_id: str, client_id: str) -> None:
    """A step may only be changed through the system whose baseline it is in."""
    owner = get_step_owner(step_id)
    if not get_system(system_id, client_id=client_id) or not owner or owner["system_id"] != system_id:
        raise HTTPException(status_code=404, detail="Technique not found on this system")


@router.post("/api/baselines/tactics/{tactic_id}/detections", response_class=HTMLResponse)
def api_add_tactic_detection(
    request: Request, tactic_id: str, user: RequireUser, client_id: ActiveClient,
    rule_ref: str = Form(""), note: str = Form(""), source: str = Form("manual"),
    system_id: str = Form(...), rule_scope: str = Form(""), replace_id: str = Form(""),
):
    """Map a rule to one of a system's techniques, from its technique window. With
    ``replace_id`` (Relink on a mapping whose rule TIDE can't find), that mapping is pointed at
    the chosen rule instead, keeping its id and history."""
    _system_step_or_404(system_id, tactic_id, client_id)
    # The SIEM picker posts "<siem_id>|<space>" alongside the rule id, so the mapping records
    # which destination's copy was chosen. Manual and Sigma entries have no destination.
    scope_siem, _, scope_space = (rule_scope or "").partition("|")
    scope_siem, scope_space = scope_siem.strip() or None, scope_space.strip() or None
    if replace_id:
        if replace_id not in {d.id for d in get_playbook_step(tactic_id, client_id=client_id).detections}:
            raise HTTPException(status_code=404, detail="Mapping not found on this technique")
        if not (rule_ref and scope_siem):
            raise HTTPException(status_code=422, detail="Relinking needs a rule picked from the SIEM")
        relink_step_detection(replace_id, rule_ref=rule_ref, siem_id=scope_siem, space=scope_space, note=note,
                              actor=_actor(user), client_id=client_id)
        det_id = replace_id
    else:
        det = add_step_detection(
            tactic_id, rule_ref, note, source, client_id=client_id,
            siem_id=scope_siem, space=scope_space, created_by=_actor(user),
        )
        det_id = det.id if det else None
    # The technique is this system's own, so mapping a rule to it applies it here. Sigma rules
    # can't be applied directly (they need converting and deploying first).
    if det_id and (source or "manual") != "sigma":
        apply_detection(det_id, system_id=system_id, client_id=client_id)
    resp = _step_modal_response(request, system_id, tactic_id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.delete("/api/baselines/tactics/detections/{detection_row_id}", response_class=HTMLResponse)
def api_remove_tactic_detection(
    request: Request, detection_row_id: str, user: RequireUser, client_id: ActiveClient,
    step_id: str = Query(...), system_id: str = Query(...),
):
    _system_step_or_404(system_id, step_id, client_id)
    step = get_playbook_step(step_id, client_id=client_id)
    if detection_row_id not in {d.id for d in step.detections}:
        raise HTTPException(status_code=404, detail="Mapping not found on this technique")
    remove_step_detection(detection_row_id, client_id=client_id, actor=_actor(user))
    resp = _step_modal_response(request, system_id, step_id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.get("/api/baselines/tactics/{tactic_id}/siem-rules", response_class=HTMLResponse)
def api_search_siem_rules_for_step(
    request: Request, tactic_id: str, user: CurrentUser, client_id: ActiveClient,
    q: str = Query(""),
):
    """Return SIEM rules as HTML options: the copies of the library rule the technique was made
    from, then rules carrying its ATT&CK ids, then all."""
    from app.services import rule_origins
    from app.services.database import get_database_service
    db = get_database_service()
    step = get_playbook_step(tactic_id, client_id=client_id)
    if not step:
        return HTMLResponse("")
    own_keys = set()
    if step.source_library and step.source_rule_id:
        own_keys = {(c["rule_id"], f"{c['siem_id'] or ''}|{c.get('space') or 'default'}")
                    for c in rule_origins.deployed_for_client(db, client_id, step.source_library, step.source_rule_id)}
    # Collect technique IDs on this step
    technique_ids = [t.technique_id.upper() for t in step.techniques]
    if step.technique_id and step.technique_id.upper() not in technique_ids:
        technique_ids.append(step.technique_id.upper())
    # Rules whose tags match this step's techniques, suggested first. Keyed by destination as
    # well as rule id: the same rule in staging and in production are two different things to
    # map, so neither may hide the other from the list below.
    def scope_of(rule) -> str:
        return f"{getattr(rule, 'siem_id', None) or ''}|{getattr(rule, 'space', None) or 'default'}"

    mapped = []
    mapped_scopes = set(own_keys)
    for tid in technique_ids:
        for r in db.get_rules_for_technique(tid, enabled_only=False, client_id=client_id):
            key = (r.rule_id, scope_of(r))
            if key not in mapped_scopes:
                mapped_scopes.add(key)
                mapped.append(r)
    all_rules = get_all_siem_rules(client_id=client_id)
    dict_key = lambda r: (r["rule_id"], f"{r.get('siem_id') or ''}|{r.get('space') or 'default'}")  # noqa: E731
    own = [r for r in all_rules if dict_key(r) in own_keys]
    from app.services.search_query import SearchQuery
    search = SearchQuery(q)
    if search:
        own = [r for r in own if search.matches(r["name"])]
        mapped = [r for r in mapped if search.matches(r.name)]
        all_rules = [r for r in all_rules if search.matches(r["name"])]
    own.sort(key=lambda r: (r.get("destination") or "", r["name"] or ""))
    mapped.sort(key=lambda r: (r.name or "", scope_of(r)))
    all_rules.sort(key=lambda r: (r["name"] or "", r.get("destination") or ""))
    # "All" leaves out only the copies listed above it: a tagged rule past the first 50 must still
    # be offered somewhere, or it cannot be picked at all.
    mapped = mapped[:50]
    shown = {f"{r.rule_id}|{scope_of(r)}" for r in mapped} | {"|".join(k) for k in own_keys}
    all_rules = [r for r in all_rules
                 if f"{r['rule_id']}|{r.get('siem_id') or ''}|{r.get('space') or 'default'}" not in shown]

    destinations = db.get_client_siems(client_id) or []
    dest_key = lambda d: f"{d.get('id')}|{d.get('space') or 'default'}"  # noqa: E731
    return _render("partials/siem_rule_options.html", request, {
        "own_rules": own,
        "own_library": {"elastic": "Elastic", "sigma": "Sigma"}.get(step.source_library, ""),
        "mapped_rules": mapped,
        "all_rules": all_rules[:100],
        "query": q,
        "dest_names": {dest_key(d): (d.get("name") or d.get("label") or d.get("space")) for d in destinations},
        "dest_colors": {dest_key(d): d.get("color") for d in destinations},
    })


def _system_not_found(system_id: str, client_id: str) -> Optional[HTMLResponse]:
    """A 404 unless ``system_id`` is a system of the active client, else None.

    Every system-scoped endpoint checks this before reading anything keyed by the id: a row can
    reference a system that is not this tenant's (old data predating apply-time ownership checks
    does exactly that), and nothing may be served for a system the active client does not own.
    """
    if get_system(system_id, client_id=client_id):
        return None
    return HTMLResponse('<div class="rm-empty">This system no longer exists.</div>', status_code=404)


def _coverage_destination_context(system_id: str, client_id: str = None) -> Dict[str, Any]:
    """Every destination this client has linked, each flagged with whether this SYSTEM counts it."""
    from app.inventory_engine import get_system_coverage_destinations
    from app.services.database import get_database_service as _db_svc

    counted = {(s, sp) for s, sp in get_system_coverage_destinations(system_id, client_id=client_id)}
    options = []
    for d in (_db_svc().get_client_siems(client_id) or [] if client_id else []):
        space = d.get("space") or "default"
        options.append({
            "siem_id": d.get("id"), "space": space,
            "name": d.get("name") or d.get("label") or space,
            "color": d.get("color"),
            "counted": (d.get("id"), space) in counted,
        })
    options.sort(key=lambda o: (o["name"] or "").lower())
    return {"coverage_destinations": options, "counted_total": sum(1 for o in options if o["counted"])}


def _step_modal_response(request: Request, system_id: str, step_id: str, client_id: str,
                         coverage_error: Optional[Dict[str, str]] = None):
    """Render the step window, or a graceful note when the step is gone."""
    from app.inventory_engine import get_step_detail_for_system

    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    detail = get_step_detail_for_system(step_id, system_id, client_id=client_id)
    if not detail:
        return HTMLResponse('<div class="rm-empty">This technique no longer exists.</div>', status_code=404)
    return _render("components/step_modal.html", request, {
        "detail": detail, "system_id": system_id, "coverage_error": coverage_error,
        **_how_to_detect(detail.get("technique_ids") or [], system_id),
    })


def _how_to_detect(technique_ids: List[str], system_id: str = "") -> Dict[str, Any]:
    """A baseline technique window's How to detect: ATT&CK's detection strategies for its techniques,
    split by the system's platforms (a template's, with no system, shows every platform)."""
    from app.services import attack_detection
    with get_database_service().get_connection() as conn:
        platforms = attack_detection.system_platforms(conn, system_id)["names"] if system_id else []
        found = attack_detection.strategies(conn, technique_ids)
    return {"detection": attack_detection.for_platforms(found, platforms), "detection_platforms": platforms}


@router.get("/api/systems/{system_id}/steps/{step_id}", response_class=HTMLResponse)
def api_system_step_modal(
    request: Request, system_id: str, step_id: str, user: CurrentUser, client_id: ActiveClient,
):
    """One baseline step, as seen from one system."""
    return _step_modal_response(request, system_id, step_id, client_id)


def _technique_form(request: Request, system_id: str, step, part: str = ""):
    """Edit a system's technique in place: the form replaces its window's Description
    (``part='description'``: title and description) or MITRE ATT&CK (``part='mitre'``) body;
    Save or Cancel returns the window."""
    return _render("components/technique_form.html", request, {
        "step": step, "target": "#modal-container", **_technique_picker_context(step),
        "action": f"/api/systems/{system_id}/steps/{step.id}", "method": "put",
        "part": part if part in ("description", "mitre") else "",
        "cancel": f"/api/systems/{system_id}/steps/{step.id}",
        "note": "Changes this system only. The template and other systems are not affected.",
    })


def _blank_technique_window(request: Request, template_name: str, create_url: str,
                            baselines: List[Dict[str, str]], selected: str, note: str, **context):
    """The technique window, blank (Add technique, or "+" beside its < >): every section shows,
    empty, and the only thing asked for is the title, in Description. Create makes the technique
    and the window becomes its own. ``selected`` preselects the baseline ("+" adds another to
    the same one)."""
    from app.inventory_engine import COVERAGE_KINDS, STEP_CATEGORIES, STEP_PRIORITIES
    blank = {
        "step": PlaybookStep(id="", playbook_id=selected), "status": None, "tactic": "",
        "risk_labels": {"priority": dict(STEP_PRIORITIES), "category": dict(STEP_CATEGORIES),
                        "coverage_kind": dict(COVERAGE_KINDS)},
        "blind_spots": [], "detections": [], "watched": [], "mapped_count": 0, "evidence_score": None,
        "technique_ids": [], "techniques": [], "history": [], "history_users": [],
        "baseline_id": selected, "baseline_name": "",
    }
    return _render(template_name, request, {
        **context, "detail": blank,
        "new": {"create_url": create_url, "baselines": baselines, "selected": selected, "note": note},
    })


@router.get("/api/systems/{system_id}/steps/{step_id}/sigma", response_class=HTMLResponse)
def api_system_technique_sigma(request: Request, system_id: str, step_id: str, user: CurrentUser, client_id: ActiveClient,
                               q: str = Query("")):
    """Sigma rules for a system's technique (see _sigma_suggestions)."""
    _system_step_or_404(system_id, step_id, client_id)
    return _sigma_suggestions(request, step_id, q, f"/api/systems/{system_id}/steps/{step_id}")


@router.get("/api/systems/{system_id}/steps/{step_id}/elastic", response_class=HTMLResponse)
def api_system_technique_elastic(request: Request, system_id: str, step_id: str, user: CurrentUser,
                                 client_id: ActiveClient, q: str = Query("")):
    """Elastic rules for a system's technique (see _elastic_suggestions)."""
    _system_step_or_404(system_id, step_id, client_id)
    from app.services.database import get_database_service
    return _elastic_suggestions(request, user, step_id, q, f"/api/systems/{system_id}/steps/{step_id}",
                                _system_destination(get_database_service(), client_id, system_id))


@router.get("/api/systems/{system_id}/steps/{step_id}/hunts", response_class=HTMLResponse)
def api_system_technique_hunts(request: Request, system_id: str, step_id: str, user: CurrentUser,
                               client_id: ActiveClient, q: str = Query("")):
    """Hunts for a system's technique (see _hunt_suggestions)."""
    _system_step_or_404(system_id, step_id, client_id)
    return _hunt_suggestions(request, user, client_id, step_id, q, system_id)


@router.get("/api/baselines/tactics/{tactic_id}/hunts", response_class=HTMLResponse)
def api_template_technique_hunts(request: Request, tactic_id: str, user: CurrentUser, client_id: ActiveClient,
                                 q: str = Query("")):
    """Hunts for a template's technique (see _hunt_suggestions)."""
    _template_step_or_404(tactic_id, client_id)
    return _hunt_suggestions(request, user, client_id, tactic_id, q)


def _hunt_suggestions(request: Request, user, client_id: str, step_id: str, q: str, system_id: str = ""):
    """The library's hunts (Elastic's hunting queries, SigmaHQ's threat-hunting rules) for a
    technique from its ATT&CK ids, or, with ``q``, any that match (#130): a way to look for it where
    no rule alerts. Each runs on one of the client's destinations, a system's own first, through the
    Hunting page's Run and Save to Kibana. Never coverage."""
    from app.services import elastic_rules as er
    from app.services import hunt_runner, hunting
    from app.services.database import get_database_service
    db = get_database_service()
    step = get_playbook_step(step_id)
    ids = [t.technique_id for t in step.techniques] or ([step.technique_id] if step.technique_id else [])
    q = q.strip()
    hunts, seen = [], set()
    with db.get_shared_connection() as conn:
        if any(hunting.indexes_ready(conn)):
            batches = [hunting.search(conn, q=q, limit=50)[0]] if q else [
                hunting.search(conn, technique=tid, limit=25)[0] for tid in ids]
            for batch in batches:
                for h in batch:
                    if (h["source"], h["hunt_id"]) in seen:
                        continue
                    seen.add((h["source"], h["hunt_id"]))
                    if h["source"] == "elastic":    # its first query that runs on the SIEM (not Osquery)
                        kinds = [hunt_runner.query_kind(x) for x in (er.get_hunt(conn, h["hunt_id"]) or {}).get("queries") or []]
                        h["query_no"] = next((i for i, k in enumerate(kinds) if k != "osquery"), None)
                        h["kind"] = kinds[h["query_no"]] if h["query_no"] is not None else "osquery"
                    else:                           # converted to ES|QL as it runs
                        h["query_no"], h["kind"] = 0, "esql"
                    hunts.append(h)
    dests = _hunt_destinations(db, client_id, system_id)
    return _render("partials/technique_hunts.html", request, {
        "hunts": hunts[:50 if q else 25], "query": q, "technique_ids": ids, "step_id": step_id,
        "system_id": system_id, "technique_url": (f"/api/systems/{system_id}/steps/{step_id}" if system_id
                                                  else f"/api/baselines/tactics/{step_id}"),
        "can_add": bool(system_id) and (not user or user.can_write("coverage")),
        "run": {"destinations": dests, "lookbacks": hunt_runner.LOOKBACKS, "lookback": "24h",
                "can_run": not user or user.can_read("libraries"),
                "can_save": not user or user.can_write("libraries")},
    })


def _hunt_destinations(db, client_id: str, system_id: str = "") -> list:
    """The client's destinations a hunt can run on (``hunt_runner.destinations_for``), a system's own
    (its SIEM coverage) first."""
    from app.services import hunt_runner
    dests = hunt_runner.destinations_for(db, client_id)
    if system_id:
        from app.inventory_engine import get_system_coverage_destinations
        own = set(get_system_coverage_destinations(system_id, client_id=client_id))
        dests.sort(key=lambda d: (d["siem_id"], d["space"]) not in own)
    return dests


def _system_destination(db, client_id: str, system_id: str) -> str:
    """Where a rule made from this system's technique has to go to count, as the rule form's
    ``scope_pair`` ("<siem_id>|<space>"): the destination the system's SIEM coverage counts, when
    only one of the client's destinations a rule can be made on is counted. "" when it counts
    several or none: the form asks."""
    from app.inventory_engine import get_system_coverage_destinations
    from app.services import hunt_runner
    own = set(get_system_coverage_destinations(system_id, client_id=client_id))
    counted = [d["value"] for d in hunt_runner.destinations_for(db, client_id) if (d["siem_id"], d["space"]) in own]
    return counted[0] if len(counted) == 1 else ""


def _elastic_suggestions(request: Request, user, step_id: str, q: str, technique_url: str, scope_pair: str = ""):
    """Elastic's bundled rules suggested for a technique from its ATT&CK techniques, or, with
    ``q``, any that match. Deprecated rules are left out. Potential rules -- never coverage; each
    can be deployed to a linked destination: ``scope_pair`` is the one its form opens on (a
    system's, see _system_destination)."""
    from app.services import elastic_rules as er
    from app.services.database import get_database_service
    step = get_playbook_step(step_id)
    ids = [t.technique_id for t in step.techniques] or ([step.technique_id] if step.technique_id else [])
    q = q.strip()
    rules, seen, own = [], set(), None
    with get_database_service().get_shared_connection() as conn:
        if er.index_ready(conn):
            # The rule it was made from first (deprecated or not: the window says which).
            if not q and step.source_library == "elastic" and step.source_rule_id:
                own = er.get_rule(conn, step.source_rule_id)
                if own:
                    seen.add(own["rule_id"])
            batches = [er.search_rules(conn, q=q, limit=50, deployable=True)[0]] if q else [
                er.search_rules(conn, technique=tid, limit=25, deployable=True)[0] for tid in ids]
            for batch in batches:
                for r in batch:
                    if r["rule_id"] not in seen:
                        seen.add(r["rule_id"])
                        rules.append(r)
    return _render("partials/technique_elastic.html", request, {
        "own": own, "rules": rules[:50 if q else 25], "query": q, "technique_ids": ids, "technique_url": technique_url,
        "scope_pair": scope_pair, "can_deploy": not user or user.can_write("libraries"),
    })


def _sigma_suggestions(request: Request, step_id: str, q: str, technique_url: str):
    """Sigma rules suggested for a technique from its ATT&CK techniques (or, with none, its
    tactic), or, with ``q``, any SigmaHQ rule matching it. Potential rules -- never coverage.
    ``technique_url`` is the technique window's own address (a system's or a template's)."""
    from app import sigma_helper as sigma_mod
    step = get_playbook_step(step_id)
    ids = [t.technique_id for t in step.techniques] or ([step.technique_id] if step.technique_id else [])
    q = q.strip()
    if q:
        matches = sigma_mod.search_rules(query=q, limit=50)
    else:
        matches = []
        for tid in ids:
            matches += sigma_mod.search_rules(technique_filter=tid, limit=25)
        if not ids and step.tactic:
            slug = canonical_tactic(step.tactic).lower().replace(" ", "-")
            matches = sigma_mod.search_rules(query=f"attack.{slug}", limit=25)
    # The rule it was made from first (the window says if SigmaHQ deprecated it).
    own = (sigma_mod.get_rule_by_id(step.source_rule_id)
           if not q and step.source_library == "sigma" and step.source_rule_id else None)
    rules, seen = [], {own["id"]} if own else set()
    for r in matches:
        if r.get("id") and r["id"] not in seen:
            seen.add(r["id"])
            rules.append(r)
    return _render("partials/technique_sigma.html", request, {
        "own": own, "rules": rules[:50 if q else 25], "query": q, "technique_ids": ids,
        "tactic": canonical_tactic(step.tactic) if step.tactic else "",
        "technique_url": technique_url,
    })


@router.put("/api/systems/{system_id}/steps/{step_id}/risks", response_class=HTMLResponse)
def api_system_technique_risks(
    request: Request, system_id: str, step_id: str, user: RequireUser, client_id: ActiveClient,
    priority: str = Form(""), category: str = Form(""),
):
    """Save a technique's priority and category on this system, then return its window."""
    from app.inventory_engine import update_step_risks
    _system_step_or_404(system_id, step_id, client_id)
    update_step_risks(step_id, system_id, priority=priority, category=category, actor=_actor(user), client_id=client_id)
    resp = _step_modal_response(request, system_id, step_id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.post("/api/systems/{system_id}/steps/{step_id}/coverage", response_class=HTMLResponse)
def api_add_technique_coverage(
    request: Request, system_id: str, step_id: str, user: RequireUser, client_id: ActiveClient,
    kind: str = Form(...), title: str = Form(""), url: str = Form(""), rationale: str = Form(""),
    query: str = Form(""), hunt_ref: str = Form(""), hunt_query_no: int = Form(0),
):
    """Record a dashboard, report, log or hunt watching this technique on this system (non-alerting
    coverage), from Add coverage, or a library hunt from the window's Hunting section (``hunt_ref``).
    A refused entry comes back with the form open and the reason."""
    from app.inventory_engine import add_step_coverage
    _system_step_or_404(system_id, step_id, client_id)
    try:
        add_step_coverage(step_id, system_id, kind=kind, title=title, url=url, rationale=rationale, query=query,
                          hunt_ref=hunt_ref, hunt_query_no=hunt_query_no, actor=_actor(user), client_id=client_id)
    except ValueError as exc:
        return _step_modal_response(request, system_id, step_id, client_id,
                                    coverage_error={"message": str(exc), "kind": kind, "title": title,
                                                    "url": url, "rationale": rationale, "query": query})
    resp = _step_modal_response(request, system_id, step_id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.put("/api/systems/{system_id}/steps/{step_id}/coverage/{coverage_id}", response_class=HTMLResponse)
def api_update_technique_coverage(
    request: Request, system_id: str, step_id: str, coverage_id: str, user: RequireUser, client_id: ActiveClient,
    kind: str = Form(...), title: str = Form(""), url: str = Form(""), rationale: str = Form(""),
    query: str = Form(""),
):
    """Change one dashboard, report, log or hunt on this technique on this system. A refused change
    comes back with that card's form open and the reason."""
    from app.inventory_engine import update_step_coverage
    _system_step_or_404(system_id, step_id, client_id)
    try:
        found = update_step_coverage(coverage_id, step_id, system_id, kind=kind, title=title, url=url,
                                     rationale=rationale, query=query, actor=_actor(user), client_id=client_id)
    except ValueError as exc:
        return _step_modal_response(request, system_id, step_id, client_id,
                                    coverage_error={"id": coverage_id, "message": str(exc), "kind": kind,
                                                    "title": title, "url": url, "rationale": rationale, "query": query})
    if not found:
        raise HTTPException(status_code=404, detail="Coverage not found on this technique")
    resp = _step_modal_response(request, system_id, step_id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.delete("/api/systems/{system_id}/steps/{step_id}/coverage/{coverage_id}", response_class=HTMLResponse)
def api_remove_technique_coverage(
    request: Request, system_id: str, step_id: str, coverage_id: str, user: RequireUser, client_id: ActiveClient,
):
    """Remove one dashboard, report, log or hunt from this technique on this system."""
    from app.inventory_engine import remove_step_coverage
    _system_step_or_404(system_id, step_id, client_id)
    if not remove_step_coverage(coverage_id, step_id, system_id, actor=_actor(user), client_id=client_id):
        raise HTTPException(status_code=404, detail="Coverage not found on this technique")
    resp = _step_modal_response(request, system_id, step_id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


def _technique_hunt(system_id: str, step_id: str, coverage_id: str, client_id: str):
    """``(hunt card, destinations, the destination's siem row, its value, its label)`` for a hunt on this
    technique's Coverage; 404 when it isn't one."""
    from app.inventory_engine import get_step_coverage_item
    _system_step_or_404(system_id, step_id, client_id)
    item = get_step_coverage_item(coverage_id, step_id, system_id)
    if not item or item["kind"] != "hunt":
        raise HTTPException(status_code=404, detail="Hunt not found on this technique")
    return item


def _hunt_card_query(db, item: dict, index: str):
    """``(query, kind, converted query, problem)``: a library hunt's query (a Sigma hunt converted to
    ES|QL over ``index``), or the client's own ES|QL."""
    from app.api.hunting import _hunt_query
    if not item["hunt_ref"]:
        return item["query"], "esql", "", ""
    source, _, hunt_id = item["hunt_ref"].partition("/")
    _hunt, query, kind, converted, problem = _hunt_query(db, source, hunt_id, item["hunt_query_no"], "", index)
    return query, kind, converted, problem


@router.post("/api/systems/{system_id}/steps/{step_id}/coverage/{coverage_id}/run", response_class=HTMLResponse)
def api_run_technique_hunt(
    request: Request, system_id: str, step_id: str, coverage_id: str, user: RequireUser, client_id: ActiveClient,
    destination: str = Form(""), lookback: str = Form("24h"),
):
    """Run a hunt on this technique's Coverage (#130) on the destination chosen in the window's Hunting
    section (the system's own first when none is chosen), over its default index, and show what it
    found. The run (when, how many hits, where) goes on its card and in the technique's history."""
    from app.inventory_engine import record_hunt_run
    from app.services import hunt_runner
    from app.services.database import get_database_service
    error = lambda text: HTMLResponse(f'<div class="alert alert-danger">{escape(text)}</div>')   # noqa: E731
    item = _technique_hunt(system_id, step_id, coverage_id, client_id)
    if user and not user.can_read("libraries"):
        return error("Running hunts needs access to the Hunting page.")
    db = get_database_service()
    dests = _hunt_destinations(db, client_id, system_id)
    destination = destination or (dests[0]["value"] if dests else "")
    siem, _space = hunt_runner.destination(db, client_id, destination)
    if not siem:
        return error("Link a SIEM to this client to run it.")
    index = str(siem.get("default_index") or "")
    query, kind, converted, problem = _hunt_card_query(db, item, index)
    if problem:
        return error(problem)
    result = hunt_runner.run(siem, query, kind, lookback, index)
    on = next((d["label"] for d in dests if d["value"] == destination), siem.get("label") or siem["id"])
    if result["ok"]:
        record_hunt_run(coverage_id, step_id, system_id, hits=None if result["note"] else result["total"], on=on,
                        actor=_actor(user), client_id=client_id)
        item = _technique_hunt(system_id, step_id, coverage_id, client_id)
    found = _render("partials/hunt_run_result.html", request, {
        "result": result, "siem_label": on, "ran_query": converted, "n": f"cov-{coverage_id}",
        "when": dict(hunt_runner.LOOKBACKS).get(lookback if lookback in dict(hunt_runner.LOOKBACKS) else "", ""),
    })
    last = _render("partials/hunt_last_run.html", request, {"w": item, "oob": True})
    return HTMLResponse(found.body.decode() + last.body.decode())


@router.get("/api/systems/{system_id}/steps/{step_id}/coverage/{coverage_id}/rule-form", response_class=HTMLResponse)
def api_technique_hunt_rule_form(request: Request, system_id: str, step_id: str, coverage_id: str,
                                 user: RequireUser, client_id: ActiveClient):
    """Create rule from a hunt on this technique's Coverage (#130): the New rule form as an ES|QL rule
    with its query, on the system's first destination, with the technique's ATT&CK ids. Its X goes
    back to the technique."""
    from app.api.hunting import hunt_rule_form_response
    from app.services import hunt_runner
    from app.services.database import get_database_service
    item = _technique_hunt(system_id, step_id, coverage_id, client_id)
    db = get_database_service()
    dests = _hunt_destinations(db, client_id, system_id)
    siem, _space = hunt_runner.destination(db, client_id, dests[0]["value"] if dests else "")
    query, kind, _converted, problem = _hunt_card_query(db, item, str((siem or {}).get("default_index") or ""))
    if problem or kind != "esql":
        return HTMLResponse('<div class="alert alert-danger">' + escape(
            problem or "Only an ES|QL query can be made into a rule here.") + "</div>")
    step = get_playbook_step(step_id)
    ids = [t.technique_id for t in step.techniques] or ([step.technique_id] if step.technique_id else [])
    return hunt_rule_form_response(request, db, client_id, user, name=item["title"], query=query,
                                   description=item["rationale"], techniques=ids,
                                   origin=f"the hunt {item['title']} on {step.title}",
                                   scope_pair=dests[0]["value"] if dests else "",
                                   technique_url=f"/api/systems/{system_id}/steps/{step_id}")


def _client_pipelines(client_id: str) -> List[Dict[str, str]]:
    """Pipelines a conversion can use here: pySigma's built-ins, then the saved pipeline files
    assigned to this client (Management → Sigma assets)."""
    from app import sigma_helper as sigma_mod
    from app.services.database import get_database_service
    out = [{"value": k, "label": v} for k, v in sigma_mod.get_available_pipelines().items()]
    try:
        assigned = get_database_service().list_sigma_asset_assignments("pipeline")
    except Exception:
        assigned = {}
    for p in sigma_mod.list_saved_pipelines():
        fname = p.get("filename") or ""
        if fname and any(c.get("id") == client_id for c in assigned.get(fname, [])):
            out.append({"value": f"file:{fname}", "label": p.get("display") or p.get("name") or fname})
    return out


@router.get("/api/systems/{system_id}/steps/{step_id}/sigma/convert", response_class=HTMLResponse)
def api_technique_sigma_convert_form(
    request: Request, system_id: str, step_id: str, user: CurrentUser, client_id: ActiveClient,
    sigma_id: str = Query(...),
):
    """Convert a suggested Sigma rule: choose the pipeline, then the Create rule form opens."""
    _system_step_or_404(system_id, step_id, client_id)
    return _sigma_convert_form(request, client_id, sigma_id, f"/api/systems/{system_id}/steps/{step_id}")


def _sigma_convert_form(request: Request, client_id: str, sigma_id: str, technique_url: str, template: bool = False):
    from app import sigma_helper as sigma_mod
    rule = sigma_mod.get_rule_by_id(sigma_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Sigma rule not found")
    return _render("partials/technique_sigma_convert.html", request, {
        "rule": rule, "technique_url": technique_url, "template": template, "pipelines": _client_pipelines(client_id),
    })


@router.post("/api/systems/{system_id}/steps/{step_id}/sigma/convert", response_class=HTMLResponse)
def api_technique_sigma_convert(
    request: Request, system_id: str, step_id: str, user: RequireUser, client_id: ActiveClient,
    sigma_id: str = Form(...), pipeline: str = Form("none"),
):
    """Convert a system technique's Sigma rule (see _sigma_convert)."""
    _system_step_or_404(system_id, step_id, client_id)
    from app.services.database import get_database_service
    return _sigma_convert(request, user, client_id, sigma_id, pipeline, f"/api/systems/{system_id}/steps/{step_id}",
                          scope_pair=_system_destination(get_database_service(), client_id, system_id))


def _sigma_convert(request: Request, user, client_id: str, sigma_id: str, pipeline: str, technique_url: str,
                   template: bool = False, scope_pair: str = ""):
    """Convert the Sigma rule (Elastic, Lucene) and open the Create rule form filled in with it, on
    ``scope_pair`` when given (a system's, see _system_destination).
    Creating the rule does not map it anywhere: mapping it to a technique is a separate step."""
    import yaml
    from app import sigma_helper as sigma_mod
    from app.api.rules import _build_rule_form_context
    from app.api.sigma import rule_form_prefill
    from app.services.database import get_database_service
    rule = sigma_mod.get_rule_by_id(sigma_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Sigma rule not found")
    allowed = {p["value"] for p in _client_pipelines(client_id)}
    pipeline = pipeline if pipeline in allowed else "none"
    raw_yaml = rule.get("_raw_yaml", "")
    ok, query = sigma_mod.convert_sigma_rule(
        yaml_content=raw_yaml, backend="elasticsearch",
        pipeline="none" if pipeline.startswith("file:") else pipeline,
        pipeline_file=pipeline[5:] if pipeline.startswith("file:") else "",
    )
    if not ok:
        return _render("partials/technique_sigma_convert.html", request, {
            "rule": rule, "technique_url": technique_url, "template": template,
            "pipelines": _client_pipelines(client_id), "selected": pipeline, "error": query,
        })
    prefill = rule_form_prefill(yaml.safe_load(raw_yaml) or {}, query, "elasticsearch", "", user.username or "")
    if scope_pair:
        prefill["scope_pair"] = scope_pair
    return _templates(request).TemplateResponse(
        request, "components/rule_create_form.html",
        _build_rule_form_context(get_database_service(), client_id, user.username, "/api/rules/create",
                                 "Create rule", "Create rule", prefill=prefill),
    )


@router.get("/api/systems/{system_id}/steps-new", response_class=HTMLResponse)
def api_system_technique_new(request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient,
                             baseline_id: str = Query("")):
    """The technique window, blank, for a new technique in one of this system's baselines."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    baselines = [{"id": b["playbook_id"], "name": b["playbook_name"]}
                 for b in get_system_baselines(system_id, include_detection_details=False, client_id=client_id)]
    if not baselines:
        raise HTTPException(status_code=404, detail="Apply or add a baseline to this system first")
    return _blank_technique_window(
        request, "components/step_modal.html", f"/api/systems/{system_id}/steps", baselines, baseline_id,
        "Added to this system's baseline only. The template it came from is not changed.", system_id=system_id)


@router.post("/api/systems/{system_id}/steps", response_class=HTMLResponse)
def api_system_technique_add(
    request: Request, system_id: str, user: RequireUser, client_id: ActiveClient,
    playbook_id: str = Form(...), title: str = Form(...), tactic: str = Form(""),
    description: str = Form(""), technique_ids: str = Form(""),
):
    """Add a technique to one of this system's baselines, then open it."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    if not _system_baseline_or_none(system_id, playbook_id, client_id):
        raise HTTPException(status_code=404, detail="Baseline not found on this system")
    step = add_technique(playbook_id, **_technique_fields(title, tactic, description, technique_ids),
                         actor=_actor(user), client_id=client_id)
    resp = _step_modal_response(request, system_id, step.id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.get("/api/systems/{system_id}/steps/{step_id}/edit", response_class=HTMLResponse)
def api_system_technique_edit(request: Request, system_id: str, step_id: str, user: CurrentUser, client_id: ActiveClient,
                              part: str = Query("")):
    _system_step_or_404(system_id, step_id, client_id)
    return _technique_form(request, system_id, get_playbook_step(step_id), part=part)


@router.put("/api/systems/{system_id}/steps/{step_id}", response_class=HTMLResponse)
def api_system_technique_update(
    request: Request, system_id: str, step_id: str, user: RequireUser, client_id: ActiveClient,
    title: str = Form(...), tactic: str = Form(""), description: str = Form(""),
    technique_ids: str = Form(""),
):
    _system_step_or_404(system_id, step_id, client_id)
    current = get_playbook_step(step_id)
    update_technique(step_id, **_technique_fields(title, tactic, description, technique_ids, current.tactic),
                     actor=_actor(user), client_id=client_id)
    resp = _step_modal_response(request, system_id, step_id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.delete("/api/systems/{system_id}/steps/{step_id}", response_class=HTMLResponse)
def api_system_technique_remove(request: Request, system_id: str, step_id: str, user: RequireUser, client_id: ActiveClient):
    """Remove a technique from this system's baseline, with its mappings, gaps and history."""
    _system_step_or_404(system_id, step_id, client_id)
    delete_playbook_step(step_id, client_id=client_id, actor=_actor(user))
    resp = HTMLResponse("")
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.get("/api/systems/{system_id}/steps", response_class=HTMLResponse)
def api_system_steps_grid(
    request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient,
):
    """The filtered, sorted and optionally grouped technique grid (or table) for one system. Each
    card's ring is its strongest counted rule's score, as in its window."""
    from app.inventory_engine import attach_step_evidence, get_system_steps, group_system_steps

    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    f = _step_grid_filters(request)
    tactic_sort = f["tactic_sort"] or "attack"
    data = get_system_steps(
        system_id, client_id=client_id, search=f["search"], tactic=f["tactic"],
        status=f["status"], mapping=f["mapping"], baseline_id=f["baseline_id"],
        tactic_sort=tactic_sort, sort_name=f["sort_name"],
    )
    if (f["view"] or "cards") == "cards":
        attach_step_evidence(system_id, data["steps"], client_id=client_id)
    groups = group_system_steps(data["steps"], f["group"], tactic_sort)
    # Grouped by baseline, one with no techniques yet still shows, with its ⋮, as a template does.
    narrowed = bool(f["search"] or f["tactic"] or f["status"] or f["mapping"])
    if "baseline" in f["group"] and not narrowed:
        shown = {g["key"] for g in groups}
        groups += [{"key": b["id"], "kind": "baseline", "label": b["name"], "steps": [], "groups": [], "total": 0}
                   for b in data["baselines"]
                   if b["id"] not in shown and (not f["baseline_id"] or b["id"] == f["baseline_id"])]
        groups.sort(key=lambda g: (g["label"] or "").lower())
    return _render("partials/system_steps_grid.html", request, {
        "system_id": system_id, **data, "groups": groups, "narrowed": narrowed, "baseline_id": f["baseline_id"],
        "view": f["view"] or "cards",
        "tactic_sort": tactic_sort, "sort_name": f["sort_name"],
    })


@router.get("/api/systems/{system_id}/steps-metrics", response_class=HTMLResponse)
def api_system_steps_metrics(
    request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient,
):
    """Whole-baseline rollups for the metric strip -- never the filtered page's counts."""
    from app.inventory_engine import get_system_steps

    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    from app.inventory_engine import system_wazuh_figures
    data = get_system_steps(system_id, client_id=client_id)
    return _render("partials/system_steps_metrics.html", request, {
        "system_id": system_id, **data, "wazuh": system_wazuh_figures(system_id, client_id=client_id),
    })


@router.get("/api/systems/{system_id}/log-sources", response_class=HTMLResponse)
def api_system_log_sources(request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient):
    """The system page's Log sources: what ATT&CK's analytics for its baseline techniques read, on its
    platforms (app.services.attack_detection)."""
    from app.inventory_engine import get_system_steps
    from app.services import attack_detection
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    steps = get_system_steps(system_id, client_id=client_id)["steps"]
    with get_database_service().get_connection() as conn:
        data = attack_detection.system_log_sources(conn, system_id, steps)
    return _render("partials/system_log_sources.html", request, {"system_id": system_id, "has_steps": bool(steps), **data})


@router.post("/api/systems/{system_id}/coverage-destinations", response_class=HTMLResponse)
async def api_set_coverage_destinations(
    request: Request, system_id: str, user: RequireUser, client_id: ActiveClient,
):
    """Set which destinations count toward this system's coverage.

    Ticking nothing is allowed and means "not answered yet", which reads as undefined rather
    than as 0% -- see get_system_baselines.
    """
    from app.inventory_engine import set_system_coverage_destinations

    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    form = await request.form()
    allowed = {
        (d.get("id"), d.get("space") or "default")
        for d in (get_database_service().get_client_siems(client_id) or [])
    }
    scopes = []
    for raw in form.getlist("scope"):
        siem_id, _, space = str(raw or "").partition("|")
        pair = (siem_id.strip(), space.strip() or "default")
        if pair[0] and pair in allowed:   # never store a destination this client isn't linked to
            scopes.append(pair)
    set_system_coverage_destinations(
        system_id, scopes, client_id=client_id,
        actor=_actor(user),
    )
    resp = _render("partials/system_siem_coverage_dialog.html", request, {
        "system_id": system_id, "saved": True, **_coverage_destination_context(system_id, client_id),
    })
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.get("/api/systems/{system_id}/siem-coverage", response_class=HTMLResponse)
def api_siem_coverage_dialog(request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient):
    """Which SIEM destinations count toward this system's coverage."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    return _render("partials/system_siem_coverage_dialog.html", request, {
        "system_id": system_id, **_coverage_destination_context(system_id, client_id),
    })


@router.get("/api/systems/{system_id}/map-by-attack", response_class=HTMLResponse)
def api_map_by_attack_dialog(request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient,
                             disabled: bool = Query(False)):
    """Map rules by ATT&CK id…: the system's techniques with no rule mapped, each with the Wazuh and
    Elastic rules carrying one of its ATT&CK ids, none ticked; ``disabled`` (Include disabled rules)
    lists disabled ones too (inventory_engine.attack_id_suggestions)."""
    from app.inventory_engine import attack_id_suggestions
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    found = attack_id_suggestions(system_id, client_id=client_id, include_disabled=disabled)
    return _render("partials/system_map_attack_dialog.html", request, {
        "system_id": system_id, **found, "include_disabled": disabled,
        "rule_count": sum(len(i["rules"]) for i in found["items"]),
    })


@router.post("/api/systems/{system_id}/map-by-attack", response_class=HTMLResponse)
async def api_map_by_attack(request: Request, system_id: str, user: RequireUser, client_id: ActiveClient):
    """Map the ticked suggestions, each as a rule mapped by hand; then the page reloads."""
    from starlette.concurrency import run_in_threadpool
    from app.inventory_engine import map_rules_by_attack
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    picks = [str(p) for p in (await request.form()).getlist("pick")]
    mapped = await run_in_threadpool(map_rules_by_attack, system_id, picks, client_id, _actor(user))
    logger.info("Mapped %d rule(s) by ATT&CK id on system %s", mapped, system_label(system_id, client_id))
    return _system_page_reload()


def _baselines_dialog(request: Request, system_id: str, client_id: str):
    """Add baseline: apply a template (again if need be: a second copy is named "<name> (copy)"),
    or start an empty one. Each baseline's own ⋮ on the page edits or removes it."""
    return _render("partials/system_baselines_dialog.html", request, {
        "system_id": system_id, "available": list_playbooks(client_id=client_id),
    })


def _system_page_reload() -> HTMLResponse:
    """A baseline added, renamed or removed changes more of the system page than its grid (the
    count, the metric strip, the Baseline filter, the heatmap's baselines): reload it."""
    return HTMLResponse("", headers={"HX-Refresh": "true"})


@router.post("/api/systems/{system_id}/baselines", response_class=HTMLResponse)
def api_system_baseline_create(
    request: Request, system_id: str, user: RequireUser, client_id: ActiveClient,
    name: str = Form(...), description: str = Form(""),
):
    """Start an empty baseline of this system's own, from the Add baseline window."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    if not name.strip():
        raise HTTPException(status_code=422, detail="A baseline needs a name")
    create_system_baseline(system_id, name.strip(), description.strip(), client_id=client_id, actor=_actor(user))
    return _system_page_reload()


@router.post("/api/systems/{system_id}/baselines/import", response_class=HTMLResponse)
async def api_system_baseline_import(
    request: Request, system_id: str, user: RequireUser, client_id: ActiveClient, file: UploadFile = File(...),
):
    """Import a baseline's TIDE JSON (a system baseline's Export, or a template's) as this system's own,
    from the Add baseline window: its techniques with their priority and category, and the rule
    mappings in the file. Then reload the page; a file that isn't one says why in the window."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing

    def refused(why: str) -> HTMLResponse:
        # 200, so htmx shows it in the window (a 4xx would only raise app.js's generic toast).
        return HTMLResponse(f'<div class="alert alert-danger">Could not import it: {why}</div>')

    try:
        payload = json.loads((await file.read()).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return refused("that file isn't JSON.")
    if not isinstance(payload, dict) or payload.get("tide_export_version") != 1 or payload.get("export_type") != "baseline":
        return refused("that file isn't a TIDE baseline export (a baseline's or a template's Export, as TIDE JSON).")
    await _import_baseline_payload(payload, client_id, system_id=system_id, actor=_actor(user))
    return _system_page_reload()


@router.get("/api/systems/{system_id}/baselines/{baseline_id}/edit", response_class=HTMLResponse)
def api_system_baseline_edit_form(request: Request, system_id: str, baseline_id: str, user: CurrentUser, client_id: ActiveClient):
    """Rename or re-describe one of this system's own baselines (a window)."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    baseline = _system_baseline_or_none(system_id, baseline_id, client_id)
    if not baseline:
        raise HTTPException(status_code=404, detail="Baseline not found on this system")
    return _render("partials/system_baseline_edit_dialog.html", request, {
        "system": get_system(system_id, client_id=client_id), "baseline": baseline,
    })


@router.put("/api/systems/{system_id}/baselines/{baseline_id}", response_class=HTMLResponse)
def api_system_baseline_update(
    request: Request, system_id: str, baseline_id: str, user: RequireUser, client_id: ActiveClient,
    name: str = Form(...), description: str = Form(""),
):
    """Rename this system's own baseline (its ⋮ › Edit baseline), then reload the page. Only this
    system's baseline changes; templates and other systems keep their own name and description."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    if not _system_baseline_or_none(system_id, baseline_id, client_id):
        raise HTTPException(status_code=404, detail="Baseline not found on this system")
    if not name.strip():
        raise HTTPException(status_code=422, detail="A baseline needs a name")
    update_playbook(baseline_id, name=name.strip(), description=description.strip(), client_id=client_id)
    return _system_page_reload()


@router.get("/api/systems/{system_id}/baselines-dialog", response_class=HTMLResponse)
def api_system_baselines_dialog(request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient):
    """The Add baseline window: apply a template to this system, or start an empty baseline."""
    missing = _system_not_found(system_id, client_id)
    if missing:
        return missing
    return _baselines_dialog(request, system_id, client_id)


# ---------------------------------------------------------------------------
# Blind Spot CRUD
# ---------------------------------------------------------------------------

def _review_date(value: str):
    """A known gap's review date from a form field: '' is no date; anything unparsable is a 400."""
    from datetime import date
    if not (value or "").strip():
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        raise HTTPException(status_code=400, detail="Review date must be a date (YYYY-MM-DD)")


def _one_na(step_id: str, system_id: str, client_id: str, but: str = "") -> None:
    """Refuse a second N/A mark on a technique on one system (``but``: the mark being edited)."""
    if any(b.system_id == system_id and b.override_type == "na" and b.id != but
           for b in get_blind_spots("tactic", step_id, client_id=client_id)):
        raise HTTPException(status_code=409, detail="This technique is already marked not applicable on this "
                                                    "system: update that mark instead.")


@router.post("/api/blind-spots", response_class=HTMLResponse)
def api_add_blind_spot(
    request: Request, user: RequireUser, client_id: ActiveClient,
    entity_type: str = Form(...), entity_id: str = Form(...),
    reason: str = Form(...),
    system_id: str = Form(None), host_id: str = Form(None),
    redirect_target: str = Form(""),
    override_type: str = Form("gap"),
    review_by: str = Form(""),
):
    if entity_type == "tactic":
        # A technique's gap or N/A belongs to the system whose baseline the technique is in. It can
        # have any number of known gaps (#92), but one N/A: that decides it whatever else is there.
        _system_step_or_404(system_id or "", entity_id, client_id)
        if override_type == "na":
            _one_na(entity_id, system_id, client_id)
    username = user.username if user else ""
    add_blind_spot(entity_type, entity_id, reason,
                   system_id=system_id or None, host_id=host_id or None,
                   created_by=username, override_type=override_type or "gap",
                   client_id=client_id, review_by=_review_date(review_by))
    if entity_type == "tactic":
        resp = _step_modal_response(request, system_id, entity_id, client_id)
        resp.headers["HX-Trigger"] = "stepsChanged"
        return resp
    # Return the appropriate partial based on context
    if entity_type == "cve" and entity_id:
        cve = get_cve_detail(entity_id, client_id=client_id)
        if cve:
            grouped = _group_affected_by_system(cve)
            detections_map = list_cve_detections(client_id=client_id)
            applied_map = _load_applied_detections(client_id=client_id)
            cve_dets = detections_map.get(entity_id.upper(), [])
            _enrich_detections_with_applied(cve_dets, applied_map)
            cve_blind_spots = get_blind_spots("cve", entity_id, client_id=client_id)
            return _render("partials/cve_affected_hosts.html", request, {
                "cve": cve, "cve_id": entity_id,
                "grouped_systems": grouped, "detections": cve_dets,
                "blind_spots": cve_blind_spots,
            })
    return HTMLResponse("")


@router.put("/api/blind-spots/{blind_spot_id}", response_class=HTMLResponse)
def api_edit_blind_spot(
    request: Request, blind_spot_id: str, user: RequireUser, client_id: ActiveClient,
    entity_id: str = Form(...), system_id: str = Form(...),
    reason: str = Form(...), override_type: str = Form("gap"), review_by: str = Form(""),
):
    """Edit a technique's known gap / N/A on one system in place; the history keeps the old one."""
    _system_step_or_404(system_id, entity_id, client_id)
    owned = {b.id for b in get_blind_spots("tactic", entity_id, client_id=client_id) if b.system_id == system_id}
    if blind_spot_id not in owned:
        raise HTTPException(status_code=404, detail="Mark not found on this technique")
    if override_type == "na":
        _one_na(entity_id, system_id, client_id, but=blind_spot_id)
    update_blind_spot(blind_spot_id, reason.strip(), override_type, review_by=_review_date(review_by),
                      actor=_actor(user), client_id=client_id)
    resp = _step_modal_response(request, system_id, entity_id, client_id)
    resp.headers["HX-Trigger"] = "stepsChanged"
    return resp


@router.delete("/api/blind-spots/{blind_spot_id}", response_class=HTMLResponse)
def api_remove_blind_spot(
    request: Request, blind_spot_id: str, user: RequireUser, client_id: ActiveClient,
    entity_type: str = Query(""), entity_id: str = Query(""),
    system_id: str = Query(""),
):
    if entity_type == "tactic":
        _system_step_or_404(system_id, entity_id, client_id)
    remove_blind_spot(blind_spot_id, client_id=client_id,
                      actor=_actor(user))
    if entity_type == "tactic":
        resp = _step_modal_response(request, system_id, entity_id, client_id)
        resp.headers["HX-Trigger"] = "stepsChanged"
        return resp
    if entity_type == "cve" and entity_id:
        cve = get_cve_detail(entity_id, client_id=client_id)
        if cve:
            grouped = _group_affected_by_system(cve)
            detections_map = list_cve_detections(client_id=client_id)
            applied_map = _load_applied_detections(client_id=client_id)
            cve_dets = detections_map.get(entity_id.upper(), [])
            _enrich_detections_with_applied(cve_dets, applied_map)
            cve_blind_spots = get_blind_spots("cve", entity_id, client_id=client_id)
            return _render("partials/cve_affected_hosts.html", request, {
                "cve": cve, "cve_id": entity_id,
                "grouped_systems": grouped, "detections": cve_dets,
                "blind_spots": cve_blind_spots,
            })
    return HTMLResponse("")


def _group_affected_by_system(cve):
    """Group affected hosts by system for the affected hosts partial."""
    systems_map = {}
    for h in (cve.affected_hosts or []):
        if h.system_id not in systems_map:
            systems_map[h.system_id] = {
                "system_id": h.system_id,
                "system_name": h.system_name,
                "hosts": [],
            }
        systems_map[h.system_id]["hosts"].append(h)
    return sorted(systems_map.values(), key=lambda s: s["system_name"])


# ---------------------------------------------------------------------------
# Report Generation Endpoints
# ---------------------------------------------------------------------------

def _no_fetch(url: str, *args, **kwargs):
    """WeasyPrint's resource fetcher for reports, which are self-contained: nothing is fetched,
    so text a user typed can never make the renderer read a file or call out."""
    raise ValueError(f"Report resources are not fetched: {url}")


# A system report's template by audience (``mode``): the technical report, or the executive briefing.
SYSTEM_REPORT_TEMPLATES = {"technical": "report/system_report.html", "executive": "report/system_report_ciso.html"}


def prepare_system_report(report: dict, mode: str) -> dict:
    """The report's data for its audience: the executive briefing adds its KPIs, kill chain,
    roadmap and summary (system_brief)."""
    from app.services import system_brief
    report["mode"] = mode
    if mode == "executive":
        report["brief"] = system_brief.brief(report)
    return report


@router.get("/api/inventory/systems/{system_id}/report")
def api_system_report(
    request: Request, system_id: str, user: CurrentUser, client_id: ActiveClient,
    mode: str = Query("executive", pattern="^(executive|technical)$"),
    format: str = Query("pdf", pattern="^(pdf|markdown)$"),
    classification: str = Query("Official"),
    include_devices: str = Query("1"),
    include_baselines: str = Query("1"),
    include_wazuh: str = Query("1"),
    baseline_id: List[str] = Query([]),
    techniques: str = Query("gaps", pattern="^(gaps|all|none)$"),
):
    """Generate a System report for the chosen baselines (``baseline_id``, repeated; all of them when
    none are named): ``mode`` technical (the full report) or executive (a two- or three-page CISO
    briefing). ``techniques`` picks which techniques get a detail entry in a technical report.
    ``include_wazuh`` adds the Wazuh devices' vulnerabilities and hardening, when the system
    has such devices."""
    import os
    from datetime import datetime
    from app.services.report_generator import CLASSIFICATION_OPTIONS

    if classification not in CLASSIFICATION_OPTIONS:
        classification = CLASSIFICATION_OPTIONS[0]

    # Parse query parameters
    include_devices_flag = include_devices == "1"
    include_baselines_flag = include_baselines == "1"

    report_data = build_system_report_data(
        system_id, include_devices=include_devices_flag, client_id=client_id,
        baseline_ids=[b for b in baseline_id if b], techniques=techniques if mode == "technical" else "none",
        include_wazuh=include_wazuh == "1",
    )
    if not report_data:
        raise HTTPException(status_code=404, detail="System not found")

    report_data["classification"] = classification
    report_data["include_devices"] = include_devices_flag
    report_data["include_baselines"] = include_baselines_flag and bool(report_data["baselines"])
    prepare_system_report(report_data, mode)

    safe_name = report_data["system"]["name"].replace(" ", "_").replace("/", "_")[:30]
    level_tag = "ciso" if mode == "executive" else "technical"
    date_str = datetime.utcnow().strftime("%Y%m%d")

    if format == "markdown":
        md = (_generate_system_markdown if mode == "technical" else _generate_brief_markdown)(report_data, classification)
        filename = f"{date_str}-{safe_name}-{level_tag}.md"
        content = md.encode("utf-8")
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Length": str(len(content)),
            },
        )

    # PDF via WeasyPrint
    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    try:
        from weasyprint import HTML as WeasyprintHTML
        from jinja2 import Environment, FileSystemLoader
        env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
        template = env.get_template(SYSTEM_REPORT_TEMPLATES[mode])
        html_str = template.render(report=report_data)
        pdf_bytes = WeasyprintHTML(string=html_str, url_fetcher=_no_fetch).write_pdf()
    except ImportError:
        logger.error("WeasyPrint is not installed in this environment")
        raise HTTPException(status_code=500, detail="PDF generation requires WeasyPrint. Check server installation.")
    except Exception as exc:
        logger.exception(f"PDF generation failed: {exc}")
        raise HTTPException(status_code=500, detail="PDF generation failed. Check server logs.")

    filename = f"{date_str}-{safe_name}-{level_tag}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(pdf_bytes)),
        },
    )


@router.get("/api/inventory/cve/{cve_id}/report")
def api_cve_report(
    request: Request, cve_id: str, user: CurrentUser, client_id: ActiveClient,
    format: str = Query("pdf", pattern="^(pdf|markdown)$"),
    classification: str = Query("Official"),
    search: str = Query(""),
):
    """Generate a CVE Vulnerability Impact Audit Report."""
    import os
    from datetime import datetime
    from app.services.report_generator import CLASSIFICATION_OPTIONS

    if classification not in CLASSIFICATION_OPTIONS:
        classification = CLASSIFICATION_OPTIONS[0]

    report_data = build_cve_report_data(cve_id, search_filter=search, client_id=client_id)
    if not report_data:
        raise HTTPException(status_code=404, detail="CVE not found")

    report_data["classification"] = classification

    safe_cve = cve_id.replace("/", "_")
    date_str = datetime.utcnow().strftime("%Y%m%d")

    if format == "markdown":
        md = _generate_cve_markdown(report_data, classification)
        filename = f"{date_str}-{safe_cve}-audit.md"
        content = md.encode("utf-8")
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Length": str(len(content)),
            },
        )

    # PDF via WeasyPrint
    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    try:
        from weasyprint import HTML as WeasyprintHTML
        from jinja2 import Environment, FileSystemLoader
        env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
        template = env.get_template("report/cve_report.html")
        html_str = template.render(report=report_data)
        pdf_bytes = WeasyprintHTML(string=html_str).write_pdf()
    except ImportError:
        logger.error("WeasyPrint is not installed in this environment")
        raise HTTPException(status_code=500, detail="PDF generation requires WeasyPrint. Check server installation.")
    except Exception as exc:
        logger.exception(f"PDF generation failed: {exc}")
        raise HTTPException(status_code=500, detail="PDF generation failed. Check server logs.")

    filename = f"{date_str}-{safe_cve}-audit.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(pdf_bytes)),
        },
    )


@router.get("/api/baselines/{baseline_id}/report")
def api_baseline_report(
    request: Request, baseline_id: str, user: CurrentUser, client_id: ActiveClient,
    mode: str = Query("executive", pattern="^(executive|technical)$"),
    format: str = Query("pdf", pattern="^(pdf|markdown)$"),
    classification: str = Query("Official"),
):
    """Generate a Baseline Assurance Report — PDF or Markdown."""
    import os
    from datetime import datetime
    from app.services.report_generator import CLASSIFICATION_OPTIONS

    if classification not in CLASSIFICATION_OPTIONS:
        classification = CLASSIFICATION_OPTIONS[0]

    report_data = build_baseline_report_data(baseline_id, client_id=client_id)
    if not report_data:
        raise HTTPException(status_code=404, detail="Baseline not found")

    report_data["classification"] = classification
    report_data["audience_level"] = "CISO" if mode == "executive" else "Technical"

    safe_name = report_data["baseline_name"].replace(" ", "_").replace("/", "_")[:30]
    level_tag = "ciso" if mode == "executive" else "technical"
    date_str = datetime.utcnow().strftime("%Y%m%d")

    if format == "markdown":
        md = _generate_baseline_markdown(report_data, classification)
        filename = f"{date_str}-{safe_name}-{level_tag}.md"
        content = md.encode("utf-8")
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Length": str(len(content)),
            },
        )

    # PDF via WeasyPrint
    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    try:
        from weasyprint import HTML as WeasyprintHTML
        from jinja2 import Environment, FileSystemLoader
        env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
        template = env.get_template("report/baseline_report.html")
        html_str = template.render(report=report_data)
        pdf_bytes = WeasyprintHTML(string=html_str).write_pdf()
    except ImportError:
        logger.error("WeasyPrint is not installed in this environment")
        raise HTTPException(status_code=500, detail="PDF generation requires WeasyPrint. Check server installation.")
    except Exception as exc:
        logger.exception(f"PDF generation failed: {exc}")
        raise HTTPException(status_code=500, detail="PDF generation failed. Check server logs.")

    filename = f"{date_str}-{safe_name}-{level_tag}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(pdf_bytes)),
        },
    )


# ---------------------------------------------------------------------------
# Markdown generation helpers
# ---------------------------------------------------------------------------

def _md(value) -> str:
    """A value safe inside a Markdown table cell."""
    return str(value if value not in (None, "") else "—").replace("|", "\\|").replace("\n", " ")


def _md_date(value) -> str:
    return value.strftime("%Y-%m-%d") if value else "date not recorded"


def _md_coverage_line(c: dict) -> str:
    """One thing covering a technique, as '- **Rule added 2026-10-01** by alice — name (where) · state'."""
    by = f" by {c['by']}" if c.get("by") else ""
    where = f" at {c['destination']}" if c.get("destination") else ""
    bits = [c["flag"]] if c.get("flag") else []
    if c.get("score") is not None:
        bits.append(f"rule score {c['score']}%")
    if c.get("note"):
        bits.append(c["note"])
    if c.get("url"):
        bits.append(c["url"])
    tail = f" · {' · '.join(bits)}" if bits else ""
    return f"- **{c['label']} added {_md_date(c.get('added'))}**{by} — {c['name']}{where}{tail}"


def _wazuh_markdown(w: dict, hardening: list) -> List[str]:
    """The Markdown report's Vulnerabilities and Hardening sections: Wazuh's findings on the system's Wazuh
    devices (inventory_engine.system_wazuh_report), and its CIS benchmark results by policy."""
    plural = lambda n, word: f"{n} {word}{'' if n == 1 else 's'}"  # noqa: E731
    by_severity = ", ".join(f"{n} {s.lower()}" for s, n in w["by_severity"].items())
    lines = ["## Vulnerabilities", "",
             f"Wazuh's findings on the system's {plural(w['devices'], 'Wazuh device')}: {w['vulnerabilities']} in all "
             f"({by_severity}), {w['kev']} known exploited, on {plural(w['affected'], 'device')}. A finding Wazuh no "
             "longer reports is left out.", ""]
    if w["top"]:
        lines += [f"### CVEs on most devices ({len(w['top'])} of {w['distinct']})", "",
                  "| CVE | Severity | CVSS | Devices | Known exploited | Packages |",
                  "|-----|----------|------|---------|-----------------|----------|"]
        for v in w["top"]:
            lines.append(f"| {_md(v['cve_id'])} | {_md(v['severity'])} | {v['cvss'] if v['cvss'] is not None else '—'} | "
                         f"{v['devices']} | {'Yes' if v['kev'] else 'No'} | {_md(', '.join(v['packages']))} |")
        lines.append("")
    lines += ["### By device", "",
              "| Device | Agent | Critical | High | Medium | Low | Known exploited |",
              "|--------|-------|----------|------|--------|-----|-----------------|"]
    for d in w["devices_list"]:
        s = d["by_severity"]
        lines.append(f"| {_md(d['name'])} | {_md(d['status'].capitalize() or 'Unknown')} | {s['Critical']} | {s['High']} | "
                     f"{s['Medium']} | {s['Low']} | {d['kev']} |")
    lines += ["", "## Hardening", ""]
    if not hardening:
        return lines + ["No CIS benchmark results yet: Wazuh hasn't run a policy on these devices.", ""]
    lines += ["Each CIS benchmark policy Wazuh ran on the system's Wazuh devices: the average and lowest score, and the "
              "checks most devices fail, with their CIS ids.", "",
              "| Policy | Devices | Average score | Lowest | Failing checks |",
              "|--------|---------|---------------|--------|----------------|"]
    for p in hardening:
        lowest = f"{p['worst_score']}% ({_md(p['worst'])})" if p.get("worst_score") is not None else "—"
        lines.append(f"| {_md(p['name'] or p['policy_id'])} | {p['devices']} | {p['avg_score']}% | {lowest} | {p['total_failing']} |")
    lines.append("")
    for p in hardening:
        if not p["failing"]:
            continue
        lines += [f"### {_md(p['name'] or p['policy_id'])}: checks most devices fail", "",
                  "| CIS | Check | Devices failing |", "|-----|-------|-----------------|"]
        for c in p["failing"]:
            lines.append(f"| {_md(', '.join(c['cis_ids']))} | {_md(c['title'])} | {c['failing']} of {c['devices']} |")
        lines.append("")
    return lines


def _generate_brief_markdown(data: dict, classification: str) -> str:
    """The executive briefing as Markdown: the same sections and figures as its PDF
    (report/system_report_ciso.html), the coverage trend as each baseline's first and latest week."""
    b = data["brief"]
    sys = data["system"]
    lines = [f"<!-- {classification} -->", "", f"# {sys['name']} — Executive / CISO briefing", "",
             f"**Classification:** {classification}"]
    if sys.get("classification"):
        lines.append(f"**System classification:** {sys['classification']}")
    lines += [f"**Generated:** {data['generated_at']}",
              *([f"**Rules last synced:** {data['rules_synced']}"] if data.get("rules_synced") else []),
              "**Audience:** Executive / CISO"]
    if data.get("include_baselines"):
        names = ", ".join(x["name"] for x in data["baselines"])
        lines.append(f"**Baselines:** {'All — ' if data.get('all_baselines') else ''}{names}")
    lines += ["", "---", "", "## Risk posture", "",
              "| " + " | ".join(k["label"] for k in b["kpis"]) + " |",
              "|" + "---|" * len(b["kpis"]),
              "| " + " | ".join(f"{_md(k['value'])} ({_md(k['sub'])})" for k in b["kpis"]) + " |", "",
              " ".join(b["summary"]), ""]
    if data["coverage_undefined"]:
        lines += ["> No SIEM coverage destinations are set for this system, so coverage is not scored.", ""]

    if data.get("include_baselines"):
        if data.get("trend"):
            first, last = {}, {}
            for p in data["trend"]:
                first.setdefault(p["baseline_name"], p)
                last[p["baseline_name"]] = p
            lines += ["### Coverage trend", ""]
            lines += [f"- {name}: {first[name]['covered']}% on {first[name]['day']:%Y-%m-%d}, "
                      f"{last[name]['covered']}% on {last[name]['day']:%Y-%m-%d}" for name in last]
            lines.append("")
        lines += ["## Threat exposure", "",
                  "| Baseline | Techniques | Covered | No coverage | Known gaps | N/A | Coverage | Effective |",
                  "|----------|------------|---------|-------------|------------|-----|----------|-----------|"]
        scored = not data["coverage_undefined"]
        for x in data["baselines"]:
            bt = x["totals"]
            lines.append(f"| {_md(x['name'])} | {bt['total']} | {bt['covered']} | {bt['none']} | {bt['gap']} | {bt['na']} | "
                         f"{x['coverage_pct'] if scored else '—'}{'%' if scored else ''} | "
                         f"{x['effective_pct'] if scored else '—'}{'%' if scored else ''} |")
        lines += ["", "### Kill-chain coverage", "",
                  "| Tactic | Techniques | Covered | No coverage | Known gaps | N/A | Effective |",
                  "|--------|------------|---------|-------------|------------|-----|-----------|"]
        pct = lambda v: "—" if not scored or v is None else f"{v}%"  # noqa: E731
        for r in b["tactics"]:
            lines.append(f"| {_md(r['tactic'])} | {r['total']} | {r['covered']} | {r['none']} | {r['gap']} | {r['na']} | "
                         f"{pct(r['effective_pct'])} |")
        lines += ["", "## Remediation roadmap", "",
                  "Quick wins first (operational blockers, no new engineering), then the detections to build.", ""]
        if b["roadmap"]:
            lines += ["| # | Action | Effort | Impact |", "|---|--------|--------|--------|"]
            for i, a in enumerate(b["roadmap"], 1):
                effort = "Quick win" if a["kind"] == "quick" else "Engineering"
                lines.append(f"| {i} | **{_md(a['title'])}** — {_md(a['detail'])} | {effort} | {_md(a['impact'])} |")
        else:
            lines.append("Nothing to remediate: every technique is covered by rules that work, or accepted with a reason "
                         "that isn't due for review.")
        lines.append("")

    if data.get("include_devices"):
        lines += ["## Device & vulnerability posture", ""]
        if data["total_hosts"]:
            lines += ["| Devices | Clean | At risk | Monitored | Unique CVEs |", "|---|---|---|---|---|",
                      f"| {data['total_hosts']} | {data['green_hosts']} | {data['red_hosts']} | {data['amber_hosts']} | "
                      f"{data['total_cves']} |", ""]
        if not data["total_cves"]:
            lines.append(f"No known exploited vulnerability matched on {sys['name']}'s {data['total_hosts']} devices."
                         if data["total_hosts"] else f"No devices are recorded on {sys['name']}.")
        else:
            lines += ["| CVE | Vulnerability | At risk | Monitored | Ransomware |", "|---|---|---|---|---|"]
            for cve in data["top5_cves"]:
                lines.append(f"| {cve['cve_id']} | {_md(cve['vulnerability_name'][:70])} | {len(cve.get('hosts_red', []))} | "
                             f"{len(cve.get('hosts_amber', []))} | {'Yes' if cve.get('known_ransomware') else 'No'} |")
        lines.append("")
    if data.get("wazuh"):
        w = data["wazuh"]
        by = ", ".join(f"{n} {s.lower()}" for s, n in w["by_severity"].items())
        lines += [f"Wazuh reports {w['vulnerabilities']} findings ({by}) on {w['affected']} of the system's {w['devices']} "
                  f"Wazuh devices, {w['kev']} known exploited.", ""]
    return "\n".join(lines)


def _generate_system_markdown(data: dict, classification: str) -> str:
    """Generate a Markdown system report: the same sections and figures as the PDF."""
    mode = data.get("mode", "executive")
    sys = data["system"]
    t = data["totals"]
    scored = t["total"] - t["na"]
    show_baselines = data.get("include_baselines")
    lines = [
        f"<!-- {classification} -->",
        "",
        f"# {sys['name']} — {'Technical deep dive' if mode == 'technical' else 'CISO executive summary'}",
        "",
        f"**Classification:** {classification}",
    ]
    if sys.get("classification"):
        lines.append(f"**System classification:** {sys['classification']}")
    lines += [
        f"**Generated:** {data['generated_at']}",
        *([f"**Rules last synced:** {data['rules_synced']}"] if data.get("rules_synced") else []),
        f"**Audience:** {'Technical / Engineer' if mode == 'technical' else 'Executive / CISO'}",
    ]
    if show_baselines:
        names = ", ".join(b["name"] for b in data["baselines"])
        lines.append(f"**Baselines:** {'All — ' if data.get('all_baselines') else ''}{names}")
    if sys.get("description"):
        lines += ["", sys["description"]]
    lines += ["", "---", "", "## Executive summary", ""]

    if show_baselines:
        covered = "—" if data["coverage_pct"] is None else f"{data['coverage_pct']}% ({t['covered']} of {scored} scored)"
        effective = "—" if data["effective_pct"] is None else f"{data['effective_pct']}% ({t['effective']} of {scored} scored)"
        lines += [
            data["narrative"],
            "",
            "| Covered | Effective | Techniques | No coverage | Known gaps | Unmapped | Not counted |",
            "|---------|-----------|------------|-------------|------------|----------|-------------|",
            f"| {covered} | {effective} | {t['total']} | {t['none']} | {t['gap']}"
            + (f" ({t['partial']} partial coverage)" if t.get("partial") else "") + f" | {t['unmapped']} | {t['uncounted']} |",
            "",
        ]
        if t.get("not_effective"):
            lines += [f"> Effective leaves out {t['not_effective']} technique{'s' if t['not_effective'] != 1 else ''} "
                      "covered only by rules that can't work now (a Rule Monitoring error, or a field they match on "
                      "missing or empty).", ""]
        if data["coverage_undefined"]:
            lines += ["> No SIEM coverage destinations are set for this system, so Covered is not scored.", ""]

    if data.get("include_devices"):
        lines += [
            "| Metric | Value |",
            "|--------|-------|",
            f"| Total devices | {data['total_hosts']} |",
            f"| Unique CVEs | {data['total_cves']} |",
            f"| At Risk (Red) | {data['red_hosts']} |",
            f"| Monitored (Amber) | {data['amber_hosts']} |",
            f"| Blind Spots (Grey) | {data.get('grey_hosts', 0)} |",
            f"| Clean (Green) | {data['green_hosts']} |",
            f"| Coverage ratio | {data['coverage_ratio']}% |",
            "",
        ]

    if show_baselines:
        lines += [
            "## Baselines",
            "",
            "| Baseline | Techniques | Covered | No coverage | Known gaps | N/A | Coverage | Effective |",
            "|----------|------------|---------|-------------|------------|-----|----------|-----------|",
        ]
        for b in data["baselines"]:
            bt = b["totals"]
            lines.append(f"| {_md(b['name'])} | {bt['total']} | {bt['covered']} | {bt['none']} | {bt['gap']} | "
                         f"{bt['na']} | {b['coverage_pct']}% | {b['effective_pct']}% |")
        lines.append("")

        lines += ["## Priority gaps", ""]
        if data["priority_gaps"]:
            lines += ["| Priority | Technique | ATT&CK | Baseline | Status | Reason |",
                      "|----------|-----------|--------|----------|--------|--------|"]
            for g in data["priority_gaps"]:
                ids = ", ".join(a["id"] for a in g["attack"])
                lines.append(f"| {_md(g['priority_label'] or 'Not set')} | {_md(g['title'])} | {_md(ids)} | "
                             f"{_md(g['baseline_name'])} | {g['status_label']} | {_md(g['mark_reason'])} |")
        else:
            lines.append("No technique in the selected baselines is without coverage.")
        lines.append("")

        lines += ["## Coverage by SIEM", ""]
        if data["siem_coverage"]:
            lines += ["| Destination | In SIEM coverage | Rules | Techniques mapped | Techniques covered |",
                      "|-------------|------------------|-------|-------------------|--------------------|"]
            for s in data["siem_coverage"]:
                lines.append(f"| {_md(s['name'])} | {'Yes' if s['counted'] else 'No'} | {s['rules']} | "
                             f"{s['mapped']} | {s['covering']} |")
        else:
            lines.append("No rules are mapped and no SIEM coverage destinations are set.")
        lines.append("")
        if data["uncounted_mappings"]:
            lines += ["### Rules that don't count", "",
                      "These rules are mapped, but are disabled, or sit where this system is not measured, so they do "
                      "not count as coverage.", "",
                      "| Rule | Why | Destination | Technique | Baseline | Added |",
                      "|------|-----|-------------|-----------|----------|-------|"]
            for u in data["uncounted_mappings"]:
                lines.append(f"| {_md(u['rule'])} | {_md(u['why'])} | {_md(u['destination'])} | {_md(u['technique'])} | "
                             f"{_md(u['baseline'])} | {_md_date(u['added'])} |")
            lines.append("")

        if data.get("rule_health"):          # #80
            from app.services.rule_issues import report_rule_health_markdown
            lines += report_rule_health_markdown(data["rule_health"], data.get("rules_synced") or "", mode == "technical")

        if data.get("trend"):
            # The weeks where a baseline's figures changed (and its first), newest first.
            last, changed = {}, []
            for p in data["trend"]:
                figures = (p["green"], p["amber"], p["red"], p["grey"])
                if last.get(p["baseline_id"]) != figures:
                    changed.append(p)
                last[p["baseline_id"]] = figures
            lines += ["## Coverage trend", "",
                      "Each baseline's coverage at the end of each week, from this system's history. "
                      "Weeks where nothing changed are left out.", "",
                      "| Week ending | Baseline | Coverage | Covered | Known gaps | No coverage | N/A |",
                      "|-------------|----------|----------|---------|------------|-------------|-----|"]
            for p in sorted(changed, key=lambda p: p["day"], reverse=True):
                lines.append(f"| {p['day']:%Y-%m-%d} | {_md(p['baseline_name'])} | {p['covered']}% | {p['green']} | "
                             f"{p['amber']} | {p['red']} | {p['grey']} |")
            lines.append("")

    if data.get("top5_cves") and data.get("include_devices"):
        lines += [
            "## Top 5 critical CVEs",
            "",
            "| CVE ID | Vulnerability | At Risk | Monitored | Blind Spots | Ransomware |",
            "|--------|---------------|---------|-----------|-------------|------------|",
        ]
        for cve in data["top5_cves"]:
            rw = "Yes" if cve.get("known_ransomware") else "No"
            lines.append(
                f"| {cve['cve_id']} | {cve['vulnerability_name'][:60]} | "
                f"{len(cve.get('hosts_red', []))} | {len(cve.get('hosts_amber', []))} | "
                f"{len(cve.get('hosts_grey', []))} | {rw} |"
            )
        lines.append("")

    if data.get("include_devices"):
        lines += [
            "## Device status summary",
            "",
            "| Device | IP | OS | Status | CVEs | At Risk | Monitored |",
            "|--------|----|----|--------|------|---------|-----------|",
        ]
        for h in data.get("host_rows", []):
            status = {"green": "Clean", "amber": "Monitored", "red": "At Risk", "grey": "Blind Spot"}.get(h["rag"], h["rag"])
            lines.append(
                f"| {h['name']} | {h['ip']} | {h['os'][:30]} | {status} | "
                f"{h['cve_count']} | {h['red_count']} | {h['amber_count']} |"
            )
        lines.append("")

    if data.get("wazuh"):
        lines += _wazuh_markdown(data["wazuh"], data.get("hardening") or [])

    if mode == "technical" and show_baselines:
        lines += ["## Coverage matrix", ""]
        for b in data["baselines"]:
            lines += [f"### {b['name']}", ""]
            if b.get("description"):
                lines += [f"_{b['description']}_", ""]
            tactic = None
            for tech in (x for x in data["techniques"] if x["baseline_id"] == b["id"]):
                if tech["tactic"] != tactic:
                    tactic = tech["tactic"]
                    lines += ["", f"#### {tactic or 'Unassigned'}", "",
                              "| # | Technique | ATT&CK | Priority | Status | Covered by |",
                              "|---|-----------|--------|----------|--------|------------|"]
                by = [f"{n} (not effective)" if n in tech["not_effective_rule_names"] else n for n in tech["rule_names"]]
                by += [f"{u['name']} ({u['why']})" for u in tech["uncounted_rules"]]
                by += [f"{c['label']}: {c['name']}" for c in tech["coverage"] if c["flag"] == "Non-alerting"]
                if tech["status"] in ("amber", "grey"):
                    by = [tech["mark_reason"]] + by
                status = tech["status_label"] + (" (non-alerting)" if tech["non_alerting"] else "") \
                    + (" (not effective)" if tech["not_effective"] else "")
                lines.append(f"| {tech['number'] or ''} | {_md(tech['title'])} | "
                             f"{_md(', '.join(a['id'] for a in tech['attack']))} | {_md(tech['priority_label'])} | "
                             f"{status} | {_md('; '.join(n for n in by if n))} |")
            lines.append("")

        if data["detailed_techniques"]:
            lines += ["## Technique detail", ""]
            if data["technique_scope"] == "gaps":
                lines += ["_Techniques with no coverage or a known gap._", ""]
            for tech in data["detailed_techniques"]:
                facts = [f"**Status:** {tech['status_label']}" + (" (non-alerting)" if tech["non_alerting"] else "")
                         + (" (not effective)" if tech["not_effective"] else "")]
                if tech["priority_label"]:
                    facts.append(f"**Priority:** {tech['priority_label']}")
                if tech["category_label"]:
                    facts.append(f"**Category:** {tech['category_label']}")
                facts += [f"**Tactic:** {tech['tactic'] or 'Unassigned'}", f"**Baseline:** {tech['baseline_name']}"]
                if tech["evidence_score"] is not None:
                    facts.append(f"**Strongest rule:** {tech['evidence_rule']} ({tech['evidence_score']}%)")
                lines += [f"### {tech['title']}", "", " · ".join(facts), ""]
                if tech["description"]:
                    lines += [tech["description"], ""]
                lines += ["**Coverage**", ""]
                lines += [_md_coverage_line(c) for c in tech["coverage"]] or ["Nothing covers this technique yet."]
                lines += ["", "**MITRE ATT&CK**", ""]
                lines += [f"- {a['id']} {a['name']}".rstrip() + (f" ({a['tactic']})" if a["tactic"] else "")
                          for a in tech["attack"]] or ["No MITRE techniques mapped to this technique."]
                lines.append("")

    if mode == "technical" and data.get("all_cves") and data.get("include_devices"):
        lines += ["## CVE breakdown (technical detail)", ""]
        for cve in data["all_cves"]:
            lines.append(f"### {cve['cve_id']}")
            lines.append(f"_{cve.get('vulnerability_name', '')}_")
            lines.append("")
            if cve.get("techniques"):
                lines.append("**MITRE techniques:** " + ", ".join(f"`{t['id']}`" for t in cve["techniques"]))
                lines.append("")
            lines.append("| Host | IP | Status | Active rules |")
            lines.append("|------|----|--------|-------------|")
            for h in cve.get("hosts_red", []):
                lines.append(f"| {h['name']} | {h['ip']} | At Risk | — |")
            for h in cve.get("hosts_amber", []):
                rules = ", ".join(h.get("rule_names", [])) or "—"
                lines.append(f"| {h['name']} | {h['ip']} | Monitored | {rules} |")
            for h in cve.get("hosts_grey", []):
                reason = h.get("blind_spot_reason", "")[:40] or "—"
                lines.append(f"| {h['name']} | {h['ip']} | Blind Spot | {reason} |")
            lines.append("")

    lines += [
        "---",
        f"*{classification} — Report generated by TIDE — Threat Informed Detection Engine*",
    ]
    return "\n".join(lines)


def _generate_cve_markdown(data: dict, classification: str) -> str:
    """Generate a Markdown CVE audit report."""
    lines = [
        f"<!-- {classification} -->",
        "",
        f"# {data['cve_id']} — CVE vulnerability impact audit",
        "",
        f"**Classification:** {classification}",
        f"**Generated:** {data['generated_at']}",
        *([f"**Rules last synced:** {data['rules_synced']}"] if data.get("rules_synced") else []),
        f"**Vulnerability:** {data.get('vulnerability_name', '')}",
        "",
        "---",
        "",
        "## Impact summary",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Affected systems | {data['total_systems']} |",
        f"| Affected hosts | {data['total_hosts']} |",
        f"| At Risk hosts | {data['red_count']} |",
        f"| Monitored hosts | {data['amber_count']} |",
        f"| Blind Spot hosts | {data.get('grey_count', 0)} |",
        f"| Detection rules | {len(data.get('detections', []))} |",
        f"| MITRE techniques | {len(data.get('techniques', []))} |",
        "",
    ]

    # Info
    lines += [
        "## CVE details",
        "",
        f"- **Vendor / product:** {data.get('vendor_project', '')} / {data.get('product', '')}",
        f"- **Date added:** {data.get('date_added', '')}",
        f"- **Due date:** {data.get('due_date', '')}",
        f"- **Ransomware:** {'Yes' if data.get('known_ransomware') else 'No'}",
    ]
    if data.get("short_description"):
        lines.append(f"- **Description:** {data['short_description']}")
    if data.get("notes"):
        lines.append(f"- **Required action:** {data['notes']}")
    lines.append("")

    # MITRE Techniques
    if data.get("techniques"):
        lines += [
            "## MITRE ATT&CK techniques",
            "",
            "| Technique | Name | Detection | Rule count |",
            "|-----------|------|-----------|------------|",
        ]
        for t in data["techniques"]:
            status = "Covered" if t.get("has_detection") else "Gap"
            lines.append(f"| `{t['id']}` | {t.get('name', '—')} | {status} | {t.get('rule_count', 0)} |")
        lines.append("")

    # Detection Rules
    if data.get("detections"):
        lines += [
            "## Applied detection rules",
            "",
            "| Rule / reference | Note | Source |",
            "|-----------------|------|--------|",
        ]
        for d in data["detections"]:
            lines.append(f"| {d.get('rule_ref', '—')} | {d.get('note', '—')} | {d.get('source', '—')} |")
        lines.append("")

    # Impact Matrix
    if data.get("grouped_systems"):
        lines += ["## Impact matrix — affected systems & hosts", ""]
        for sys in data["grouped_systems"]:
            lines.append(f"### {sys['system_name']}")
            lines.append("")
            lines.append("| Hostname | IP | OS | Status | Active rules |")
            lines.append("|----------|----|----|--------|-------------|")
            for h in sys["hosts"]:
                if h.get("status") == "grey":
                    status = "Blind Spot"
                elif h.get("status") == "red":
                    status = "At Risk"
                else:
                    status = "Monitored"
                rules = ", ".join(h.get("rule_names", [])) or "—"
                lines.append(f"| {h['name']} | {h['ip']} | {h.get('os', '')[:25]} | {status} | {rules} |")
            lines.append("")

    lines += [
        "---",
        f"*{classification} — Report generated by TIDE — Threat Informed Detection Engine*",
    ]
    return "\n".join(lines)


def _generate_baseline_markdown(data: dict, classification: str) -> str:
    """Generate a Markdown baseline assurance report."""
    audience = data.get("audience_level", "Technical")
    lines = [
        f"<!-- {classification} -->",
        "",
        f"# {data['baseline_name']} — Baseline assurance report",
        "",
        f"**Classification:** {classification}",
        f"**Generated:** {data['generated_at']}",
        f"**Audience:** {audience}",
        "",
    ]
    if data.get("description"):
        lines += [f"> {data['description']}", ""]

    lines += [
        "---",
        "",
        "## Executive summary",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Techniques | {data['total_steps']} |",
        f"| Mapped ATT&CK techniques | {data['total_techniques']} |",
        "",
        "A template carries no coverage: each system it is applied to gets its own copy, "
        "and that system's report shows how its copy is covered.",
        "",
    ]

    if data.get("steps"):
        lines += [
            "## Baseline definition — tactic steps",
            "",
            "| # | Title | Tactic | Techniques | Detections |",
            "|---|-------|--------|------------|------------|",
        ]
        for s in data["steps"]:
            techs = ", ".join(f"`{t['technique_id']}`" for t in s.get("techniques", [])) or "—"
            dets = ", ".join(d.get("rule_ref") or d.get("note", "—") for d in s.get("detections", [])) or "None"
            lines.append(f"| {s['step_number']} | {s['title']} | {s.get('tactic', '—')} | {techs} | {dets} |")
        lines.append("")

    lines += [
        "---",
        f"*{classification} — Report generated by TIDE — Threat Informed Detection Engine*",
    ]
    return "\n".join(lines)
