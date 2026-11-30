"""
Management Hub API endpoints for TIDE v4.0.0.
Centralized admin area for Clients, SIEM Inventory, Users, and Permissions.
All endpoints require ADMIN role.
"""

import logging
import threading
import uuid as _uuid
from html import escape as _esc

from jinja2.utils import htmlsafe_json_dumps
from typing import Optional

import requests as http_requests
from fastapi import APIRouter, Request, Form, File, UploadFile
from fastapi.responses import HTMLResponse, Response

from app.services.icons import (close_button as _close_button, icon as _icon, icon_text as _icon_text,
                                empty_state as _empty_state, more_button as _more_button)
from app.api.deps import (DbDep, ClientAdmin, RequireAdmin, RequireSuperadmin, ActiveClient, admin_client_ids,
                          can_manage_user, require_client_member, require_manageable_user)
from app.services import errors, siem_kinds, tls, wazuh
from app.services.log_context import audit_admin

from app.log import (baseline_label, client_label, connector_label, gitlab_label, keycloak_label, siem_label,
                     system_label, user_label)

logger = logging.getLogger(__name__)


def _form_tls_verify(form) -> Optional[bool]:
    """The integration form's "Verify TLS certificate" box, or None when the form has no such field."""
    value = form.get("tls_verify")
    return None if value is None else str(value).lower() in ("true", "on", "1")

# ---------------------------------------------------------------------------
# In-memory move-task tracker (async move system)
# ---------------------------------------------------------------------------
_move_tasks: dict = {}   # task_id -> { status, message, client_id, result }

router = APIRouter(prefix="/api/management", tags=["management"])


# ---------------------------------------------------------------------------
# Live Kibana space lookup, cached. Used to validate operator input on the
# Add-SIEM-to-tenant form so a typo'd space name (e.g. "production" vs the
# actual "default" or "one") is rejected before it lands in client_siem_map
# and silently breaks every subsequent sync. 60-second TTL is plenty short
# for operator workflows and stops a flapping Kibana from slowing the UI.
# ---------------------------------------------------------------------------
_KIBANA_SPACES_CACHE: dict = {}  # siem_id -> (expiry_epoch, set[str] | None)
_KIBANA_SPACES_TTL = 60.0


# ---------------------------------------------------------------------------
# API token normalisation. Operator-visible failure mode: pasting the API key
# from Kibana sometimes brings along the literal ``ApiKey `` prefix, a
# trailing newline from a wrapped terminal, or whitespace from a copy-paste
# out of a JSON viewer. Any of those silently 401s every request because the
# Authorization header becomes ``ApiKey ApiKey <token>`` or ``ApiKey <token>\n``.
# Normalise on every read of the form so the column always holds the bare
# base64 string. Returns ``(token, error_message_or_None)``.
# ---------------------------------------------------------------------------
def _normalize_api_token(raw: str) -> tuple[Optional[str], Optional[str]]:
    if raw is None:
        return None, None
    t = str(raw).strip()
    if not t:
        return None, None
    # Strip an accidentally-pasted ``ApiKey `` / ``Bearer `` prefix.
    low = t.lower()
    for prefix in ("apikey ", "bearer "):
        if low.startswith(prefix):
            t = t[len(prefix):].strip()
            low = t.lower()
    # Reject if there's any internal whitespace — that means the paste split
    # mid-token, or the operator pasted a JSON object instead of the encoded
    # field. Either way Kibana will 401, so fail loudly at save time.
    if any(ch.isspace() for ch in t):
        return None, (
            "API key contains internal whitespace. Paste only the single "
            "base64 'Encoded' value from Kibana → Stack Management → API keys, "
            "not the full JSON object or a wrapped multi-line string."
        )
    return t, None


def _list_kibana_spaces(db, siem_id: str) -> Optional[set]:
    """Return the set of space ids on this SIEM's Kibana, or ``None`` when
    discovery has nothing to offer (no creds, no persisted cache, and live
    lookup failed) -- caller should fail open and not block the operator.

    Thin wrapper around
    :func:`app.services.space_resolver.resolve_discoverable_spaces`
    that adds an in-memory TTL cache so chatty UI calls (the link-to-tenant
    form re-renders on every keystroke via HTMX) don't hit Kibana on every
    request. The resolver itself owns the persistent cache and the live
    lookup, keeping this code path in lock-step with what the sync
    orchestrator does (4.1.7 Phase B -- see
    ``app/services/space_resolver.py``).
    """
    import time as _time
    from app.services.space_resolver import (
        resolve_discoverable_spaces,
        REASON_NO_CREDS,
        REASON_LIVE_FAILED,
        REASON_NO_SPACES,
    )
    now = _time.time()
    cached = _KIBANA_SPACES_CACHE.get(siem_id)
    if cached and cached[0] > now:
        return cached[1]
    try:
        spaces, reason = resolve_discoverable_spaces(db, siem_id, allow_live=True)
    except Exception as exc:
        logger.warning(
            f"_list_kibana_spaces({siem_label(siem_id)}): resolver raised: {exc!r}"
        )
        spaces, reason = set(), "resolver_error"
    if not spaces and reason in (REASON_NO_CREDS, REASON_LIVE_FAILED, REASON_NO_SPACES):
        # Distinguish "we tried and Kibana said nothing" from "we never
        # tried" -- surfaces in logs only; callers see None either way.
        logger.info(
            f"_list_kibana_spaces({siem_label(siem_id)}): no spaces resolved (reason={reason})"
        )
    result: Optional[set] = spaces if spaces else None
    _KIBANA_SPACES_CACHE[siem_id] = (now + _KIBANA_SPACES_TTL, result)
    return result


def _match_space_id(candidate: str, available: set) -> Optional[str]:
    """Return canonical space id from ``available`` matching ``candidate``.

    Accept exact matches first. If none, accept a single case-insensitive
    match so operators aren't blocked by accidental capitalization.
    """
    c = (candidate or "").strip()
    if not c:
        return None
    if c in available:
        return c
    c_l = c.lower()
    folded = [s for s in available if str(s).strip().lower() == c_l]
    if len(folded) == 1:
        return folded[0]
    return None


# ---------------------------------------------------------------------------
# Tab partials -- HTMX tab switching
# ---------------------------------------------------------------------------

@router.get("/tab/clients", response_class=HTMLResponse)
def tab_clients(request: Request, db: DbDep, user: RequireAdmin, client_id: ActiveClient):
    """Clients tab partial for the management hub.

    Super-admins see every tenant; tenant admins only see clients they belong
    to (which always includes the active client).
    """
    from app.inventory_engine import count_systems, count_playbooks
    from app.services.tenant_manager import tenant_context_for
    if user.is_superadmin:
        clients = db.list_clients()
    else:
        allowed = set(db.get_user_client_ids(user.id))
        clients = [c for c in db.list_clients() if c["id"] in allowed]
    for c in clients:
        try:
            c["_siem_count"] = len(db.get_client_siems(c["id"]))
        except Exception:
            logger.exception("tab_clients: get_client_siems failed for client %s", client_label(c))
            c["_siem_count"] = 0
        try:
            c["_user_count"] = len(db.get_client_users(c["id"]))
        except Exception:
            logger.exception("tab_clients: get_client_users failed for client %s", client_label(c))
            c["_user_count"] = 0
        try:
            with tenant_context_for(c["id"]):
                c["_system_count"] = count_systems(client_id=c["id"])
                c["_baseline_count"] = count_playbooks(client_id=c["id"])
        except Exception:
            logger.exception("tab_clients: tenant counts failed for client %s", client_label(c))
            c["_system_count"] = 0
            c["_baseline_count"] = 0
    return _render_clients_tab(clients)


def _filter_users_for_admin(db, user, users):
    """Return only users that share a tenant with the requesting admin.

    Super-admins see everyone. Tenant admins see users who are members of any
    client they themselves administer.
    """
    if user.is_superadmin:
        return users
    admin_clients = {
        cid for cid, roles in (user.client_roles or {}).items()
        if any(r.upper() == "ADMIN" for r in roles)
    }
    if not admin_clients:
        return []
    return [
        u for u in users
        if admin_clients & set(db.get_user_client_ids(u["id"]))
    ]


@router.get("/tab/users", response_class=HTMLResponse)
def tab_users(request: Request, db: DbDep, user: RequireAdmin, client_id: ActiveClient):
    """Users tab partial for the management hub."""
    return _refresh_users_tab(db, user=user, client_id=client_id)


def _refresh_users_tab(db, user=None, client_id: Optional[str] = None) -> str:
    """Re-render the management users tab after a mutation."""
    users = db.get_all_users()
    if user is not None:
        users = _filter_users_for_admin(db, user, users)
    all_roles = db.get_all_roles()
    starts = db.keycloak_defaults()
    for u in users:
        u["_kc_start"] = starts.get(u["id"], [])
        u["_roles"] = db.get_user_roles(u["id"], client_id=client_id)
        u["_client_ids"] = db.get_user_client_ids(u["id"])
        u["_manage"] = user is None or can_manage_user(db, user, u)
    if user is not None and not user.is_superadmin:
        # A client admin's checklist offers only the clients they administer.
        mine = admin_client_ids(user)
        clients = [c for c in db.list_clients() if c["id"] in mine]
    else:
        clients = db.list_clients()
    return _render_users_tab(users, all_roles, clients, current_user=user)


@router.post("/users", response_class=HTMLResponse)
async def mgmt_create_user(request: Request, db: DbDep, user: RequireAdmin, client_id: ActiveClient):
    """Create a local user from the management hub.

    The new user is assigned to the *active* client. Role assignment now happens
    per-tenant from the Client Detail page — the create form has no roles field.
    """
    form = await request.form()
    delete_source_after_promotion = str(
        form.get("delete_source_after_promotion") or ""
    ).lower() in {"1", "true", "on", "yes"}
    username = str(form.get("new_username", "")).strip()
    email = str(form.get("new_email", "")).strip() or None
    full_name = str(form.get("new_full_name", "")).strip() or None
    password = str(form.get("new_password", ""))
    # Roles are no longer assigned at creation time \u2014 they are managed per-tenant
    # from the Client Detail page.

    if not username or not password:
        return HTMLResponse(
            '<div hx-swap-oob="afterbegin:#toast-container">'
            '<div class="toast toast-warning">Username and password are required.</div></div>'
        )
    if len(password) < 8:
        return HTMLResponse(
            '<div hx-swap-oob="afterbegin:#toast-container">'
            '<div class="toast toast-warning">Password must be at least 8 characters.</div></div>'
        )
    existing = db.get_user_by_username(username)
    if existing:
        return HTMLResponse(
            '<div hx-swap-oob="afterbegin:#toast-container">'
            '<div class="toast toast-warning">Username already exists.</div></div>'
        )

    import bcrypt
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    uid = db.create_user(username=username, email=email, full_name=full_name,
                         password_hash=pw_hash, auth_provider="local")
    db.assign_user_to_client(uid, client_id, is_default=True)
    audit_admin("user_create", user, target_id=uid, target_username=username, client=client_id, roles=[])

    html = _refresh_users_tab(db, user=user, client_id=client_id)
    return HTMLResponse(
        f'<div hx-swap-oob="afterbegin:#toast-container">'
        f'<div class="toast toast-success">User \'{_esc(username)}\' created. Assign roles from the client detail page.</div></div>{html}'
    )


@router.post("/users/{user_id}/roles", response_class=HTMLResponse)
async def mgmt_update_user_roles(request: Request, user_id: str, db: DbDep,
                                  user: RequireAdmin, client_id: ActiveClient):
    """Update roles for a user in the *active* client only (which RequireAdmin makes one the
    caller administers); the user must be on it."""
    require_client_member(db, user, user_id, client_id)
    form = await request.form()
    roles = form.getlist("roles")
    db.set_user_roles(user_id, roles, client_id=client_id, grant_support=user.is_superadmin)
    audit_admin("role_change", user, target_id=user_id, client=client_id,
                roles=db.get_user_roles(user_id, client_id=client_id))
    return HTMLResponse(_refresh_users_tab(db, user=user, client_id=client_id))


@router.post("/users/{user_id}/toggle-active", response_class=HTMLResponse)
def mgmt_toggle_user_active(request: Request, user_id: str, db: DbDep,
                             user: RequireAdmin, client_id: ActiveClient):
    """Toggle user active status from the management hub (deps.can_manage_user). Not your own."""
    if user_id == user.id:
        return HTMLResponse(
            '<div hx-swap-oob="afterbegin:#toast-container">'
            '<div class="toast toast-warning">You cannot deactivate your own account.</div></div>'
            + _refresh_users_tab(db, user=user, client_id=client_id)
        )
    db_user = require_manageable_user(db, user, user_id)
    now_active = not db_user.get("is_active", True)
    db.update_user(user_id, is_active=now_active)
    if not now_active:
        db.end_user_sessions(user_id)   # reactivating means signing in again (#30)
    audit_admin("user_activate" if now_active else "user_deactivate", user, target_id=user_id,
                target_username=db_user.get("username"))
    return HTMLResponse(_refresh_users_tab(db, user=user, client_id=client_id))


@router.delete("/users/{user_id}", response_class=HTMLResponse)
def mgmt_delete_user(request: Request, user_id: str, db: DbDep, user: RequireAdmin):
    """Delete a user from the management hub (deps.can_manage_user)."""
    if user_id == user.id:
        return HTMLResponse(
            '<div hx-swap-oob="afterbegin:#toast-container">'
            '<div class="toast toast-warning">You cannot delete your own account.</div></div>'
        )
    target = require_manageable_user(db, user, user_id)
    db.delete_user(user_id)
    audit_admin("user_delete", user, target_id=user_id, target_username=target.get("username"))
    return HTMLResponse(_refresh_users_tab(db, user=user))


@router.post("/users/{user_id}/superadmin", response_class=HTMLResponse)
def mgmt_toggle_user_superadmin(request: Request, user_id: str, db: DbDep,
                                 user: RequireSuperadmin, client_id: ActiveClient):
    """Grant or revoke the platform-admin (superadmin) flag on a user.

    Only an existing super-admin may call this. Self-revoke is blocked so an
    operator cannot accidentally lock themselves out of the only platform-admin
    account. The flag is the platform-wide bypass — it grants visibility into
    every tenant and the SIEMs management tab — so changes are audit-logged.
    Added in 4.1.6.
    """
    from app.services.log_context import audit_log
    target = db.get_user_by_id(user_id)
    if not target:
        return HTMLResponse(
            '<div hx-swap-oob="afterbegin:#toast-container">'
            '<div class="toast toast-warning">User not found.</div></div>'
        )
    if user_id == user.id:
        return HTMLResponse(
            '<div hx-swap-oob="afterbegin:#toast-container">'
            '<div class="toast toast-warning">You cannot change your own platform-admin flag.</div></div>'
            + _refresh_users_tab(db, user=user, client_id=client_id)
        )
    new_value = not bool(target.get("is_superadmin"))
    db.set_user_superadmin(user_id, new_value)
    audit_log(
        "superadmin_grant" if new_value else "superadmin_revoke",
        actor_id=user.id, actor_username=user.username,
        target_id=user_id, target_username=target.get("username"),
    )
    logger.warning(
        f"Platform-admin {'granted to' if new_value else 'revoked from'} "
        f"{user_label(target)} by {user.username}"
    )
    toast = (
        '<div hx-swap-oob="afterbegin:#toast-container">'
        f'<div class="toast toast-success">Platform-admin '
        f'{"granted to" if new_value else "revoked from"} '
        f'{_esc(target.get("username") or user_id)}.</div></div>'
    )
    return HTMLResponse(toast + _refresh_users_tab(db, user=user, client_id=client_id))


@router.get("/tab/threat-intel", response_class=HTMLResponse)
def tab_threat_intel(request: Request, db: DbDep, user: RequireSuperadmin):
    """Retired in 5.0.0 — see Management → Connectors instead.

    Kept only so a legacy bookmark / HTMX poll renders a stable
    explanatory message instead of a 404. Migration 50 dropped the
    underlying ``opencti_inventory`` table.
    """
    return HTMLResponse(
        '<div class="text-secondary p-md">'
        'Threat Intel (legacy OpenCTI GraphQL) was retired in 5.0.0. '
        'Add OpenCTI with <strong>Add integration</strong> under '
        '<a href="/settings/management#mgmt-integrations" class="text-primary">Management → Integrations</a> '
        'instead.</div>'
    )


# ---------------------------------------------------------------------------
# Keycloak: the integration TIDE signs people in with (app.services.keycloak_config)
#
# There is one. Saving it first checks that its realm answers at the address TIDE calls, so a
# typo can't stop everyone signing in; a refusal is a 400 in plain text, which the dialog shows.
# ---------------------------------------------------------------------------

def _keycloak_realm_check(url: str, realm: str, verify) -> tuple:
    """Whether the Keycloak at ``url`` serves ``realm`` (its OpenID discovery document): (ok, message)."""
    import requests as _req
    discovery_url = f"{url.rstrip('/')}/realms/{realm}/.well-known/openid-configuration"
    try:
        resp = _req.get(discovery_url, timeout=8, verify=tls.verify_arg(verify))
    except Exception as exc:
        return False, errors.connection_failure("A", "Keycloak", exc)
    if resp.status_code == 200:
        return True, f"Realm '{realm}' discovered"
    if resp.status_code == 404:
        return False, errors.Failure(errors.A460, f"Realm '{realm}' not found")
    return False, errors.Failure(errors.answer_code("A", resp.status_code), f"HTTP {resp.status_code}")


def _form_refused(why: str) -> Response:
    """An integration dialog's save refused: a 400 in plain text, which the dialog (management.js
    submitTo) shows while it stays open."""
    return Response(why, status_code=400, media_type="text/plain")


@router.post("/keycloak/test-connection", response_class=HTMLResponse)
async def test_keycloak_connection(request: Request, db: DbDep, user: RequireSuperadmin):
    """Test a Keycloak via its OIDC discovery endpoint, at the address TIDE itself calls."""
    from starlette.concurrency import run_in_threadpool
    form = await request.form()
    kc_id = str(form.get("keycloak_id", "")).strip()
    url = str(form.get("internal_url", "")).strip() or str(form.get("url", "")).strip()
    realm = str(form.get("realm", "master")).strip() or "master"

    if not url:
        return HTMLResponse('<span class="badge badge-warning">URL is required</span>')

    # In a worker thread: an unreachable Keycloak must not hold up the rest of TIDE.
    ok, msg = await run_in_threadpool(_keycloak_realm_check, url, realm, _form_tls_verify(form))
    if kc_id:
        try:
            db.update_inventory_test_status("keycloak", kc_id, "pass" if ok else "fail", msg[:140])
        except Exception:
            pass
    if ok:
        return HTMLResponse(
            f'<span class="badge badge-success">Connected &mdash; realm <strong>{_esc(realm)}</strong> found</span>'
        )
    logger.warning(f"Keycloak test-connection failed: {msg}")
    return HTMLResponse(f'<span class="badge badge-danger">{_esc(msg)}</span>')


@router.post("/keycloak", response_class=HTMLResponse)
async def create_keycloak(request: Request, db: DbDep, user: RequireSuperadmin):
    """Add the Keycloak TIDE signs in with. Refused when there is one already, or when its realm
    doesn't answer."""
    from starlette.concurrency import run_in_threadpool
    from app.services import keycloak_config
    form = await request.form()
    label = str(form.get("label", "")).strip()
    url = str(form.get("url", "")).strip()
    internal_url = str(form.get("internal_url", "")).strip() or None
    realm = str(form.get("realm", "master")).strip() or "master"
    verify = bool(_form_tls_verify(form))

    if db.list_keycloak_inventory():
        return _form_refused("TIDE has its Keycloak already: edit that one instead.")
    if not label or not url:
        return _form_refused("Label and address are required.")
    ok, msg = await run_in_threadpool(_keycloak_realm_check, internal_url or url, realm, verify)
    if not ok:
        return _form_refused(f"Not saved: Keycloak didn't answer for realm '{realm}' at {internal_url or url} "
                                 f"({msg}). TIDE signs in with this Keycloak, so it is saved only once it answers.")

    created = db.create_keycloak_inventory_item(
        label=label, url=url, realm=realm, internal_url=internal_url,
        client_id_enc=str(form.get("client_id", "")).strip() or None,
        client_secret_enc=str(form.get("client_secret", "")).strip() or None, tls_verify=verify,
        pg_client_id=str(form.get("pg_client_id", "")).strip() or None,
        pg_client_secret=str(form.get("pg_client_secret", "")).strip() or None,
        used_for_signin=db.get_signin_keycloak() is None,
    )
    db.update_inventory_test_status("keycloak", created["id"], "pass", msg)
    keycloak_config.invalidate()
    logger.info(f"Keycloak instance created: {label} by {user.username}")
    return _integrations_response(request, db, f"Keycloak '{label}' added: TIDE signs in with it.")


@router.put("/keycloak/{keycloak_id}", response_class=HTMLResponse)
async def update_keycloak(request: Request, keycloak_id: str, db: DbDep, user: RequireSuperadmin):
    """Update the Keycloak. Blank client ID and secrets keep the stored ones. A change to where the
    Keycloak TIDE signs in with is (address, internal address, realm, TLS) is saved only once its
    realm answers there."""
    from starlette.concurrency import run_in_threadpool
    from app.services import keycloak_config
    existing = next((k for k in db.list_keycloak_inventory() if k["id"] == keycloak_id), None)
    if existing is None:
        return _form_refused("That Keycloak integration no longer exists.")
    form = await request.form()
    updates = {}
    for field in ("label", "url", "realm"):
        val = form.get(field)
        if val is not None and str(val).strip():
            updates[field] = str(val).strip()
    for field in ("internal_url", "pg_client_id"):      # blank clears them
        if form.get(field) is not None:
            updates[field] = str(form.get(field)).strip()
    for field, column in (("client_id", "client_id_enc"), ("client_secret", "client_secret_enc"),
                          ("pg_client_secret", "pg_client_secret_enc")):
        val = form.get(field)
        if val is not None and str(val).strip():
            updates[column] = str(val).strip()
    is_active = form.get("is_active")
    if is_active is not None:
        updates["is_active"] = str(is_active).lower() in ("true", "on", "1")
    if _form_tls_verify(form) is not None:
        updates["tls_verify"] = _form_tls_verify(form)

    after = {**existing, **updates}
    where = ("url", "internal_url", "realm", "tls_verify")
    if existing.get("used_for_signin") and any(after.get(f) != existing.get(f) for f in where):
        target = after.get("internal_url") or after["url"]
        ok, msg = await run_in_threadpool(_keycloak_realm_check, target, after["realm"], after.get("tls_verify"))
        if not ok:
            return _form_refused(f"Not saved: Keycloak didn't answer for realm '{after['realm']}' at {target} "
                                     f"({msg}). TIDE signs in with this Keycloak, so a change to where it is is "
                                     "saved only once it answers there.")
        db.update_inventory_test_status("keycloak", keycloak_id, "pass", msg)
    db.update_keycloak_inventory_item(keycloak_id, **updates)
    keycloak_config.invalidate()
    logger.info(f"Keycloak instance updated: {keycloak_label({'id': keycloak_id, 'label': updates.get('label')})} "
                f"by {user.username}")
    return _integrations_response(request, db)


def _role_mapping_body(request: Request, db, toast: str = "", kind: str = "success") -> HTMLResponse:
    """The Role mapping dialog's body (partials/keycloak_role_mapping.html), with a toast."""
    from app.services.database import KEYCLOAK_ROLES
    html = request.app.state.templates.env.get_template("partials/keycloak_role_mapping.html").render(
        mappings=db.list_keycloak_mappings(), clients=sorted(db.list_clients(), key=lambda c: (c.get("name") or "").lower()),
        roles=KEYCLOAK_ROLES, seen=db.seen_keycloak_names())
    return HTMLResponse(html + _toast_oob(toast, kind))


@router.get("/keycloak/role-mapping", response_class=HTMLResponse)
def keycloak_role_mapping(request: Request, db: DbDep, user: RequireSuperadmin):
    """Role mapping, from the Keycloak card's ⋮: the starting role each Keycloak group gives, and the
    clients, if any, it puts a new account on."""
    body = _role_mapping_body(request, db).body.decode()
    return request.app.state.templates.TemplateResponse(
        request, "components/keycloak_role_mapping.html", {"body": body})


@router.post("/keycloak/role-mapping", response_class=HTMLResponse)
async def add_keycloak_role_mapping(request: Request, db: DbDep, user: RequireSuperadmin):
    """Add a mapping: a Keycloak group (or realm role), its starting role, and the clients (none, or
    several) it puts a new account on. The same group and role again adds the clients to it."""
    form = await request.form()
    name = str(form.get("kc_name") or "").strip().strip("/")
    role = str(form.get("role") or "").strip()
    client_ids = [c for c in form.getlist("client_ids") if c]
    done = db.add_keycloak_mapping(name, client_ids, role, by=user.username)
    if done == "invalid":
        return _role_mapping_body(request, db, "Could not add the mapping: give a Keycloak group and a role.", "warning")
    if done == "exists":
        return _role_mapping_body(request, db, "Could not add the mapping: it is there already.", "warning")
    audit_admin("keycloak_mapping_add", user, kc_name=name, role=role, clients=client_ids)
    return _role_mapping_body(request, db, f"Clients added to '{name}'." if done == "clients" else
                              f"'{name}' now gives {role.title()} to people signing in for the first time.")


@router.delete("/keycloak/role-mapping/{mapping_id}", response_class=HTMLResponse)
def delete_keycloak_role_mapping(request: Request, mapping_id: str, db: DbDep, user: RequireSuperadmin):
    """Delete one mapping. Nobody's clients or roles change: Keycloak only gave them a start."""
    gone = db.delete_keycloak_mapping(mapping_id)
    if not gone:
        return _role_mapping_body(request, db, "Could not delete the mapping: it is gone already.", "warning")
    audit_admin("keycloak_mapping_delete", user, kc_name=gone["kc_name"], role=gone["role"],
                clients=[c["id"] for c in gone["clients"]])
    return _role_mapping_body(request, db, "Mapping deleted. Nobody's clients or roles change.")


@router.delete("/keycloak/{keycloak_id}", response_class=HTMLResponse)
def delete_keycloak(request: Request, keycloak_id: str, db: DbDep, user: RequireSuperadmin):
    """Delete a Keycloak integration. Without the one TIDE signs in with, sign-in uses .env's Keycloak
    settings, and the next start makes the integration again from them (keycloak_config)."""
    from app.services import keycloak_config
    named = keycloak_label(keycloak_id)
    ok = db.delete_keycloak_inventory_item(keycloak_id)
    keycloak_config.invalidate()
    if not ok:
        return _integrations_response(request, db, "Keycloak instance not found.", "warning")
    logger.info(f"Keycloak instance deleted: {named} by {user.username}")
    return _integrations_response(request, db, "Keycloak instance deleted.")


# ---------------------------------------------------------------------------
# Legacy OpenCTI GraphQL endpoints (retired in 5.0.0).
#
# Every /opencti/* route below has been removed:
#   * POST /opencti/test-connection          (GraphQL probe)
#   * POST /opencti                          (create instance)
#   * PUT  /opencti/{id}                     (update instance)
#   * DELETE /opencti/{id}                   (delete instance)
#   * POST /opencti/{id}/sync-cti            (GraphQL bundle pull)
#   * POST /clients/{cid}/opencti            (link to client)
#   * DELETE /clients/{cid}/opencti/{id}     (unlink from client)
# Migration 50 drops the backing tables (``opencti_inventory`` and
# ``client_opencti_map``); the corresponding section in the Management
# UI was already removed in 4.1.20. The new path is
# ``/api/management/connectors[/{id}[/test|/sync]]`` driven by the
# multi-vendor framework in ``app.services.cti_connectors``.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# GitLab Inventory CRUD
# ---------------------------------------------------------------------------

@router.post("/gitlab", response_class=HTMLResponse)
async def create_gitlab(request: Request, db: DbDep, user: RequireSuperadmin):
    """Create a GitLab instance in the centralized inventory: its address and TLS setting only. Its
    tokens are its projects', linked on each client's page (add_gitlab_project)."""
    form = await request.form()
    label = str(form.get("label", "")).strip()
    url = str(form.get("url", "")).strip()

    if not label or not url:
        return _form_refused("Label and URL are required.")

    db.create_gitlab_inventory_item(label=label, url=url, tls_verify=bool(_form_tls_verify(form)))
    logger.info(f"GitLab instance created: {label} by {user.username}")
    return _integrations_response(request, db, f"GitLab '{label}' created.")


@router.put("/gitlab/{gitlab_id}", response_class=HTMLResponse)
async def update_gitlab(request: Request, gitlab_id: str, db: DbDep, user: RequireSuperadmin):
    """Update a GitLab instance."""
    form = await request.form()
    updates = {}
    for field in ("label", "url"):
        val = form.get(field)
        if val is not None:
            updates[field] = str(val).strip() or None
    is_active = form.get("is_active")
    if is_active is not None:
        updates["is_active"] = str(is_active).lower() in ("true", "on", "1")

    if _form_tls_verify(form) is not None:
        updates["tls_verify"] = _form_tls_verify(form)
    db.update_gitlab_inventory_item(gitlab_id, **updates)
    logger.info(f"GitLab instance updated: {gitlab_label({'id': gitlab_id, 'label': updates.get('label')})} "
                f"by {user.username}")
    return _integrations_response(request, db)


@router.delete("/gitlab/{gitlab_id}", response_class=HTMLResponse)
def delete_gitlab(request: Request, gitlab_id: str, db: DbDep, user: RequireSuperadmin):
    """Delete a GitLab instance from the inventory."""
    named = gitlab_label(gitlab_id)
    ok = db.delete_gitlab_inventory_item(gitlab_id)
    if not ok:
        return _integrations_response(request, db, "GitLab instance not found.", "warning")
    logger.info(f"GitLab instance deleted: {named} by {user.username}")
    return _integrations_response(request, db, "GitLab instance deleted.")


# ---------------------------------------------------------------------------
# A client's GitLab projects (app.services.gitlab): linked on the client's page by its admins, each
# with its own access token. Every change re-renders the section (partials/client_gitlab.html).
# ---------------------------------------------------------------------------

def _gitlab_destinations(db, client_id: str) -> list:
    """The client's destinations a backup project can back up: ``key`` ("siem_id|space", a form
    value), ``pair`` ((siem_id, space), as in a project's ``skip``) and ``name``. The backup holds
    Kibana's JSON, so Elastic destinations only."""
    out = []
    for d in siem_kinds.elastic_only(db.get_client_siems(client_id)):
        space = str(d.get("space") or "default")
        out.append({"key": f"{d['id']}|{space}", "pair": (d["id"], space), "name": d.get("name") or space})
    return out


def client_gitlab_context(client_id: str, db) -> dict:
    """What partials/client_gitlab.html needs, for the client's page and the section's own redraws.
    The backup project also carries ``backing_up`` and its ``last_backup`` (gitlab_backup, from the
    client's own database). Each project's ``attention`` is what needs it, in full: its last test's
    problem, then its last backup's failure or what that left as it was; ``attention_danger`` when
    the project can't be used or the backup failed."""
    from datetime import date
    from app.services import gitlab, gitlab_backup
    from app.services.tenant_manager import tenant_context_for
    today = date.today()
    projects = db.list_client_gitlab_projects(client_id)
    destinations = _gitlab_destinations(db, client_id)
    for p in projects:
        expires = p.get("token_expires_at")
        p["expiry_days"] = (expires - today).days if expires else None
        p["used_for"] = " and ".join(gitlab.PURPOSES[u] for u in p["uses"])
        p["attention"] = [p["last_message"]] if p.get("last_message") and p.get("last_status") != "ok" else []
        p["attention_danger"] = p.get("last_status") == "fail"
        if p["backup"]:
            p["backing_up"] = gitlab_backup.running(p["id"])
            try:
                with tenant_context_for(client_id), db.get_connection() as conn:
                    p["last_backup"] = gitlab_backup.last_run(conn, p["id"])
            except Exception:  # noqa: BLE001 - no client database yet: no backup either
                logger.debug("No backup runs read for client %s", client_label(client_id), exc_info=True)
                p["last_backup"] = None
            b = p["last_backup"]
            if b and not p["backing_up"] and not p["backup_paused"]:
                if b["status"] == "failed":
                    p["attention"].append(b["message"])
                    p["attention_danger"] = True
                p["attention"] += b.get("notes") or []
    return {"client": db.get_client(client_id), "client_gitlab_projects": projects,
            "gitlab_instances": db.list_gitlab_inventory(), "gitlab_purposes": gitlab.PURPOSES,
            "gitlab_default_branch": gitlab.DEFAULT_BRANCH, "gitlab_expiry_days": gitlab.EXPIRY_WARNING_DAYS,
            "gitlab_destinations": destinations, "has_backup_project": any(p["backup"] for p in projects)}


def _render_client_gitlab(request: Request, client_id: str, db, toast: str = "", kind: str = "success") -> HTMLResponse:
    html = request.app.state.templates.env.get_template("partials/client_gitlab.html").render(
        **client_gitlab_context(client_id, db))
    if toast:
        html += (f'<div hx-swap-oob="afterbegin:#toast-container">'
                 f'<div class="toast toast-{kind}">{_esc(toast)}</div></div>')
    return HTMLResponse(html)


def _test_gitlab_project(db, client_id: str, link_id: str) -> dict:
    """Run app.services.gitlab.check on one of the client's projects and keep what it found."""
    from datetime import datetime
    from app.services import gitlab
    link = db.get_client_gitlab_project(client_id, link_id, with_token=True)
    result = gitlab.check(link)
    found = {k: result[k] for k in ("project", "project_id", "project_url", "token_expires_at") if result.get(k)}
    db.update_client_gitlab_project(link_id, last_status=result["status"], last_message=result["message"],
                                    last_checked_at=datetime.now(), **found)
    return result


def _gitlab_toast(what: str, result: dict) -> tuple:
    """``(toast, kind)`` for a project just linked, changed or tested."""
    if result["status"] == "fail":
        return f"{what}, but TIDE can't use it yet: {result['message']}", "danger"
    return f"{what}. {result['message']}", "warning" if result["status"] == "warn" else "success"


def _gitlab_uses(form) -> list:
    """What the form says a project is used for (its ``use`` boxes), in gitlab.PURPOSES order."""
    from app.services import gitlab
    ticked = form.getlist("use")
    return [u for u in gitlab.PURPOSES if u in ticked]


def _gitlab_skip(db, client_id: str, form) -> str:
    """``backup_skip`` from the form's destination boxes (``dest``): the destinations left unticked,
    as JSON, or '' when every one is backed up."""
    import json
    ticked = set(form.getlist("dest"))
    skip = [list(d["pair"]) for d in _gitlab_destinations(db, client_id) if d["key"] not in ticked]
    return json.dumps(skip) if skip else ""


@router.post("/clients/{client_id}/gitlab-projects", response_class=HTMLResponse)
async def add_gitlab_project(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Link a GitLab project to the client for rule backup, issues or both, then test it with its
    token (_test_gitlab_project)."""
    from starlette.concurrency import run_in_threadpool
    from app.services import gitlab
    form = await request.form()
    value = lambda name: str(form.get(name) or "").strip()  # noqa: E731
    gitlab_id, uses, token = value("gitlab_id"), _gitlab_uses(form), value("token")
    project, folder = value("project").strip("/"), value("folder").strip("/")
    if not uses or not any(g["id"] == gitlab_id for g in db.list_gitlab_inventory()):
        return _render_client_gitlab(request, client_id, db, "Choose a GitLab and what the project is used for.", "danger")
    if not project or not token:
        return _render_client_gitlab(request, client_id, db, "A project and its access token are both needed.", "danger")
    linked = db.list_client_gitlab_projects(client_id)
    backup = next((p for p in linked if p["backup"]), None)
    if "backup" in uses and backup:
        return _render_client_gitlab(request, client_id, db, f"Rules are already backed up to {backup['project']}: "
                                     "untick Rule backup on it first to back up somewhere else.", "danger")
    if any(p["gitlab_id"] == gitlab_id and p["project"].lower() == project.lower() for p in linked):
        return _render_client_gitlab(request, client_id, db, f"{project} is already linked: change what it's used for "
                                     "with its pencil.", "danger")
    on_backup = "backup" in uses
    link_id = db.create_client_gitlab_project(client_id, gitlab_id, ",".join(uses), project, token, name=value("name"),
                                              branch=(value("branch") or gitlab.DEFAULT_BRANCH) if on_backup else None,
                                              folder=folder if on_backup else None)
    if on_backup:
        db.update_client_gitlab_project(link_id, backup_skip=_gitlab_skip(db, client_id, form))
    audit_admin("gitlab_project_linked", user, client=client_id, project=project, purpose=",".join(uses))
    result = await run_in_threadpool(_test_gitlab_project, db, client_id, link_id)
    what = " and ".join(gitlab.PURPOSES[u].lower() for u in uses)
    return _render_client_gitlab(request, client_id, db, *_gitlab_toast(f"Linked {result['project']} for {what}", result))


@router.post("/clients/{client_id}/gitlab-projects/{link_id}", response_class=HTMLResponse)
async def edit_gitlab_project(request: Request, client_id: str, link_id: str, db: DbDep, user: ClientAdmin):
    """Change what a project is used for, its name, its access token (blank keeps it) and, for rule
    backup, its branch, folder and the destinations it backs up; then test it again."""
    from starlette.concurrency import run_in_threadpool
    from app.services import gitlab
    link = db.get_client_gitlab_project(client_id, link_id)
    if not link:
        return _render_client_gitlab(request, client_id, db, "That GitLab project is no longer linked.", "danger")
    form = await request.form()
    value = lambda name: str(form.get(name) or "").strip()  # noqa: E731
    uses = _gitlab_uses(form)
    if not uses:
        return _render_client_gitlab(request, client_id, db, "Choose what the project is used for: rule backup, issues "
                                     "or both. To stop using it, remove it.", "danger")
    other = next((p for p in db.list_client_gitlab_projects(client_id) if p["backup"] and p["id"] != link_id), None)
    if "backup" in uses and other:
        return _render_client_gitlab(request, client_id, db, f"Rules are already backed up to {other['project']}: "
                                     "untick Rule backup on it first.", "danger")
    changes = {"purpose": ",".join(uses), "name": value("name"), "token": value("token")}
    if "backup" in uses:
        changes.update(branch=value("branch") or link["branch"] or gitlab.DEFAULT_BRANCH,
                       folder=value("folder").strip("/"), backup_skip=_gitlab_skip(db, client_id, form))
    db.update_client_gitlab_project(link_id, **changes)
    audit_admin("gitlab_project_changed", user, client=client_id, project=link["project"], purpose=changes["purpose"],
                token_replaced=bool(changes["token"]))
    result = await run_in_threadpool(_test_gitlab_project, db, client_id, link_id)
    return _render_client_gitlab(request, client_id, db, *_gitlab_toast(f"Saved {result['project']}", result))


@router.post("/clients/{client_id}/gitlab-projects/{link_id}/test", response_class=HTMLResponse)
async def test_gitlab_project(request: Request, client_id: str, link_id: str, db: DbDep, user: ClientAdmin):
    """Test one of the client's GitLab projects again."""
    from starlette.concurrency import run_in_threadpool
    if not db.get_client_gitlab_project(client_id, link_id):
        return _render_client_gitlab(request, client_id, db, "That GitLab project is no longer linked.", "danger")
    result = await run_in_threadpool(_test_gitlab_project, db, client_id, link_id)
    return _render_client_gitlab(request, client_id, db, *_gitlab_toast(f"Tested {result['project']}", result))


@router.get("/clients/{client_id}/gitlab-projects", response_class=HTMLResponse)
def gitlab_projects_section(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """The section as it is now: it asks for itself again while a backup runs."""
    return _render_client_gitlab(request, client_id, db)


@router.post("/clients/{client_id}/gitlab-projects/{link_id}/backup", response_class=HTMLResponse)
def backup_gitlab_project(request: Request, client_id: str, link_id: str, db: DbDep, user: ClientAdmin):
    """Back up now: every destination's rules to the backup project, in the background
    (app.services.gitlab_backup.start). The section shows it running, then how it went."""
    from app.services import gitlab_backup
    link = db.get_client_gitlab_project(client_id, link_id, with_token=True)
    if not link or not link["backup"]:
        return _render_client_gitlab(request, client_id, db, "That GitLab backup project is no longer linked.", "danger")
    if link["backup_paused"]:
        return _render_client_gitlab(request, client_id, db, "Backups to this project are paused: resume them first.",
                                     "warning")
    if not gitlab_backup.usable(link):
        return _render_client_gitlab(request, client_id, db, "TIDE can't use this project yet: Test it and fix what it "
                                     "says first.", "danger")
    if not gitlab_backup.start(db, client_id, link):
        return _render_client_gitlab(request, client_id, db, "A backup to this project is already running.", "warning")
    audit_admin("gitlab_backup_started", user, client=client_id, project=link["project"])
    return _render_client_gitlab(request, client_id, db, f"Backing up the rules to {link['project']}.")


@router.post("/clients/{client_id}/gitlab-projects/{link_id}/pause", response_class=HTMLResponse)
async def pause_gitlab_backup(request: Request, client_id: str, link_id: str, db: DbDep, user: ClientAdmin):
    """Pause (form ``paused`` "1") or resume ("0") the backup project's backups: after syncs and Back
    up now. The project stays linked and everything else about it is kept."""
    link = db.get_client_gitlab_project(client_id, link_id)
    if not link or not link["backup"]:
        return _render_client_gitlab(request, client_id, db, "That GitLab backup project is no longer linked.", "danger")
    paused = str((await request.form()).get("paused") or "") == "1"
    db.update_client_gitlab_project(link_id, backup_paused=paused)
    audit_admin("gitlab_backup_paused" if paused else "gitlab_backup_resumed", user, client=client_id,
                project=link["project"])
    if paused:
        return _render_client_gitlab(request, client_id, db, f"Paused backups to {link['project']}: TIDE won't back up "
                                     "to it until you resume them.")
    return _render_client_gitlab(request, client_id, db, f"Resumed backups to {link['project']}: TIDE backs up after "
                                 "each sync again.")


@router.delete("/clients/{client_id}/gitlab-projects/{link_id}", response_class=HTMLResponse)
def remove_gitlab_project(request: Request, client_id: str, link_id: str, db: DbDep, user: ClientAdmin):
    """Unlink one of the client's GitLab projects. Nothing changes in GitLab."""
    link = db.get_client_gitlab_project(client_id, link_id)
    if not link or not db.delete_client_gitlab_project(client_id, link_id):
        return _render_client_gitlab(request, client_id, db, "That GitLab project is no longer linked.", "danger")
    audit_admin("gitlab_project_unlinked", user, client=client_id, project=link["project"])
    return _render_client_gitlab(request, client_id, db, f"Unlinked {link['project']}. Nothing changed in GitLab.")


# ---------------------------------------------------------------------------
# SIEM Inventory CRUD
# ---------------------------------------------------------------------------

def _wazuh_form(form, existing: Optional[dict] = None) -> tuple:
    """The SIEM dialog's Wazuh fields: ``(api_password, extra_config, why_refused)``. A password left
    blank keeps the saved one (``existing``, when editing); a new Wazuh SIEM needs every field."""
    text = {k: str(form.get(f"wazuh_{k}") or "").strip() for k in ("manager_url", "api_user", "indexer_url",
                                                                    "indexer_user")}
    api_password = str(form.get("wazuh_api_password") or "")
    indexer_password = str(form.get("wazuh_indexer_password") or "")
    have = dict(text, api_password=api_password or (existing or {}).get("api_token_enc"),
                indexer_password=indexer_password or (wazuh.settings(existing)["indexer_password"] if existing else ""))
    missing = wazuh.missing_settings(have)
    if missing:
        return None, None, f"Enter the {', '.join(missing)}."
    bad = [name for key, name in (("manager_url", "manager API URL"), ("indexer_url", "indexer URL"))
           if not text[key].lower().startswith(("https://", "http://"))]
    if bad:
        return None, None, f"The {' and '.join(bad)} must start with https:// or http://."
    extra = wazuh.stored_config(text["manager_url"], text["api_user"], text["indexer_url"], text["indexer_user"],
                                indexer_password, (existing or {}).get("extra_config"))
    return api_password or None, extra, None


@router.post("/siems", response_class=HTMLResponse)
async def create_siem(request: Request, db: DbDep, user: RequireSuperadmin):
    """Create a SIEM in the centralized inventory."""
    form = await request.form()
    siem_type = str(form.get("siem_type", "elastic")).strip()
    label = str(form.get("label", "")).strip()
    elasticsearch_url = str(form.get("elasticsearch_url", "")).strip() or None
    kibana_url = str(form.get("kibana_url", "")).strip() or None
    api_token, tok_err = _normalize_api_token(form.get("api_token"))
    if tok_err:
        return _form_refused(tok_err)

    if not label:
        return _form_refused("SIEM label is required.")

    if siem_type not in ("elastic", "wazuh", "splunk", "sentinel"):
        return _form_refused("Invalid SIEM type.")

    if siem_type == siem_kinds.WAZUH:
        api_password, extra, why = _wazuh_form(form)
        if why:
            return _form_refused(why)
        db.create_siem_inventory_item(siem_type=siem_type, label=label, api_token_enc=api_password,
                                      extra_config=extra, tls_verify=bool(_form_tls_verify(form)))
        tls.invalidate()
        logger.info(f"SIEM inventory item created: {label} (Wazuh) by {user.username}")
        return _integrations_response(request, db, f"SIEM '{label}' created.")

    db.create_siem_inventory_item(
        siem_type=siem_type, label=label,
        elasticsearch_url=elasticsearch_url, kibana_url=kibana_url,
        api_token_enc=api_token, tls_verify=bool(_form_tls_verify(form)),
    )
    tls.invalidate()
    logger.info(f"SIEM inventory item created: {label} by {user.username}")
    return _integrations_response(request, db, f"SIEM '{label}' created.")


@router.put("/siems/{siem_id}", response_class=HTMLResponse)
async def update_siem(request: Request, siem_id: str, db: DbDep, user: RequireSuperadmin):
    """Update a SIEM in the inventory."""
    form = await request.form()
    updates = {}
    existing = db.get_siem_inventory_item(siem_id)
    if siem_kinds.is_wazuh(existing):
        api_password, extra, why = _wazuh_form(form, existing)
        if why:
            return _form_refused(why)
        updates["extra_config"] = extra
        if api_password:
            updates["api_token_enc"] = api_password
    # A Wazuh SIEM's Kibana columns stay empty: nothing that calls Kibana may reach it.
    for field in ("label",) if siem_kinds.is_wazuh(existing) else ("label", "elasticsearch_url", "kibana_url"):
        val = form.get(field)
        if val is not None:
            updates[field] = str(val).strip() or None
    # Token field: form input is named ``api_token`` (see management.html);
    # column is ``api_token_enc``. Only update the token when the operator
    # actually typed something — empty string means "keep existing", per the
    # form placeholder. Run through the shared normaliser to strip an
    # accidental ``ApiKey `` prefix and reject embedded whitespace before it
    # reaches the DB.
    raw_token = form.get("api_token")
    if raw_token is not None and str(raw_token).strip():
        norm, err = _normalize_api_token(raw_token)
        if err:
            return _form_refused(err)
        if norm:
            updates["api_token_enc"] = norm
    is_active = form.get("is_active")
    if is_active is not None:
        updates["is_active"] = str(is_active).lower() in ("true", "on", "1")

    if _form_tls_verify(form) is not None:
        updates["tls_verify"] = _form_tls_verify(form)
    db.update_siem_inventory_item(siem_id, **updates)
    tls.invalidate()
    logger.info(f"SIEM inventory item updated: {siem_label({'id': siem_id, 'label': updates.get('label')})} "
                f"by {user.username}")
    return _integrations_response(request, db)


@router.delete("/siems/{siem_id}", response_class=HTMLResponse)
def delete_siem(request: Request, siem_id: str, db: DbDep, user: RequireSuperadmin):
    """Delete a SIEM from the inventory."""
    named = siem_label(siem_id)
    ok = db.delete_siem_inventory_item(siem_id)
    if not ok:
        return _integrations_response(request, db, "SIEM not found.", "warning")
    tls.invalidate()
    logger.info(f"SIEM inventory item deleted: {named} by {user.username}")
    return _integrations_response(request, db, "SIEM deleted.")


# ---------------------------------------------------------------------------
# Test Connection
# ---------------------------------------------------------------------------

def _format_test_result_panel(result: dict, *, panel_id: str = "siem-test-result") -> str:
    """Render a three-row breakdown of a Kibana test result. Returned as an
    OOB-swap fragment so the per-card pill stays in place and a separate
    persistent panel below the form / card shows the full diagnostic.
    """
    rows = []
    for chk in result.get("checks", []):
        icon = _icon("check" if chk["ok"] else "x", "12")
        cls = "status-pill--ok" if chk["ok"] else "status-pill--fail"
        sc = chk.get("status_code")
        sc_str = f" [HTTP {sc}]" if sc is not None else ""
        if chk.get("elapsed_ms") is not None:
            sc_str += f" · {chk['elapsed_ms'] / 1000:.1f}s"
        body = chk.get("body_excerpt")
        body_html = (
            f'<div class="test-check__body">{_esc(body)}</div>'
        ) if body else ""
        code = chk.get("code") if not chk["ok"] else None     # a failure's error code (#117)
        code_html = (f' <a href="/settings/docs/errors#{_esc(code.lower())}" title="What {_esc(code)} means, and '
                     f'what to do">What {_esc(code)} means</a>') if code else ""
        rows.append(
            f'<div class="test-check">'
            f'<div class="flex items-center gap-sm">'
            f'<span class="status-pill {cls} test-check__icon">{icon}</span>'
            f'<strong>{_esc(chk["name"])}</strong>'
            f'<code class="form-hint">{_esc(chk["endpoint"])}{sc_str}</code>'
            f'</div>'
            f'<div class="test-check__detail">{_esc(chk["detail"])}{code_html}</div>'
            f'{body_html}'
            f'</div>'
        )
    overall_cls = "status-pill--ok" if result.get("ok") else "status-pill--fail"
    overall_label = "All checks passed" if result.get("ok") else "One or more checks failed"
    spaces = result.get("spaces") or []
    spaces_hint = (
        f'<div class="mt-sm fs-md text-secondary">'
        f'{_esc(result.get("spaces_label") or "Discovered spaces")}: <code>{_esc(", ".join(spaces))}</code></div>'
    ) if spaces else ""
    return (
        f'<div id="{panel_id}" hx-swap-oob="true" class="test-panel">'
        f'<div class="flex items-center justify-between">'
        f'<strong>Test connection result</strong>'
        f'<span class="status-pill {overall_cls}">{overall_label}</span>'
        f'</div>'
        + "".join(rows)
        + spaces_hint
        + '</div>'
    )


@router.post("/siems/test-connection", response_class=HTMLResponse)
async def test_siem_connection(request: Request, db: DbDep, user: RequireSuperadmin):
    """Test connectivity to a SIEM with a three-tier privilege check.

    Runs against /api/status (token format), /api/spaces/space (spaces:read),
    and /s/<space>/api/detection_engine/rules/_find (sync privilege). Returns
    a status badge for the inline form indicator AND an OOB-swap result panel
    keyed on ``#siem-test-result`` so the operator sees the full breakdown.
    Persists the rolled-up status to ``siem_inventory.last_test_status``.
    """
    form = await request.form()
    siem_id = str(form.get("siem_id", "")).strip()
    kibana_url = str(form.get("kibana_url", "")).strip()
    api_token, tok_err = _normalize_api_token(form.get("api_token"))
    siem_type = str(form.get("siem_type", "elastic")).strip()

    if siem_type == siem_kinds.WAZUH:
        return await _test_wazuh_form(form, db, siem_id)
    if siem_type != "elastic":
        return HTMLResponse(
            '<span class="badge badge-secondary">Test not available for this SIEM type</span>'
        )
    if not kibana_url:
        return HTMLResponse(
            '<span class="badge badge-warning">Kibana URL is required</span>'
        )
    if tok_err:
        return HTMLResponse(
            f'<span class="badge badge-warning">{_esc(tok_err)}</span>'
        )
    # When editing an existing SIEM the token field is left blank ("keep existing").
    # Fall back to the stored token from the inventory.
    if not api_token and siem_id:
        stored = db.get_siem_inventory_item(siem_id)
        if stored:
            api_token = stored.get("api_token_enc") or ""
    if not api_token:
        return HTMLResponse(
            '<span class="badge badge-warning">API key is required (no stored key found)</span>'
        )

    try:
        from starlette.concurrency import run_in_threadpool
        from app.elastic_helper import test_elastic_connection_full
        # In a worker thread: the checks wait on Kibana, and the rest of TIDE must not.
        linked = db.get_siem_spaces(siem_id) if siem_id else []
        result = await run_in_threadpool(test_elastic_connection_full, kibana_url, api_token, linked_spaces=linked,
                                         verify=tls.verify_arg(_form_tls_verify(form)))
        return HTMLResponse(_siem_test_response(db, siem_id, result))
    except Exception as exc:
        return HTMLResponse(f'<span class="badge badge-danger">{_esc(errors.could_not("test the connection", exc))}</span>')


def _siem_test_response(db, siem_id: str, result: dict) -> str:
    """The SIEM dialog's Test connection answer: a badge with the first failure (or the first check),
    and the result panel. A saved SIEM keeps the result on its card, and the spaces (a Wazuh SIEM's
    agent groups) the test found are saved for the link form's picker."""
    # Persist roll-up + per-check JSON so the SIEMs tab pill stays accurate
    # and the operator can revisit the result without re-testing.
    if siem_id:
        try:
            db.update_inventory_test_status("siems", siem_id, "pass" if result["ok"] else "fail",
                                            _siem_test_message(result))
        except Exception as exc:  # pragma: no cover - best effort
            logger.warning(f"persist test-status failed for {siem_label(siem_id)}: {exc}")
    # Refresh the cached spaces lookup so the link-form dropdown picks
    # them up immediately on the next render — no separate "Refresh" click
    # needed when the operator just proved the SIEM is reachable. Also
    # persist to the DB (Migration 41) so the dropdown survives restarts
    # and is available before the first sync ever runs.
    if siem_id and result.get("spaces"):
        import time as _time
        _KIBANA_SPACES_CACHE[siem_id] = (_time.time() + _KIBANA_SPACES_TTL, set(result["spaces"]))
        try:
            db.save_siem_spaces(siem_id, list(result["spaces"]))
        except Exception as exc:
            logger.warning(f"persist spaces failed for {siem_label(siem_id)}: {exc}")
    badge_cls = "badge-success" if result["ok"] else "badge-danger"
    badge_text = "Connected" if result["ok"] else "Failed"
    # Pull the first failing check's detail into the inline badge so the
    # operator sees the headline without scrolling to the panel.
    first_fail = next((c for c in result["checks"] if not c["ok"] and not c.get("optional")), None)
    headline = first_fail["detail"] if first_fail else result["checks"][0]["detail"]
    return (f'<span class="badge {badge_cls}">{badge_text} — {_esc(headline)[:120]}</span>'
            + _format_test_result_panel(result))


async def _test_wazuh_form(form, db, siem_id: str) -> HTMLResponse:
    """Test connection for the dialog's Wazuh fields, as typed: a password left blank is the saved one."""
    from starlette.concurrency import run_in_threadpool
    stored = db.get_siem_inventory_item(siem_id) if siem_id else None
    s = wazuh.settings(stored) if siem_kinds.is_wazuh(stored) else {"api_password": "", "indexer_password": ""}
    for key in ("manager_url", "api_user", "indexer_url", "indexer_user"):
        s[key] = str(form.get(f"wazuh_{key}") or "").strip().rstrip("/")
    for key in ("api_password", "indexer_password"):
        s[key] = str(form.get(f"wazuh_{key}") or "") or s[key]
    s["verify"] = tls.verify_arg(_form_tls_verify(form))
    try:
        result = await run_in_threadpool(wazuh.test_connection, s)
    except Exception as exc:
        return HTMLResponse(f'<span class="badge badge-danger">{_esc(errors.could_not("test the connection", exc))}</span>')
    return HTMLResponse(_siem_test_response(db, siem_id, result))


# ---------------------------------------------------------------------------
# Unified per-card Test Connection (persists last_test_status)
# ---------------------------------------------------------------------------

def _siem_test_message(result: dict) -> str:
    """A SIEM test result as the JSON kept on its card (per-check detail and timing). Each
    detail is shortened rather than the JSON cut, so it always parses back."""
    import json as _json
    return _json.dumps({
        "summary": "All checks passed" if result["ok"] else "One or more checks failed",
        "checks": [
            {"name": c["name"], "ok": c["ok"], "status_code": c.get("status_code"),
             "detail": (c["detail"] or "")[:300], "elapsed_ms": c.get("elapsed_ms"), "endpoint": c.get("endpoint"),
             "code": c.get("code")}
            for c in result["checks"]
        ],
        "spaces": result.get("spaces", [])[:20],
        "spaces_label": result.get("spaces_label"),
    })


def _run_inventory_test(kind: str, item: dict, linked_spaces=None) -> tuple[bool, str]:
    """Dispatch to the appropriate live test for a stored inventory item.

    Returns ``(ok, short_message)``. The message is bounded to ~140 chars so
    it fits cleanly inside the status-pill tooltip. For SIEMs the message is
    a JSON document (per-check breakdown) so the SIEMs tab can render the
    full diagnostic in the per-card result panel.
    """
    try:
        if kind == "siems":
            stype = (item.get("siem_type") or "").lower()
            if stype == siem_kinds.WAZUH:
                result = wazuh.test_connection(wazuh.settings(item))
                return result["ok"], _siem_test_message(result)
            if stype != "elastic":
                return False, f"Test not supported for SIEM type '{stype}'"
            kibana_url = (item.get("kibana_url") or "").strip()
            api_token = (item.get("api_token_enc") or "").strip()
            if not kibana_url or not api_token:
                return False, "Missing Kibana URL or API token"
            from app.elastic_helper import test_elastic_connection_full
            result = test_elastic_connection_full(kibana_url, api_token, linked_spaces=linked_spaces)
            return result["ok"], _siem_test_message(result)

        if kind == "opencti":
            url = (item.get("url") or "").strip()
            token = (item.get("token_enc") or "").strip()
            if not url or not token:
                return False, "Missing URL or token"
            gql_url = url.rstrip("/") + "/graphql"
            resp = http_requests.post(
                gql_url,
                json={"query": "{ me { name } }"},
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                timeout=10,
                verify=tls.verify_arg(item.get("tls_verify")),
            )
            if resp.status_code == 200:
                data = resp.json()
                if "errors" in data:
                    return False, (data["errors"][0].get("message", "auth failed"))[:140]
                name = data.get("data", {}).get("me", {}).get("name", "unknown")
                return True, f"Logged in as {name}"
            if resp.status_code in (401, 403):
                return False, errors.Failure(errors.I401, "Authentication failed (invalid token)")
            return False, errors.Failure(errors.answer_code("I", resp.status_code), f"HTTP {resp.status_code}")

        if kind == "gitlab":
            # No token here (each project linked on a client's page has its own): GitLab's API asks
            # for one, and its own "401 Unauthorized" answer shows it is GitLab at this address.
            url = (item.get("url") or "").strip()
            if not url:
                return False, "Missing URL"
            resp = http_requests.get(url.rstrip("/") + "/api/v4/version", timeout=10,
                                     verify=tls.verify_arg(item.get("tls_verify")))
            try:
                data = resp.json()
            except ValueError:
                data = {}
            if resp.status_code == 200 and isinstance(data, dict) and data.get("version"):
                return True, f"GitLab {data['version']}"
            if resp.status_code == 401 and isinstance(data, dict) and "Unauthorized" in str(data.get("message")):
                return True, "GitLab answered at this address"
            return False, errors.Failure(errors.I404 if resp.status_code == 404 else errors.I502,
                                         f"No GitLab API at this address (HTTP {resp.status_code})")

        if kind == "keycloak":
            url = (item.get("url") or "").strip()
            realm = (item.get("realm") or "master").strip() or "master"
            if not url:
                return False, "Missing URL"
            discovery_url = f"{url.rstrip('/')}/realms/{realm}/.well-known/openid-configuration"
            resp = http_requests.get(discovery_url, timeout=8, verify=tls.verify_arg(item.get("tls_verify")))
            if resp.status_code == 200:
                return True, f"Realm '{realm}' discovered"
            if resp.status_code == 404:
                return False, errors.Failure(errors.A460, f"Realm '{realm}' not found")
            return False, errors.Failure(errors.answer_code("A", resp.status_code), f"HTTP {resp.status_code}")

        return False, f"Unknown integration kind '{kind}'"
    except Exception as exc:  # pragma: no cover - network errors
        logger.warning(f"{kind} card test-connection error: {exc}")
        return False, errors.connection_failure(_ORIGIN.get(kind, "I"), _NAMES.get(kind, "It"), exc)


_ORIGIN = {"siems": "S", "keycloak": "A", "gitlab": "I", "opencti": "I"}       # error codes' letters (#117)
_NAMES = {"siems": "The SIEM", "keycloak": "Keycloak", "gitlab": "GitLab", "opencti": "OpenCTI"}


def _fetch_inventory_item(db, kind: str, item_id: str) -> dict | None:
    """Read a single row from the kind's inventory table for the test runner."""
    table = {
        "siems": "siem_inventory",
        "opencti": "opencti_inventory",
        "gitlab": "gitlab_inventory",
        "keycloak": "keycloak_inventory",
    }.get(kind)
    if not table:
        return None
    try:
        with db.get_shared_connection() as conn:
            cols = [r[1] for r in conn.execute(f"PRAGMA table_info('{table}')").fetchall()]
            row = conn.execute(
                f"SELECT * FROM {table} WHERE id = ?", [item_id]
            ).fetchone()
            if not row:
                return None
            from app.services.credentials import reveal_fields
            return reveal_fields(dict(zip(cols, row)), "api_token_enc", "token_enc", "client_secret_enc")
    except Exception as exc:
        logger.warning(f"Could not fetch {kind} item {item_id}: {exc}")
        return None


@router.post("/{kind}/{item_id}/test", response_class=HTMLResponse)
async def test_inventory_card(
    kind: str,
    item_id: str,
    db: DbDep,
    user: RequireSuperadmin,
):
    """Run a live connection test against a stored inventory item and persist
    the result. Returns the refreshed status pill HTML for HTMX swap.
    """
    # The CTI connectors test route (`/connectors/{id}/test`) is defined
    # later in this module, so FastAPI's registration order means this
    # generic ``/{kind}/{item_id}/test`` would otherwise shadow it and
    # return a fast "Unknown kind 'connectors'" fail pill. Delegate so the
    # real vendor probe actually runs. ``test_connector`` is a sync
    # function whose tester uses ``asyncio.run`` internally, so we MUST
    # bounce it through a worker thread — calling it inline from this
    # async handler would trip ``asyncio.run() cannot be called from a
    # running event loop`` and stamp every Test click as failed.
    if kind == "connectors":
        from starlette.concurrency import run_in_threadpool
        return await run_in_threadpool(test_connector, item_id, db, user)
    if kind not in _KIND_TO_INVENTORY:
        return HTMLResponse(
            _status_pill_html(
                {"last_test_status": "fail", "last_test_message": f"Unknown kind '{kind}'"},
                target_id=f"{kind}-status-{item_id}",
            )
        )

    item = _fetch_inventory_item(db, kind, item_id)
    if not item:
        return HTMLResponse(
            _status_pill_html(
                {"last_test_status": "fail", "last_test_message": "Item not found"},
                target_id=f"{kind}-status-{item_id}",
            )
        )

    # In a worker thread: the live checks wait on the remote service, and the rest of TIDE must not.
    from starlette.concurrency import run_in_threadpool
    linked = db.get_siem_spaces(item_id) if kind == "siems" else None
    ok, msg = await run_in_threadpool(_run_inventory_test, kind, item, linked)
    status = "pass" if ok else "fail"
    db.update_inventory_test_status(_KIND_TO_INVENTORY[kind], item_id, status, msg)

    # Re-fetch so the rendered pill carries the just-persisted timestamp.
    refreshed = _fetch_inventory_item(db, kind, item_id) or {
        "last_test_status": status,
        "last_test_message": msg,
    }
    logger.info(
        f"{kind} test-connection on {item_id} by {user.username}: {status} ({msg[:120]})"
    )
    pill_html = _status_pill_html(refreshed, target_id=f"{kind}-status-{item_id}")

    # SIEM tests carry a structured result; render the breakdown panel as an
    # OOB swap into the per-card result slot, refresh the spaces cache, and
    # also fire a toast so the operator sees pass/fail without scrolling.
    if kind == "siems":
        try:
            import json as _json
            parsed = _json.loads(msg) if msg.startswith("{") else None
        except Exception:
            parsed = None
        if parsed:
            # Reconstruct the result shape the panel formatter expects.
            result_for_panel = {
                "ok": ok,
                "spaces": parsed.get("spaces", []),
                "spaces_label": parsed.get("spaces_label"),
                "checks": [
                    {**c, "endpoint": c.get("endpoint") or _SIEM_CHECK_ENDPOINT.get(c["name"], ""),
                     "body_excerpt": None}
                    for c in parsed.get("checks", [])
                ],
            }
            panel = _format_test_result_panel(
                result_for_panel, panel_id=f"siem-test-result-{item_id}"
            )
            # Refresh cached spaces so the link form sees them next render.
            spaces = parsed.get("spaces") or []
            if spaces:
                import time as _time
                _KIBANA_SPACES_CACHE[item_id] = (
                    _time.time() + _KIBANA_SPACES_TTL, set(spaces),
                )
                try:
                    db.save_siem_spaces(item_id, list(spaces))
                except Exception as exc:
                    logger.warning(f"persist spaces failed for {item_id}: {exc}")
            toast_cls = "toast-success" if ok else "toast-error"
            toast_msg = parsed.get("summary", "Test complete")
            toast = (
                '<div hx-swap-oob="afterbegin:#toast-container">'
                f'<div class="toast {toast_cls}">{_esc(toast_msg)}</div></div>'
            )
            return HTMLResponse(pill_html + panel + toast)
    return HTMLResponse(pill_html)


# Endpoint paths for the three SIEM checks; used to reconstruct the result
# panel from the persisted JSON message without re-running the live calls.
_SIEM_CHECK_ENDPOINT = {
    "kibana_status": "/api/status",
    "spaces": "/api/spaces/space",
    "detection_rules": "/s/<space>/api/detection_engine/rules/_find",
}


_GROUP_REASON_TEXT = {
    "no_credentials": "This Wazuh SIEM has no manager API URL or user saved, so its agent groups can't be listed.",
    "live_failed": "TIDE could not reach the Wazuh manager to list its agent groups: test the SIEM in Integrations.",
    "no_spaces_found": "The Wazuh manager listed no agent groups.",
}

_SPACE_REASON_TEXT = {
    "no_credentials": "This SIEM has no Kibana URL or API key saved, so spaces cannot be discovered.",
    "live_failed": "TIDE could not reach Kibana to list spaces (see the app log for the HTTP status or error).",
    "no_spaces_found": "Kibana returned no spaces for this API key (it needs the spaces read privilege).",
}


@router.get("/siems/{siem_id}/spaces")
def list_siem_spaces(siem_id: str, db: DbDep, user: RequireAdmin):
    """Spaces this SIEM offers, fetched on demand for the link-to-tenant picker.

    Live lookup first (persisted on success), then the persisted cache. Unlike
    the server-rendered lists in the client detail page this is always fresh
    and also works for a SIEM added after the page was loaded.
    """
    from fastapi.responses import JSONResponse
    from app.services.space_resolver import resolve_discoverable_spaces

    if not db.get_siem_inventory_item(siem_id):
        return JSONResponse({"spaces": [], "reason": "unknown_siem", "message": "Unknown SIEM."}, status_code=404)
    try:
        spaces, reason = resolve_discoverable_spaces(db, siem_id, allow_live=True)
    except Exception as exc:
        logger.warning("list_siem_spaces(%s) failed: %r", siem_label(siem_id), exc)
        spaces, reason = set(), "live_failed"
    _KIBANA_SPACES_CACHE.pop(siem_id, None)
    texts = _GROUP_REASON_TEXT if siem_kinds.is_wazuh(db.get_siem_inventory_item(siem_id)) else _SPACE_REASON_TEXT
    return JSONResponse({
        # "*" (every agent) first, then the rest by name.
        "spaces": sorted((str(s) for s in spaces), key=lambda sp: (sp != wazuh.ALL_AGENTS, sp.lower())),
        "reason": reason,
        "message": "" if spaces else texts.get(reason, "No spaces found."),
    })


@router.post("/siems/{siem_id}/logging", response_class=HTMLResponse)
async def update_siem_logging(
    request: Request,
    siem_id: str,
    db: DbDep,
    user: RequireSuperadmin,
):
    """Persist per-SIEM rule-logging configuration. Returns the re-drawn Integrations list.

    Also reschedules the daily rule-log job so the new HH:MM takes effect immediately.
    """
    form = await request.form()
    enabled = (form.get("enabled") or "").lower() in ("on", "true", "1")
    # Multi-select: a SIEM may log rules from one or more Kibana spaces. Stored
    # as a CSV in `siem_inventory.log_target_space` (no schema migration).
    selected_spaces = [s.strip() for s in form.getlist("target_space") if s and s.strip()]
    target_space = ",".join(selected_spaces) if selected_spaces else None
    schedule = (form.get("schedule") or "00:00").strip() or "00:00"
    try:
        retention_days = max(1, min(365, int(form.get("retention_days") or 7)))
    except (TypeError, ValueError):
        retention_days = 7

    db.update_siem_logging_config(
        siem_id,
        enabled=enabled,
        target_space=target_space,
        schedule=schedule,
        retention_days=retention_days,
        destination_path=None,
    )
    logger.info(
        f"siem logging updated for {siem_label(siem_id)} by {user.username}: "
        f"enabled={enabled} spaces={selected_spaces or '<any>'} "
        f"schedule={schedule} retention={retention_days}"
    )

    # Reschedule the daily job so a new HH:MM is honoured without a restart.
    try:
        from app.main import reschedule_rule_log_job
        reschedule_rule_log_job()
    except Exception as exc:
        logger.warning(f"could not reschedule rule_log job: {exc}")
    return _integrations_response(request, db)


# ---------------------------------------------------------------------------
# Client-SIEM linking (returns partial for client detail page)
# ---------------------------------------------------------------------------

def _kibana_color(db, siem_id: str, space: str) -> tuple:
    """A destination's colour from its space in Kibana (#132), read from that SIEM's own Kibana:
    (``#rrggbb``, '') or ('', why there is none, for a warning; the colour it has stands)."""
    from app.services.space_resolver import kibana_space_colors
    colors = kibana_space_colors(db, siem_id)
    if colors is None:
        return "", ("Could not read its colour from Kibana: Kibana did not answer. It keeps the colour it has, "
                    "and takes Kibana's at a sync once Kibana answers.")
    if space not in colors:
        return "", f"Could not read its colour from Kibana: Kibana has no space '{space}' on this SIEM. It keeps the colour it has."
    return colors[space], ""


@router.post("/clients/{client_id}/siems", response_class=HTMLResponse)
async def link_siem_to_client(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Link one SIEM+space destination to a client, under a name the operator chooses."""
    form = await request.form()
    siem_id = str(form.get("siem_id", "")).strip()
    if not siem_id:
        return HTMLResponse("")
    is_wazuh = siem_kinds.is_wazuh(db.get_siem_inventory_item(siem_id))
    space = str(form.get("space", "")).strip() or (wazuh.ALL_AGENTS if is_wazuh else "default")
    name = str(form.get("name", "")).strip() or space.title()
    default_index = "" if is_wazuh else str(form.get("default_index", "")).strip()

    # NOTE: prior releases (4.1.5–4.1.7) hard-rejected the literal values
    # ``'production'`` / ``'staging'`` here on the assumption they were
    # always operator confusion between the *environment role* dropdown and
    # the *Kibana space* input. That assumption is wrong — Kibana permits
    # space ids named ``production`` or ``staging``, and at least one
    # standalone deployment uses exactly those names. The blanket block
    # made those legitimate spaces unselectable. The live-Kibana validator
    # immediately below is the correct gate: it rejects only when the
    # SIEM's actual ``GET /api/spaces/space`` response proves the space
    # does not exist, which catches the original footgun without false
    # positives.

    # Validate the space exists on the SIEM's Kibana before storing the row.
    # The most common 4.1.x sync failure was an operator typing the role name
    # into the space field ("production" / "staging") instead of an actual
    # Kibana space id. Without this guard the bad row sat in
    # ``client_siem_map`` and every sync logged "Sync drift 0/0" against
    # ``/s/production/api/...`` until someone read the diag script output.
    real_spaces = _list_kibana_spaces(db, siem_id)
    if real_spaces is not None:
        matched = _match_space_id(space, real_spaces)
        if not matched:
            from html import escape
            avail = ", ".join(escape(s) for s in sorted(real_spaces)) or "(none)"
            msg = (
                f"Agent group '{escape(space)}' doesn't exist on this Wazuh manager. Groups: {avail}. "
                f"Use * for every agent."
            ) if is_wazuh else (
                f"Kibana space '{escape(space)}' does not exist on this SIEM. "
                f"Available: {avail}. The role label (Production/Staging) is "
                f"separate from the Kibana space id \u2014 they're rarely the same value."
            )
            return HTMLResponse(
                '<div hx-swap-oob="afterbegin:#toast-container">'
                f'<div class="toast toast-warning">{msg}</div></div>'
            )
        # Persist the canonical id to keep client_siem_map normalized.
        space = matched

    color = str(form.get("color", "")).strip() or None
    # Match its colour in Kibana (#132): Kibana's from now on; the colour picked stands until it gives one.
    from_kibana = not is_wazuh and str(form.get("color_from_kibana") or "") == "1"
    warning = None
    if from_kibana:
        kibana_color, warning = _kibana_color(db, siem_id, space)
        color = kibana_color or color
    db.link_client_siem(
        client_id,
        siem_id,
        name=name,
        space=space,
        default_index=default_index,
        color=color,
        color_from_kibana=from_kibana,
    )
    logger.info(f"SIEM {siem_label(siem_id)} linked to client {client_label(client_id)} as {name!r} by {user.username}")
    # Push existing rules from the shared cache into this tenant's DB.
    # Without this the tenant's ``detection_rules`` table stays empty until
    # the next scheduled global Elastic sync runs \u2014 which made the common
    # "remove + re-add a SIEM mapping to fix sync" workflow look broken.
    # The distributor is idempotent (DELETE+INSERT scoped per tenant) and
    # only touches tenants whose ``client_siem_map`` is non-empty, so calling
    # it here is safe and cheap.
    try:
        from app.services.sync import _distribute_rules_to_tenants
        _distribute_rules_to_tenants()
    except Exception as exc:
        logger.warning(f"rule redistribution after SIEM link failed: {exc}")
    return _render_client_siems_partial(client_id, db, toast="SIEM linked successfully.", warning=warning)


@router.post("/clients/{client_id}/siems/{siem_id}/default-index", response_class=HTMLResponse)
async def update_client_siem_default_index(
    request: Request,
    client_id: str,
    siem_id: str,
    db: DbDep,
    user: ClientAdmin,
):
    """Persist a default index pattern for one linked (client, siem, space) destination."""
    form = await request.form()
    space = str(form.get("space", "")).strip() or "default"
    default_index = str(form.get("default_index", "")).strip()

    updated = db.update_client_siem_default_index(
        client_id=client_id,
        siem_id=siem_id,
        space=space,
        default_index=default_index,
    )
    if not updated:
        return _render_client_siems_partial(client_id, db, toast="Linked SIEM destination not found.")

    logger.info(
        "Default index updated for client=%s siem=%s space=%s by %s",
        client_label(client_id), siem_label(siem_id), space, user.username,
    )
    return _render_client_siems_partial(client_id, db, toast="Default index saved.")


@router.post("/clients/{client_id}/siems/{siem_id}/rename", response_class=HTMLResponse)
async def rename_client_siem(
    request: Request,
    client_id: str,
    siem_id: str,
    db: DbDep,
    user: ClientAdmin,
):
    """Rename a linked SIEM+space destination without unlinking it.

    Unlinking purges the SIEM's rules from the client and needs a re-sync; renaming keeps every
    rule, score and validation exactly in place."""
    form = await request.form()
    space = str(form.get("space", "")).strip() or "default"
    name = str(form.get("name", "")).strip()
    error = db.rename_client_siem(client_id, siem_id, space, name)
    if error:
        return _render_client_siems_partial(client_id, db, toast=error)
    logger.info(f"SIEM {siem_label(siem_id)}/{space} of client {client_label(client_id)} renamed to {name!r} by {user.username}")
    try:
        from app.config import get_settings
        from app.services.tenant_manager import sync_shared_data
        settings = get_settings()
        sync_shared_data(settings.data_dir, settings.db_path, client_id)
    except Exception as exc:
        logger.warning(f"tenant mirror refresh after rename failed: {exc}")
    return _render_client_siems_partial(client_id, db, toast=f'Renamed to "{name}".')


@router.post("/clients/{client_id}/siems/{siem_id}/edit-destination", response_class=HTMLResponse)
async def edit_client_siem_destination(
    request: Request,
    client_id: str,
    siem_id: str,
    db: DbDep,
    user: ClientAdmin,
):
    """Update a linked destination's name, colour (its own, or its space's in Kibana: #132) and
    default index together -- the rule window's "..." edit menu. Same non-effect on
    rules/scores/validation as rename or the default-index form; this just replaces having three
    separate inline forms with one."""
    form = await request.form()
    space = str(form.get("space", "")).strip() or "default"
    name = str(form.get("name", "")).strip()
    color = str(form.get("color", "")).strip()
    default_index = str(form.get("default_index", "")).strip()
    # A Wazuh destination's Include every Wazuh rule (an unticked box sends nothing, so the form says it showed it).
    all_rules = str(form.get("all_rules") or "") == "1" if form.get("all_rules_shown") else None
    # Match its colour in Kibana (#132): Kibana's now and at each sync; '' keeps the colour it has.
    from_kibana = str(form.get("color_from_kibana") or "") == "1"
    warning = None
    if from_kibana:
        color, warning = _kibana_color(db, siem_id, space)
    error = db.update_client_siem_destination(
        client_id, siem_id, space, name=name, color=color, default_index=default_index, all_rules=all_rules,
        color_from_kibana=from_kibana,
    )
    if error:
        return _render_client_siems_partial(client_id, db, toast=error)
    logger.info(
        "Destination %s/%s of client %s updated (name=%r color=%r from_kibana=%s) by %s",
        siem_label(siem_id), space, client_label(client_id), name, color, from_kibana, user.username,
    )
    try:
        from app.config import get_settings
        from app.services.tenant_manager import sync_shared_data
        settings = get_settings()
        sync_shared_data(settings.data_dir, settings.db_path, client_id)
    except Exception as exc:
        logger.warning(f"tenant mirror refresh after destination edit failed: {exc}")
    return _render_client_siems_partial(client_id, db, toast=f'Updated "{name}".', warning=warning)


@router.delete("/clients/{client_id}/siems/{siem_id}", response_class=HTMLResponse)
def unlink_siem_from_client(request: Request, client_id: str, siem_id: str,
                            db: DbDep, user: ClientAdmin):
    """Unlink a SIEM from a client: one destination when ``?space=`` is given, else every space of
    the SIEM, with its rules removed from the client's TIDE (``db.unlink_destination``)."""
    db.unlink_destination(client_id, siem_id, space=request.query_params.get("space"), actor=user.username)
    return _render_client_siems_partial(client_id, db, toast="SIEM unlinked.")


# ---------------------------------------------------------------------------
# Client-System assignment (from client detail page)
# ---------------------------------------------------------------------------

@router.post("/clients/{client_id}/systems", response_class=HTMLResponse)
async def assign_system_to_client(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Assign an existing system to a client."""
    from app.inventory_engine import assign_system_to_client as _assign
    form = await request.form()
    system_id = str(form.get("system_id", "")).strip()
    if not system_id:
        return HTMLResponse("")
    try:
        result = _assign(system_id, client_id)
        if not result:
            return _render_client_systems_partial(client_id, db, toast="System not found.")
    except ValueError as e:
        return _render_client_systems_partial(client_id, db, toast=str(e))
    logger.info(f"System {system_label(system_id)} assigned to client {client_label(client_id)} by {user.username}")
    return _render_client_systems_partial(client_id, db, toast="System assigned.")


@router.delete("/clients/{client_id}/systems/{system_id}", response_class=HTMLResponse)
def remove_system_from_client(request: Request, client_id: str, system_id: str,
                              db: DbDep, user: ClientAdmin):
    """Remove a system from a client (reassign to default)."""
    from app.inventory_engine import unassign_system_from_client as _unassign
    default_cid = db.get_default_client_id()
    named = system_label(system_id, client_id)
    _unassign(system_id, client_id, default_client_id=default_cid)
    logger.info(f"System {named} removed from client {client_label(client_id)} by {user.username}")
    return _render_client_systems_partial(client_id, db, toast="System removed.")


# ---------------------------------------------------------------------------
# Move System between clients (with SIEM validation)
# ---------------------------------------------------------------------------

@router.get("/clients/{client_id}/move-check", response_class=HTMLResponse)
def system_move_check(request: Request, client_id: str,
                      db: DbDep, user: ClientAdmin):
    """Pre-flight check for moving a system. Returns dependency summary HTML."""
    from html import escape
    from app.inventory_engine import move_system_check
    system_id = request.query_params.get("system_id", "").strip()
    target_client_id = request.query_params.get("target_client_id", "").strip()
    if not target_client_id or not system_id:
        return HTMLResponse('<p class="text-muted p-sm">Select a target client above.</p>')
    if not user.is_admin(target_client_id):
        return HTMLResponse('<p class="text-muted p-sm">You must be an admin of both clients to move a system between them.</p>', status_code=403)

    target_client = db.get_client(target_client_id)
    if not target_client:
        return HTMLResponse('<p class="text-danger p-sm">Target client not found.</p>')

    check = move_system_check(system_id, client_id, target_client_id)
    if not check:
        return HTMLResponse('<p class="text-danger p-sm">System not found.</p>')

    # Build dependency summary HTML
    html_parts = ['<div class="stack gap-ms">']

    # SIEM compatibility warning
    if not check["siem_compatible"]:
        html_parts.append(
            '<div class="callout callout--warning">'
            '<strong>&#x26A0; SIEM Mismatch:</strong> The target client uses different SIEM spaces. '
            f'<strong>{check["applied_detections_count"]}</strong> applied detection(s) will be <strong>reset</strong> '
            'to prevent ghost detections from an inaccessible SIEM.</div>'
        )
    else:
        html_parts.append(
            '<div class="callout callout--success">'
            f'&#x2705; <strong>SIEM Compatible</strong> — shared spaces: '
            f'{", ".join(escape(str(s)) for s in check["shared_spaces"]) or "none"}. '
            'Rule coverage will persist.</div>'
        )

    # Assets summary
    html_parts.append(
        f'<div class="fs-base text-muted">'
        f'<strong>{check["host_count"]}</strong> device(s) and '
        f'<strong>{check["software_count"]}</strong> package(s) will move with the system.</div>'
    )

    # Baselines
    if check["baselines"]:
        bl_list = ", ".join(escape(b["name"]) for b in check["baselines"])
        html_parts.append(
            f'<div class="fs-base"><strong>{len(check["baselines"])}</strong> '
            f'baseline(s) will move with the system: {bl_list}</div>'
        )

    html_parts.append('</div>')
    return HTMLResponse("".join(html_parts))


@router.post("/clients/{client_id}/move-system", response_class=HTMLResponse)
async def move_system(request: Request, client_id: str,
                      db: DbDep, user: ClientAdmin):
    """Kick off an async move and return an HTMX polling snippet."""
    from app.inventory_engine import move_system_to_client
    form = await request.form()
    system_id = str(form.get("system_id", "")).strip()
    target_client_id = str(form.get("target_client_id", "")).strip()

    if not system_id:
        return _render_client_systems_partial(client_id, db, toast="No system specified.")

    if not target_client_id or target_client_id == client_id:
        return _render_client_systems_partial(client_id, db, toast="Invalid target client.")
    if not user.is_admin(target_client_id):
        return _render_client_systems_partial(client_id, db, toast="You must be an admin of both clients to move a system between them.")

    target_client = db.get_client(target_client_id)
    if not target_client:
        return _render_client_systems_partial(client_id, db, toast="Target client not found.")

    # Create a task and start in background
    task_id = str(_uuid.uuid4())
    _move_tasks[task_id] = {
        "status": "running",
        "message": "Moving system…",
        "client_id": client_id,
        "result": None,
        "user": user.username,
        "target_name": target_client["name"],
    }

    def _run():
        try:
            result = move_system_to_client(system_id, client_id, target_client_id)
            parts = [f"System \"{result['system_name']}\" moved to {target_client['name']}."]
            if result["coverage_reset"]:
                parts.append(f" {result['applied_detections_removed']} detection(s) reset.")
            if result["baselines_moved"]:
                parts.append(f" {len(result['baselines_moved'])} baseline(s) moved.")
            _move_tasks[task_id].update(
                status="done", message="".join(parts), result=result,
            )
            logger.info(
                f"System {system_label({'id': system_id, 'name': result.get('system_name')})} "
                f"moved from {client_label(client_id)} "
                f"to {client_label(target_client_id)} "
                f"by {user.username} (coverage_reset={result['coverage_reset']}, "
                f"baselines_moved={len(result['baselines_moved'])})"
            )
        except Exception as exc:
            _move_tasks[task_id].update(status="error", message=errors.could_not("move the system", exc))

    threading.Thread(target=_run, daemon=True).start()

    # Return a polling snippet that replaces the systems section
    return HTMLResponse(
        f'<div id="move-progress" '
        f'hx-get="/api/management/move-status/{task_id}?client_id={client_id}" '
        f'hx-trigger="every 1s" hx-swap="innerHTML" hx-target="#client-systems-section">'
        f'<div class="loading-row">'
        f'{_icon("loader", "20", "spin")}'
        f'<span>Moving system to {_esc(target_client["name"])}…</span>'
        f'</div></div>'
    )


@router.get("/move-status/{task_id}", response_class=HTMLResponse)
def move_status(task_id: str, user: RequireAdmin, client_id: str = "", db: DbDep = None):
    """Poll endpoint for async move progress. Returns updated systems partial when done."""
    task = _move_tasks.get(task_id)
    if not task:
        return HTMLResponse('<p class="req">Unknown move task.</p>')

    if task["status"] == "running":
        # Still in progress — re-render the spinner (HTMX will poll again)
        return HTMLResponse(
            f'<div id="move-progress" '
            f'hx-get="/api/management/move-status/{task_id}?client_id={client_id}" '
            f'hx-trigger="every 1s" hx-swap="innerHTML" hx-target="#client-systems-section">'
            f'<div class="loading-row">'
            f'{_icon("loader", "20", "spin")}'
            f'<span>{_esc(task["message"])}</span>'
            f'</div></div>'
        )

    # Done or error — clean up and render final state
    cid = client_id or task["client_id"]
    toast = task["message"]
    del _move_tasks[task_id]

    if task["status"] == "error":
        return _render_client_systems_partial(cid, db, toast=f"Could not move the systems: {toast}")

    return _render_client_systems_partial(cid, db, toast=toast)


# ---------------------------------------------------------------------------
# Client-Baseline assignment (from client detail page)
# ---------------------------------------------------------------------------

@router.post("/clients/{client_id}/baselines", response_class=HTMLResponse)
async def assign_baseline_to_client(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Assign an existing baseline to a client."""
    from app.inventory_engine import assign_baseline_to_client as _assign
    form = await request.form()
    baseline_id = str(form.get("baseline_id", "")).strip()
    if not baseline_id:
        return HTMLResponse("")
    try:
        _assign(baseline_id, client_id)
    except ValueError as e:
        return _render_client_baselines_partial(client_id, db, user, toast=str(e))
    logger.info(f"Baseline {baseline_label(baseline_id)} assigned to client {client_label(client_id)} by {user.username}")
    return _render_client_baselines_partial(client_id, db, user, toast="Baseline assigned.")


@router.delete("/clients/{client_id}/baselines/{baseline_id}", response_class=HTMLResponse)
def remove_baseline_from_client(request: Request, client_id: str, baseline_id: str,
                                db: DbDep, user: ClientAdmin):
    """Remove a baseline from a client (reassign to default)."""
    from app.inventory_engine import unassign_baseline_from_client as _unassign
    default_cid = db.get_default_client_id()
    named = baseline_label(baseline_id, client_id)
    _unassign(baseline_id, client_id, default_client_id=default_cid)
    logger.info(f"Baseline {named} removed from client {client_label(client_id)} by {user.username}")
    return _render_client_baselines_partial(client_id, db, user, toast="Baseline removed.")


# ---------------------------------------------------------------------------
# Cross-Tenant Baseline Cloning
# ---------------------------------------------------------------------------

@router.get("/clients/{client_id}/clone-baseline/baselines", response_class=HTMLResponse)
def clone_baseline_source_options(request: Request, client_id: str,
                                  db: DbDep, user: ClientAdmin):
    """Return <option> elements for baselines available in a given source
    tenant.  Called by the clone modal when the user picks a source client."""
    source_client_id = request.query_params.get("source_client_id", "").strip()
    if not source_client_id:
        return HTMLResponse(
            '<option value="" disabled selected>Select a source client first&hellip;</option>'
        )
    from app.inventory_engine import list_playbooks
    from app.services.tenant_manager import tenant_context_for
    with tenant_context_for(source_client_id):
        baselines = list_playbooks(client_id=source_client_id)
    if not baselines:
        return HTMLResponse(
            '<option value="" disabled selected>No baselines in that client</option>'
        )
    opts = '<option value="" disabled selected>Select a baseline&hellip;</option>'
    for b in baselines:
        desc = f" — {b.description[:40]}" if b.description else ""
        opts += f'<option value="{_esc(b.id)}">{_esc(b.name)}{_esc(desc)}</option>'
    return HTMLResponse(opts)


@router.post("/clients/{client_id}/clone-baseline", response_class=HTMLResponse)
async def clone_baseline(request: Request, client_id: str,
                         db: DbDep, user: ClientAdmin):
    """Clone a baseline from another tenant into this client's database."""
    from app.inventory_engine import clone_baseline_cross_tenant
    form = await request.form()
    source_client_id = str(form.get("source_client_id", "")).strip()
    baseline_id = str(form.get("baseline_id", "")).strip()
    if not source_client_id or not baseline_id:
        return _render_client_baselines_partial(
            client_id, db, user, toast="Missing source client or baseline.")
    try:
        result = clone_baseline_cross_tenant(
            source_client_id=source_client_id,
            target_client_id=client_id,
            baseline_id=baseline_id,
        )
    except ValueError as e:
        return _render_client_baselines_partial(client_id, db, user, toast=str(e))
    logger.info(
        f"Baseline '{result['name']}' cloned into client {client_label(client_id)} "
        f"by {user.username} ({result['steps']} steps)"
    )
    return _render_client_baselines_partial(
        client_id, db, user,
        toast=f"Cloned '{result['name']}' ({result['steps']} steps).",
    )


# ---------------------------------------------------------------------------
# Move System FROM another client (reverse move)
# ---------------------------------------------------------------------------

@router.get("/clients/{client_id}/move-from/systems", response_class=HTMLResponse)
def move_from_systems(request: Request, client_id: str,
                      db: DbDep, user: ClientAdmin):
    """Return <option> elements for systems in the selected source client."""
    source_client_id = request.query_params.get("source_client_id", "").strip()
    if not source_client_id:
        return HTMLResponse(
            '<option value="" disabled selected>Select a source client first&hellip;</option>'
        )
    if not user.is_admin(source_client_id):
        return HTMLResponse(
            '<option value="" disabled selected>You must be an admin of that client too&hellip;</option>',
            status_code=403,
        )
    from app.inventory_engine import list_systems
    from app.services.tenant_manager import tenant_context_for
    with tenant_context_for(source_client_id):
        systems = list_systems(client_id=source_client_id)
    if not systems:
        return HTMLResponse(
            '<option value="" disabled selected>No systems in that client</option>'
        )
    opts = '<option value="" disabled selected>Select a system&hellip;</option>'
    for s in systems:
        cls = f" ({s.classification})" if s.classification else ""
        opts += f'<option value="{_esc(s.id)}">{_esc(s.name)}{_esc(cls)}</option>'
    return HTMLResponse(opts)


@router.post("/clients/{client_id}/move-from", response_class=HTMLResponse)
async def move_from(request: Request, client_id: str,
                    db: DbDep, user: ClientAdmin):
    """Move a system FROM source client INTO this client (async)."""
    from app.inventory_engine import move_system_to_client
    form = await request.form()
    source_client_id = str(form.get("source_client_id", "")).strip()
    system_id = str(form.get("system_id", "")).strip()

    if not source_client_id or not system_id:
        return _render_client_systems_partial(client_id, db, toast="Missing source or system.")
    if not user.is_admin(source_client_id):
        return _render_client_systems_partial(client_id, db, toast="You must be an admin of both clients to move a system between them.")

    source_client = db.get_client(source_client_id)
    if not source_client:
        return _render_client_systems_partial(client_id, db, toast="Source client not found.")

    task_id = str(_uuid.uuid4())
    _move_tasks[task_id] = {
        "status": "running",
        "message": "Moving system…",
        "client_id": client_id,
        "result": None,
        "user": user.username,
        "target_name": db.get_client(client_id)["name"],
    }

    def _run():
        try:
            result = move_system_to_client(system_id, source_client_id, client_id)
            parts = [f"System \"{result['system_name']}\" moved from {source_client['name']}."]
            if result["coverage_reset"]:
                parts.append(f" {result['applied_detections_removed']} detection(s) reset.")
            if result["baselines_moved"]:
                parts.append(f" {len(result['baselines_moved'])} baseline(s) moved.")
            _move_tasks[task_id].update(status="done", message="".join(parts), result=result)
            logger.info(
                f"System {system_label({'id': system_id, 'name': result.get('system_name')})} moved from "
                f"{client_label(source_client_id)} to {client_label(client_id)} "
                f"by {user.username}"
            )
        except Exception as exc:
            _move_tasks[task_id].update(status="error", message=errors.could_not("move the system", exc))

    threading.Thread(target=_run, daemon=True).start()

    return HTMLResponse(
        f'<div hx-get="/api/management/move-status/{task_id}?client_id={client_id}" '
        f'hx-trigger="every 1s" hx-swap="innerHTML" hx-target="#client-systems-section">'
        f'<div class="loading-row">'
        f'{_icon("loader", "20", "spin")}'
        f'<span>Moving system from {_esc(source_client["name"])}…</span>'
        f'</div></div>'
    )


# ---------------------------------------------------------------------------
# Per-tenant rule validation thresholds (4.1.20)
# ---------------------------------------------------------------------------
# The amber/expired week thresholds that drive the rule validation badge
# used to be a single global env var pair, but different tenants run
# different review cadences. This endpoint persists per-tenant overrides
# on the ``clients`` row (NULL means "inherit the global default") and
# re-renders the client's Validation section so the form bounces back with
# the new values.

@router.post("/clients/{client_id}/validation-thresholds",
             response_class=HTMLResponse)
async def update_validation_thresholds(
    request: Request, client_id: str, db: DbDep, user: ClientAdmin
):
    """Update the per-tenant amber/expired validation week thresholds.

    Form fields ``amber_weeks`` and ``expired_weeks`` accept a positive
    integer or an empty value (= clear override, inherit the global
    setting). Rejects amber >= expired with a toast and leaves the row
    unchanged.
    """
    form = await request.form()
    delete_source_after_promotion = any(
        str(value).strip().lower() in {"1", "true", "on", "yes"}
        for value in form.getlist("delete_source_after_promotion")
    )

    mode = str(form.get("rule_validation_mode") or "master").strip().lower()
    if mode not in {"master", "criticality"}:
        mode = "master"

    def _parse(name: str):
        # First value only: ``form.get`` returns the LAST one, and older pages submit the master
        # weeks and the per-severity rows under the same names, so an empty severity box used to
        # overwrite what was typed for the master weeks and clear the setting.
        values = form.getlist(name)
        v = values[0] if values else None
        if v is None:
            return None, True  # untouched
        s = str(v).strip()
        if s == "":
            return None, True  # explicit clear
        try:
            iv = int(s)
        except ValueError:
            return None, False
        return (iv if iv > 0 else None), True

    amber, amber_ok = _parse("amber_weeks")
    expired, expired_ok = _parse("expired_weeks")
    if not amber_ok or not expired_ok:
        return _render_client_settings_partial(
            client_id, db, "validation",
            toast="Thresholds must be positive whole numbers.",
        )

    per_severity = {}
    if mode == "criticality":
        for severity in ("low", "medium", "high", "critical"):
            a, a_ok = _parse(f"{severity}_amber_weeks")
            e, e_ok = _parse(f"{severity}_expired_weeks")
            if not a_ok or not e_ok:
                return _render_client_settings_partial(
                    client_id, db, "validation",
                    toast=f"{severity.title()} thresholds must be positive whole numbers.",
                )
            if a is not None and e is not None and a >= e:
                return _render_client_settings_partial(
                    client_id, db, "validation",
                    toast=f"{severity.title()} amber threshold must be less than expired threshold.",
                )
            per_severity[f"rule_validation_{severity}_amber_weeks"] = a
            per_severity[f"rule_validation_{severity}_expired_weeks"] = e

    if amber is not None and expired is not None and amber >= expired:
        return _render_client_settings_partial(
            client_id, db, "validation",
            toast="Amber threshold must be less than expired threshold.",
        )
    db.update_client(
        client_id,
        rule_validation_mode=mode,
        rule_validation_amber_weeks=amber,
        rule_validation_expired_weeks=expired,
        delete_source_after_promotion=delete_source_after_promotion,
        **per_severity,
    )
    logger.info(
        f"Client {client_label(client_id)} validation thresholds updated by "
        f"{user.username}: mode={mode} amber={amber}, expired={expired}, "
        f"delete_source_after_promotion={delete_source_after_promotion}, per_severity={per_severity}"
    )
    return _render_client_settings_partial(
        client_id, db, "validation", toast="Validation thresholds saved.",
    )


# Rule Monitoring's thresholds a client can set (clients columns): what each is called, and its range.
_MONITORING_SETTINGS = {
    "data_window_hours": ("Expect new data every", 1, 24 * 366),
    "noisy_per_day": ("Noisy over", 1, 1_000_000),
    "noisy_share_pct": ("Or over", 1, 100),
    "silent_days": ("Silent after", 1, 90),
    "silent_enabled_days": ("Once enabled for", 1, 3660),
    "upstream_pending_days": ("Upstream update pending after", 1, 3660),
    "exceptions_many": ("Many exceptions over", 1, 10000),
    # What rules' alerts turned out to be (rule tuning): the window, the judged alerts a share needs, the shares.
    "outcome_days": ("Outcomes over", 1, 90),
    "outcome_min": ("Judged alerts needed", 1, 100_000),
    "fp_share_pct": ("False positives share", 1, 100),
    "bad_data_share_pct": ("Bad data share", 1, 100),
    "expected_share_pct": ("Expected activity share", 1, 100),
    "duplicate_share_pct": ("Duplicates share", 1, 100),
}
# Rule Monitoring checks the client turns on or off (a ticked box saves 1, else 0).
_MONITORING_SWITCHES = {"validation_stale": "List expired or changed validations",
                        "alerts_unreviewed": "List rules whose alerts are left open"}
# Switches saved with them that change how rules are written, not what Rule Monitoring finds (#7).
_WRITE_SWITCHES = {"elastic_blocks": "Stop saves Elastic's validator refuses"}


@router.post("/clients/{client_id}/rule-monitoring", response_class=HTMLResponse)
async def update_rule_monitoring_settings(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Save the client's Rule Monitoring thresholds (blank: TIDE's default), and find again what its
    rules need when one changed."""
    from starlette.concurrency import run_in_threadpool
    form = await request.form()
    values = {}
    for name, (label, lo, hi) in _MONITORING_SETTINGS.items():
        raw = str(form.get(name) or "").strip()
        try:
            values[name] = int(raw) if raw else None
        except ValueError:
            values[name] = -1
        if values[name] is not None and not lo <= values[name] <= hi:
            return _render_client_settings_partial(client_id, db, "monitoring", toast=f"{label} must be a whole number from {lo:,} to {hi:,}.")
    for name in (*_MONITORING_SWITCHES, *_WRITE_SWITCHES):
        values[name] = 1 if str(form.get(name) or "").lower() in ("1", "on", "true") else 0
    before = db.get_client(client_id) or {}
    db.update_client(client_id, **values)
    logger.info("Client %s Rule Monitoring settings updated by %s: %s", client_label(client_id), user.username, values)
    if any(before.get(k) != v for k, v in values.items() if k not in _WRITE_SWITCHES):
        await run_in_threadpool(_refresh_monitoring, db, client_id)
    return _render_client_settings_partial(client_id, db, "monitoring", toast="Rule Monitoring settings saved.")


# ---------------------------------------------------------------------------
# Rule scoring weights (the client page's Rule settings tab)
# ---------------------------------------------------------------------------

def _render_client_scoring(request: Request, db, client_id: str, shown: dict = None,
                           message: str = "", error: str = "") -> HTMLResponse:
    """Render the per-client scoring editor. ``shown`` overrides the stored weights (a rejected form keeps what was typed)."""
    from app import scoring

    cfg = db.get_client_scoring(client_id)
    values = shown if shown is not None else cfg["weights"]
    groups = []
    for title, group in (("Quality: does the rule work?", "quality"), ("Operations: is it healthy?", "operations"),
                         ("Meta: is it documented?", "meta")):
        items = [{"key": key, "label": label, "how": how, "default": default, "weight": values.get(key, default)}
                 for key, label, grp, default, how in scoring.COMPONENTS if grp == group]
        groups.append({"title": title, "items": items})
    total = 0
    for v in values.values():
        try:
            total += int(v)
        except (TypeError, ValueError):
            pass
    return request.app.state.templates.TemplateResponse(request, "partials/client_scoring.html", {
        "client": db.get_client(client_id), "groups": groups, "total": total, "custom": cfg["custom"],
        "updated_at": cfg["updated_at"], "updated_by": cfg["updated_by"], "message": message, "error": error,
    })


def _rescore_client(db, client_id: str, weights: dict) -> dict:
    from app.services.tenant_manager import tenant_context_for
    with tenant_context_for(client_id):
        return db.rescore_rules_with_weights(client_id, weights)


def _rescore_message(result: dict, prefix: str) -> str:
    text = f"{prefix} {result['rescored']} rules re-scored."
    if result["skipped"]:
        text += f" {result['skipped']} more will pick up the new weights on their next sync."
    return text


@router.get("/clients/{client_id}/scoring", response_class=HTMLResponse)
def client_scoring_section(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    return _render_client_scoring(request, db, client_id)


@router.post("/clients/{client_id}/scoring", response_class=HTMLResponse)
async def save_client_scoring(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Save this client's points per scoring check and re-score its rules from the stored per-check results."""
    from starlette.concurrency import run_in_threadpool
    from app import scoring

    form = await request.form()
    raw = {key[2:]: value for key, value in form.items() if key.startswith("w_")}
    weights, error = scoring.parse_weights(raw)
    if error:
        return _render_client_scoring(request, db, client_id, shown=raw, error=error)
    db.set_client_scoring(client_id, weights, user.username)
    result = await run_in_threadpool(_rescore_client, db, client_id, weights)
    logger.info("Client %s scoring weights saved by %s: %s; %s", client_label(client_id), user.username, weights, result)
    return _render_client_scoring(request, db, client_id, message=_rescore_message(result, "Saved."))


def _render_client_outcomes(request: Request, db, client_id: str, message: str = "", error: str = "") -> HTMLResponse:
    """The client's Outcomes from Kibana section: the values its last syncs found in alert tags, case fields
    and closing reasons, each with the outcome it maps to (rule_outcomes)."""
    from app.services import rule_outcomes, rule_tuning
    from app.services.tenant_manager import tenant_context_for
    chosen = rule_outcomes.mapping(db, client_id)
    scopes = {(d["id"], str(d.get("space") or "default")) for d in db.get_client_siems(client_id) or []}
    try:
        with tenant_context_for(client_id):
            with db.get_connection() as conn:
                found = rule_outcomes.found(conn, scopes)
    except Exception:                       # noqa: BLE001 - the mappings show without the values found
        logger.warning("Could not read the outcome values found for client %s", client_label(client_id), exc_info=True)
        found = {"tags": {}, "cases": {}, "reasons": {}, "fields": {}, "read": False, "cases_read": False}
    field = chosen["case_field"]

    def rows(values: dict, part: str):
        """Each value found, most first, then any mapped but not found; with its choice and default."""
        listed = dict(sorted(values.items(), key=lambda kv: (-kv[1], kv[0].lower())))
        seen = {rule_outcomes.norm(v) for v in listed}
        listed.update({v: 0 for v in chosen[part] if rule_outcomes.norm(v) not in seen})
        picked = rule_outcomes.choices(chosen[part])
        out = []
        for value, n in listed.items():
            default = rule_outcomes.ALIASES.get(rule_outcomes.norm(value)) or rule_outcomes.IGNORE
            out.append({"value": value, "count": n, "default": default,
                        "choice": picked.get(rule_outcomes.norm(value)) or default})
        return out

    fields = [("", "Off")] + list(rule_outcomes.CASE_FIELDS) + [
        (f"field:{k}", f"Custom field: {label}") for k, label in sorted(found["fields"].items(), key=lambda kv: kv[1].lower())]
    if field and field not in dict(fields):
        fields.append((field, f"Custom field: {field[6:]}"))
    groups = [{"title": "Alert tags", "name": "tags", "rows": rows(found["tags"], "tags"),
               "hint": "The tag an analyst applied to an alert (Apply alert tags in Kibana); an alert's own tag wins over its case's outcome.",
               "empty": "No closed alert carries a tag."},
              {"title": "Case values", "name": "case", "rows": rows(found["cases"].get(field, {}), "case") if field else [],
               "hint": "The value the case tool left where Case outcome says, counted only for a case holding one rule's alerts.",
               "empty": "Choose where the case tool leaves the outcome, under Case outcome, to map its values."
               if not field else "No closed case holds a value there."}]
    if found["reasons"] or chosen["reasons"]:
        groups.append({"title": "Closing reasons", "name": "reasons", "rows": rows(found["reasons"], "reasons"),
                       "hint": "The reason given as an alert was closed (from Elastic 9.6), which wins over its tags.",
                       "empty": ""})
    options = [(k, o.label) for k, o in rule_tuning.OUTCOMES.items() if o.counts != "missed"] + [(rule_outcomes.IGNORE, "Ignore")]
    return request.app.state.templates.TemplateResponse(request, "partials/client_outcomes.html", {
        "client": db.get_client(client_id), "case_field": field, "field_options": fields, "groups": groups,
        "outcome_options": options, "read": found["read"], "cases_read": found["cases_read"],
        "message": message, "error": error})


@router.get("/clients/{client_id}/outcomes", response_class=HTMLResponse)
def client_outcomes_section(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    return _render_client_outcomes(request, db, client_id)


@router.post("/clients/{client_id}/outcomes", response_class=HTMLResponse)
async def save_client_outcomes(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Save how the client's Kibana values map onto outcomes. They apply from the next sync."""
    from app.services import rule_outcomes
    form = await request.form()
    data = {"case_field": str(form.get("case_field") or "")}
    if data["case_field"] and not (data["case_field"] in dict(rule_outcomes.CASE_FIELDS)
                                   or data["case_field"].startswith("field:")):
        return _render_client_outcomes(request, db, client_id, error="Choose where the case tool leaves the outcome.")
    for part in ("tags", "case", "reasons"):
        data[part] = dict(zip(form.getlist(f"{part}_value"), form.getlist(f"{part}_outcome")))
    rule_outcomes.save_mapping(db, client_id, data)
    logger.info("Client %s outcome mappings saved by %s: %s", client_label(client_id), user.username, rule_outcomes.parse(data))
    return _render_client_outcomes(request, db, client_id, message="Saved. They apply from the next sync.")


@router.post("/clients/{client_id}/scoring/reset", response_class=HTMLResponse)
async def reset_client_scoring(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    from starlette.concurrency import run_in_threadpool
    from app import scoring

    db.reset_client_scoring(client_id)
    result = await run_in_threadpool(_rescore_client, db, client_id, dict(scoring.DEFAULT_WEIGHTS))
    logger.info("Client %s scoring weights reset by %s; %s", client_label(client_id), user.username, result)
    return _render_client_scoring(request, db, client_id, message=_rescore_message(result, "Reset to defaults."))


# ---------------------------------------------------------------------------
# Client-User assignment (from client detail page)
# ---------------------------------------------------------------------------

@router.post("/clients/{client_id}/users", response_class=HTMLResponse)
async def assign_user_to_client(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Assign a user to a client, optionally with tenant-scoped roles (several allowed). A super admin
    picks the user from a list; a client admin types their exact username, so users on other clients
    aren't listed to them."""
    form = await request.form()
    username = str(form.get("username", "")).strip()
    picked = str(form.get("user_id", "")).strip()
    target = db.get_user_by_username(username) if username else (db.get_user_by_id(picked) if picked else None)
    roles = [r for r in form.getlist("roles") if r]
    if not target:
        return _render_client_users_partial(
            client_id, db, viewer=user, toast_level="warning",
            toast=f"There is no user named '{username}'." if username else "Choose a user.")
    user_id = target["id"]
    db.assign_user_to_client(user_id, client_id)
    if roles:
        db.set_user_roles(user_id, roles, client_id=client_id, grant_support=user.is_superadmin)
    audit_admin("client_membership", user, target_id=user_id, added=[client_id], removed=[],
                roles=db.get_user_roles(user_id, client_id=client_id))
    logger.info(
        f"User {user_label(user_id)} assigned to client {client_label(client_id)} "
        f"(roles={', '.join(roles) or 'none'}) by {user.username}"
    )
    return _render_client_users_partial(client_id, db, toast="User assigned.", viewer=user)


@router.get("/clients/{client_id}/assign-roles", response_class=HTMLResponse)
def assign_user_roles(request: Request, client_id: str, db: DbDep, user: ClientAdmin,
                      user_id: str = "", username: str = ""):
    """Manage users › Assign user's role boxes for the user picked (or typed): the starting role Keycloak's
    Role mapping gives them ticked (#133), else Analyst."""
    target = db.get_user_by_id(user_id) if user_id else db.get_user_by_username(username.strip()) if username else None
    start = db.keycloak_defaults().get(target["id"], []) if target else []
    return request.app.state.templates.TemplateResponse(request, "partials/client_assign_roles.html", {
        "client": {"id": client_id}, "all_roles": db.get_all_roles(), "checked": start or ["ANALYST"],
        "may_support": user.is_superadmin})


@router.get("/clients/{client_id}/users/{user_id}/roles", response_class=HTMLResponse)
def client_user_roles_dialog(request: Request, client_id: str, user_id: str, db: DbDep, user: ClientAdmin):
    """Assigned users › a user's ⋮ › Edit roles: their roles on this client, ticked."""
    require_client_member(db, user, user_id, client_id)
    return request.app.state.templates.TemplateResponse(request, "components/client_user_roles.html", {
        "client": db.get_client(client_id), "target": db.get_user_by_id(user_id), "all_roles": db.get_all_roles(),
        "checked": db.get_user_roles(user_id, client_id=client_id), "may_support": user.is_superadmin,
        "box_id": f"edit-roles-{user_id}"})


@router.put("/clients/{client_id}/users/{user_id}/role", response_class=HTMLResponse)
async def update_client_user_role(request: Request, client_id: str, user_id: str,
                                  db: DbDep, user: ClientAdmin):
    """Replace the user's roles for THIS tenant only: the ticked ones (several allowed, none
    clears them). Only a super admin changes SUPPORT; anyone else leaves it as it was."""
    require_client_member(db, user, user_id, client_id)
    form = await request.form()
    roles = [r for r in form.getlist("roles") if r]
    db.set_user_roles(user_id, roles, client_id=client_id, grant_support=user.is_superadmin)
    now = db.get_user_roles(user_id, client_id=client_id)
    logger.info(f"User {user_label(user_id)} roles on client {client_label(client_id)} set to {now or 'none'} by {user.username}")
    audit_admin("role_change", user, target_id=user_id, client=client_id, roles=now)
    response = _render_client_users_partial(
        client_id, db, toast=f"Roles: {', '.join(r.replace('_', ' ').title() for r in now) or 'none'}.", viewer=user,
    )
    # From Edit roles: close the dialog too.
    return HTMLResponse('<div id="modal-container" hx-swap-oob="innerHTML"></div>' + response.body.decode())


# ---------------------------------------------------------------------------
# Role Templates: a client's, and the install-wide defaults new clients start with (#133)
# ---------------------------------------------------------------------------

@router.get("/clients/{client_id}/permissions", response_class=HTMLResponse)
def get_client_permissions(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """The client's Role Templates grid."""
    return HTMLResponse(_render_role_templates(request, db, client_id))


@router.post("/clients/{client_id}/permissions", response_class=HTMLResponse)
async def update_client_permission(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """One role's access to one group on this client (role_id, group, access), then the grid again."""
    form = await request.form()
    role_id, group, access = (str(form.get(k) or "").strip() for k in ("role_id", "group", "access"))
    role = db.set_role_access(client_id, role_id, group, access)
    if not role:
        return HTMLResponse(_render_role_templates(request, db, client_id)
                            + _toast_oob("Could not change Role Templates: that role or group is set by TIDE.", "warning"))
    audit_admin("permission_change", user, role=role, group=group, access=access, client=client_id)
    return HTMLResponse(_render_role_templates(request, db, client_id))


@router.get("/clients/{client_id}/permissions/reset", response_class=HTMLResponse)
def reset_client_permissions_dialog(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Reset to defaults' confirm dialog, from the Role Templates section's ⋮."""
    client = db.get_client(client_id)
    if not client:
        return HTMLResponse(_toast_oob("Could not reset Role Templates: there is no such client.", "warning"))
    return request.app.state.templates.TemplateResponse(request, "components/role_templates_reset.html", {"client": client})


@router.post("/clients/{client_id}/permissions/reset", response_class=HTMLResponse)
def reset_client_permissions(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """Every role's access on this client back to the defaults; closes the dialog and redraws the grid."""
    db.reset_role_access(client_id)
    audit_admin("permission_reset", user, client=client_id)
    return HTMLResponse(
        '<div id="modal-container" hx-swap-oob="innerHTML"></div>'
        f'<div id="client-role-templates" hx-swap-oob="innerHTML">{_render_role_templates(request, db, client_id)}</div>'
        + _toast_oob("Role Templates are back to the defaults.", "success"))


@router.get("/tab/role-defaults", response_class=HTMLResponse)
def tab_role_defaults(request: Request, db: DbDep, user: RequireSuperadmin):
    """Tenants & users › Role defaults: what each role starts with on a new client."""
    return HTMLResponse(
        '<p class="text-sm text-secondary m-0 mb-md">What each role can open and change on a client made from now on. '
        "A client's own Role Templates (on its page, under Users) can differ, and <strong>Reset to defaults</strong> "
        "there gives it these. ADMIN and SUPPORT are set by TIDE.</p>"
        + _render_role_templates(request, db, None))


@router.post("/role-defaults", response_class=HTMLResponse)
async def update_role_default(request: Request, db: DbDep, user: RequireSuperadmin):
    """One role's default access to one group (role_id, group, access), then the grid again."""
    form = await request.form()
    role_id, group, access = (str(form.get(k) or "").strip() for k in ("role_id", "group", "access"))
    role = db.set_role_default(role_id, group, access)
    if not role:
        return HTMLResponse(_render_role_templates(request, db, None)
                            + _toast_oob("Could not change Role defaults: that role or group is set by TIDE.", "warning"))
    audit_admin("permission_default_change", user, role=role, group=group, access=access)
    return HTMLResponse(_render_role_templates(request, db, None))


@router.delete("/clients/{client_id}/users/{user_id}", response_class=HTMLResponse)
def remove_user_from_client_detail(request: Request, client_id: str, user_id: str,
                                   db: DbDep, user: ClientAdmin):
    """Remove a user from a client."""
    db.remove_user_from_client(user_id, client_id)
    logger.info(f"User {user_label(user_id)} removed from client {client_label(client_id)} by {user.username}")
    audit_admin("client_membership", user, target_id=user_id, added=[], removed=[client_id])
    return _render_client_users_partial(client_id, db, toast="User removed.", viewer=user)


# ---------------------------------------------------------------------------
# User-Client assignment (Manage Clients checklist)
# ---------------------------------------------------------------------------

def _clients_for_admin(db, user) -> list:
    """The clients an admin may put people on: every one for a super admin, else those they administer."""
    clients = sorted(db.list_clients(), key=lambda c: (c.get("name") or "").lower())
    return clients if user.is_superadmin else [c for c in clients if c["id"] in admin_client_ids(user)]


@router.get("/users/{user_id}/clients", response_class=HTMLResponse)
def user_clients_dialog(request: Request, user_id: str, db: DbDep, user: RequireAdmin):
    """A user's ⋮ › Clients: the clients they are on, to tick and untick (those the admin administers)."""
    target = db.get_user_by_id(user_id)
    if not target or not _filter_users_for_admin(db, user, [target]):
        return HTMLResponse(_toast_oob("Could not open their clients: there is no such user you manage.", "warning"))
    return request.app.state.templates.TemplateResponse(request, "components/user_clients_dialog.html", {
        "target": target, "clients": _clients_for_admin(db, user), "on": set(db.get_user_client_ids(user_id))})


@router.post("/users/{user_id}/clients", response_class=HTMLResponse)
async def update_user_clients(request: Request, user_id: str, db: DbDep, user: RequireAdmin):
    """Update the client assignments for a user via checklist. A client admin adds and removes
    users on the clients they administer only; the user's other clients stay as they are."""
    form = await request.form()
    selected_client_ids = form.getlist("client_ids")

    current_ids = set(db.get_user_client_ids(user_id))
    new_ids = set(selected_client_ids)
    if not user.is_superadmin:
        mine = admin_client_ids(user)
        new_ids = (current_ids - mine) | (new_ids & mine)

    # Remove unselected
    for cid in current_ids - new_ids:
        db.remove_user_from_client(user_id, cid)
    # Add newly selected
    for cid in new_ids - current_ids:
        db.assign_user_to_client(user_id, cid)

    logger.info(f"User {user_label(user_id)} client assignments updated by {user.username}: "
                f"{', '.join(client_label(c) for c in sorted(new_ids)) or 'none'}")
    if new_ids != current_ids:
        audit_admin("client_membership", user, target_id=user_id, added=sorted(new_ids - current_ids),
                    removed=sorted(current_ids - new_ids))

    return HTMLResponse('<div id="modal-container" hx-swap-oob="innerHTML"></div>' + _refresh_users_tab(db, user=user)
                        + _toast_oob("Clients saved." if new_ids != current_ids else ""))


# ---------------------------------------------------------------------------
# HTML renderers (inline partials)
# ---------------------------------------------------------------------------

# Maps the URL kind segment used by the unified test-connection route to the
# DB inventory key understood by ``DatabaseService.update_inventory_test_status``.
_KIND_TO_INVENTORY = {
    "siems": "siems",
    "opencti": "opencti",
    "gitlab": "gitlab",
    "keycloak": "keycloak",
}


def _status_pill_html(item: dict, *, target_id: str | None = None) -> str:
    """Render the persisted last-test status as a coloured pill.

    ``target_id`` is set as the element's ``id`` so that an HTMX
    ``hx-target`` from the per-card Test button can swap the pill in place.
    """
    status = (item.get("last_test_status") or "").lower()
    when = item.get("last_test_at")
    raw_msg = (item.get("last_test_message") or "").strip()
    # SIEM tests persist a JSON breakdown; render the summary in the tooltip
    # rather than dumping raw JSON. Other inventory kinds keep plain strings.
    msg = raw_msg
    if raw_msg.startswith("{"):
        try:
            import json as _json
            parsed = _json.loads(raw_msg)
            summary = parsed.get("summary") or ""
            failed = [c for c in parsed.get("checks", []) if not c.get("ok")]
            if failed:
                msg = (summary + " — " + "; ".join(
                    f"{c.get('name')}: {c.get('detail', '')}" for c in failed
                ))[:200]
            else:
                msg = summary or raw_msg
        except Exception:
            msg = raw_msg
    when_str = ""
    try:
        when_str = when.strftime("%Y-%m-%d %H:%M") if when else ""
    except Exception:
        when_str = str(when) if when else ""

    id_attr = f' id="{target_id}"' if target_id else ""

    if status == "pass":
        title = f"Last tested {when_str}: {msg}" if (when_str and msg) else (
            f"Last tested {when_str}" if when_str else "Connection OK"
        )
        return (
            f'<span{id_attr} class="status-pill status-pill--ok" title="{_esc(title)}">'
            f'<span class="status-dot"></span>Active</span>'
        )
    if status == "fail":
        title = f"Last tested {when_str}: {msg}" if (when_str and msg) else (
            msg or (f"Failed at {when_str}" if when_str else "Connection failed")
        )
        return (
            f'<span{id_attr} class="status-pill status-pill--fail" title="{_esc(title)}">'
            f'<span class="status-dot"></span>Failed</span>'
        )
    return (
        f'<span{id_attr} class="status-pill status-pill--unknown" title="Not yet tested">'
        f'<span class="status-dot"></span>Untested</span>'
    )


def _tenant_chips_html(clients: list, *, all_tenants: bool = False) -> str:
    """Render deduplicated tenant chips as links to ``/clients/{id}``.

    Set ``all_tenants=True`` to render a single "All tenants" pill (used for
    Keycloak which is a global singleton).
    """
    if all_tenants:
        return (
            '<span class="tenant-chip tenant-chip--all" '
            'title="Available to all tenants">All tenants</span>'
        )
    if not clients:
        return (
            '<span class="text-secondary fs-md">'
            'No clients linked</span>'
        )
    seen: set[str] = set()
    chips: list[str] = []
    for c in clients:
        cid = c.get("id")
        if not cid or cid in seen:
            continue
        seen.add(cid)
        nm = _esc(c.get("name") or cid)
        chips.append(
            f'<a href="/clients/{cid}" target="_blank" rel="noopener" '
            f'class="tenant-chip" title="Open {nm} in new tab">{nm}</a>'
        )
    return " ".join(chips)


_MENU_SEP = '<div class="rh-more__sep" role="separator"></div>'


def _menu_item(name: str, icon_name: str, text: str, attrs: str, danger: bool = False) -> str:
    """One item of a ⋮ built in Python (macros/menu.html's markup): ``attrs`` say what it does."""
    return (f'<button name="{name}" type="button" role="menuitem" class="rh-more__item'
            f'{" rh-more__item--danger" if danger else ""}" {attrs}>{_icon(icon_name, "15")}<span>{text}</span></button>')


def _menu(subject: str, title: str, items: str) -> str:
    """A ⋮ built in Python, like every other ⋮ in TIDE (macros/menu.html): ``subject`` ("SIEM", "User")
    names it ("SIEM Actions"; "SIEM actions" to screen readers), ``title`` is its tip, ``items`` its
    _menu_item()s."""
    toggle = _more_button(f"{subject} actions", title=title, attrs=f'name="{subject} Actions"')
    return f'<div class="rh-more" data-more>{toggle}<div class="rh-more__menu" role="menu" hidden>{items}</div></div>'


def _card_menu(kind: str, test: str, edit: str, delete: str, extra: str = "") -> str:
    """An integration card's ⋮: Test connection, Edit, any ``extra`` items, then Delete. ``test``, ``edit``
    and ``delete`` are each item's attributes (what it does); ``kind`` names the card ("SIEM")."""
    return _menu(kind, "Test the connection, edit or delete it",
                 _menu_item("Test connection", "zap", "Test connection", test) + _menu_item("Edit", "pencil", "Edit", edit)
                 + extra + _MENU_SEP + _menu_item("Delete", "trash-2", "Delete", delete, True))


def _user_menu(u: dict, manage: bool, is_self: bool) -> str:
    """A user's ⋮ in Settings → Users: Clients (how many: which they are on, in a dialog), then, for a
    user you may manage (deps.can_manage_user) who isn't you, Reset password (a TIDE account's: Keycloak
    holds a single sign-on account's) and Delete."""
    uid, name = u["id"], _esc(u["username"])
    items = _menu_item("Clients", "users", f"Clients ({len(u.get('_client_ids') or [])})",
                       f'hx-get="/api/management/users/{uid}/clients" hx-target="#modal-container" hx-swap="innerHTML"')
    if manage and not is_self:
        if (u.get("auth_provider") or "local").lower() == "local":
            items += _MENU_SEP + _menu_item("Reset password", "key", "Reset password",
                                            f'hx-get="/api/settings/users/{uid}/reset-password" '
                                            f'hx-target="#modal-container" hx-swap="innerHTML"')
        items += _MENU_SEP + _menu_item("Delete", "trash-2", "Delete",
                                        f'hx-delete="/api/management/users/{uid}" hx-target="#management-content" '
                                        f'hx-swap="innerHTML" hx-confirm="Delete user {name}?"', True)
    return _menu("User", "Their clients, password, or delete them", items)


def _test_attrs(kind: str, item_id: str, target_id: str) -> str:
    """Test connection's attributes: the test runs server-side and keeps its status (the card's pill)."""
    return f'hx-post="/api/management/{kind}/{item_id}/test" hx-target="#{target_id}" hx-swap="outerHTML"'


def _render_clients_tab(clients: list) -> str:
    """Render the Clients tab as system-card style cards with View Details."""
    from html import escape
    count = len(clients)
    cards = ""

    for c in clients:
        siem_count = c.get("_siem_count", 0)
        user_count = c.get("_user_count", 0)
        system_count = c.get("_system_count", 0)
        baseline_count = c.get("_baseline_count", 0)
        cid = c["id"]
        name_esc = escape(c["name"])
        slug_esc = escape(c["slug"])
        desc_esc = escape(c.get("description") or "")
        created = c["created_at"].strftime('%Y-%m-%d') if c.get("created_at") else "N/A"

        # Badge top-right
        if c.get("is_default"):
            badge_html = '<span class="badge badge-info">Default</span>'
        elif siem_count == 0:
            badge_html = '<span class="badge badge-warning">No SIEMs</span>'
        else:
            badge_html = f'<span class="badge badge-success">{siem_count} SIEM{"s" if siem_count != 1 else ""}</span>'

        # SIEM type pills for footer
        from app.services.database import get_database_service
        _db = get_database_service()
        client_siems = _db.get_client_siems(cid)
        siem_pills = " ".join(
            f'<span class="badge badge-muted">{escape(cs["label"])}</span>'
            for cs in client_siems
        ) or '<span class="text-secondary text-sm">No SIEMs linked</span>'

        cards += f'''
        <div class="system-card">
            <div class="system-card__badge">{badge_html}</div>
            <div class="system-card__title-wrap">
                {_icon("users", "18")}
                <a href="/clients/{cid}" class="system-card__title" title="{name_esc}">{name_esc}</a>
            </div>
            <div>
                <span class="system-card__classification">{slug_esc}</span>
            </div>
            {"<p class='system-card__desc'>" + desc_esc + "</p>" if desc_esc else ""}
            <div class="system-card__footer flex-wrap">
                <span class="system-card__stat">
                    {_icon("server", "13")}
                    {siem_count} SIEM{"s" if siem_count != 1 else ""}
                </span>
                <span class="system-card__stat">
                    {_icon("users", "13")}
                    {user_count} user{"s" if user_count != 1 else ""}
                </span>
                <span class="system-card__stat">
                    {_icon("monitor", "13")}
                    {system_count} system{"s" if system_count != 1 else ""}
                </span>
                <span class="system-card__stat">
                    {_icon("shield-check", "13")}
                    {baseline_count} baseline{"s" if baseline_count != 1 else ""}
                </span>
            </div>
            <a href="/clients/{cid}" class="btn btn-secondary btn-sm btn-block">Manage assets &rarr;</a>
        </div>'''

    empty = ""
    if not clients:
        empty = _empty_state("users", 'No clients configured yet.')

    return f'''
    <div class="mgmt-tab-head">
        <span class="text-secondary">{count} client{"s" if count != 1 else ""} configured</span>
        <button class="btn btn-primary" data-click="clients.create">
            {_icon("plus", "16")}
            New client
        </button>
    </div>
    <div class="systems-grid">{cards}</div>
    {empty}'''


def _siem_logging_block_html(s: dict) -> str:
    """Render the per-SIEM 'Rule Logging' <details> block embedded inside a SIEM card.

    Posts to ``POST /api/management/siems/{id}/logging`` (handled in this file).
    """
    from html import escape
    sid = s["id"]
    enabled = bool(s.get("log_enabled"))
    raw_target = s.get("log_target_space") or ""
    selected_spaces = {p.strip() for p in raw_target.split(",") if p.strip()}
    schedule = s.get("log_schedule") or "00:00"
    retention = s.get("log_retention_days") or 7

    # Pull the *actual* set of spaces this SIEM has rules in (from
    # detection_rules + client_siem_map). Since Migration 38 the SIEM no
    # longer carries production_space/staging_space fields \u2014 client_siem_map
    # is the sole source of (siem, role, space).
    discovered_spaces: list[str] = []
    space_names: dict[str, str] = {}
    try:
        from app.services.database import get_database_service
        _db = get_database_service()
        discovered_spaces = _db.get_siem_spaces(sid) or []
        with _db.get_shared_connection() as _conn:
            for _sp, _name in _conn.execute(
                "SELECT COALESCE(NULLIF(TRIM(space), ''), 'default'), name "
                "FROM client_siem_map WHERE siem_id = ?",
                [sid],
            ).fetchall():
                if _name:
                    space_names[_sp] = _name
        # 4.1.5 — also union live spaces from this SIEM's Kibana so freshly
        # created spaces appear in the logging picker without waiting for a
        # client mapping to be saved first.
        try:
            _live = _list_kibana_spaces(_db, sid) or set()
            _seen_lc = {s.lower() for s in discovered_spaces}
            for _sp in sorted(_live):
                if _sp and _sp.lower() not in _seen_lc:
                    discovered_spaces.append(_sp)
                    _seen_lc.add(_sp.lower())
        except Exception as exc:
            logger.warning(
                f"_siem_logging_block_html({siem_label(sid)}): live Kibana space lookup failed: {exc!r}"
            )
    except Exception as exc:
        logger.warning(
            f"_siem_logging_block_html({siem_label(sid)}): space discovery failed: {exc!r}"
        )
        discovered_spaces = []
    logger.info(
        f"_siem_logging_block_html({siem_label(sid)}) discovered_spaces={discovered_spaces} "
        f"saved={sorted(selected_spaces)}"
    )
    # Every space found or already saved, A-Z (discovery comes back in no fixed order).
    ordered: list[str] = sorted({sp for sp in discovered_spaces if sp} | selected_spaces, key=str.lower)

    # Build a compact single-line picker that opens a checkbox panel on click.
    # Native <select multiple> takes too much vertical space and forces
    # operators to know the Ctrl/Cmd-click trick. <details>/<summary> gives
    # us a zero-JS dropdown with proper checkbox semantics; the form picks
    # them up via form.getlist("target_space").
    if not ordered:
        space_picker = (
            '<input type="text" name="target_space" class="form-input form-input--compact" '
            f'value="{escape(raw_target)}" placeholder="space-a, space-b" '
            'title="Comma-separated Kibana space names. Leave blank to log every space.">'
        )
    else:
        if not selected_spaces:
            summary_text = "All spaces"
        elif len(selected_spaces) == 1:
            summary_text = next(iter(selected_spaces))
        else:
            summary_text = f"{len(selected_spaces)} spaces selected"

        checkbox_rows = []
        for sp in ordered:
            checked = " checked" if sp in selected_spaces else ""
            tag = f' <span class="space-picker__name">({escape(space_names[sp])})</span>' if sp in space_names else ""
            checkbox_rows.append(
                '<label class="space-picker__row">'
                f'<input type="checkbox" name="target_space" value="{escape(sp)}"{checked}>'
                f'<span>{escape(sp)}</span>'
                '</label>'
            )
        space_picker = (
            '<details class="space-picker">'
            '<summary class="space-picker__summary" '
            f'title="Click to pick one or more spaces. Empty selection = log every space.">'
            f'<span>{escape(summary_text)}</span>'
            f'<span class="space-picker__caret">{_icon("chevron-down", "12")}</span>'
            '</summary>'
            '<div class="space-picker__menu">'
            + "".join(checkbox_rows)
            + '</div></details>'
        )

    summary_pill = (
        '<span class="status-pill status-pill--ok" title="Logging enabled">'
        '<span class="status-dot"></span>Logging On</span>'
        if enabled else
        '<span class="status-pill status-pill--unknown" title="Logging disabled">'
        '<span class="status-dot"></span>Logging Off</span>'
    )

    safe_label = "".join(
        c if c.isalnum() or c in ("-", "_", ".") else "_" for c in (s.get("label") or "siem")
    ) or "siem"
    dest_hint = f"/app/data/log/rules/{escape(safe_label)}/&lt;YYYY-MM-DD&gt;-&lt;space&gt;-rules.log"

    return f'''
            <details class="mgmt-subsection mgmt-subsection--nested">
                <summary class="mgmt-subsection__summary">
                    <span class="mgmt-subsection__title">Rule Logging</span>
                    <span class="mgmt-subsection__hint">{summary_pill}</span>
                </summary>
                <div class="mgmt-subsection__body">
                    <form hx-post="/api/management/siems/{sid}/logging"
                          hx-target="#mgmt-integrations" hx-swap="innerHTML" class="logging-form">
                        <label class="flex items-center gap-sm">
                            <input type="checkbox" name="enabled" value="on" {"checked" if enabled else ""}>
                            <span>Enabled</span>
                        </label>
                        <span class="text-secondary fs-sm">Toggle daily rule-score export for this SIEM.</span>
                        <span class="text-secondary">Target space(s)</span>
                        {space_picker}
                        <span class="text-secondary">Schedule (HH:MM)</span>
                        <input type="time" name="schedule" class="form-input form-input--compact logging-form__time" value="{escape(schedule)}">
                        <span class="text-secondary">Retention (days)</span>
                        <input type="number" name="retention_days" min="1" max="365" value="{int(retention)}"
                               class="form-input form-input--compact logging-form__days">
                        <span class="text-secondary">Logs</span>
                        <div class="logging-form__dest">
                            <span class="logging-form__dest-label">written to</span>
                            <code class="logging-form__path">{dest_hint}</code>
                        </div>
                        <div class="span-all flex justify-end gap-sm mt-xs">
                            <button type="submit" class="btn btn-primary btn-sm">Save</button>
                        </div>
                    </form>
                </div>
            </details>'''


def _siem_card(s: dict) -> str:
    """One SIEM's card in the Integrations list (``s["_clients"]``: the clients it is linked to)."""
    from html import escape
    sid = s["id"]
    lbl_esc = escape(s["label"])
    stype_esc = escape(s["siem_type"])
    if siem_kinds.is_wazuh(s):
        w = wazuh.addresses(s)
        rows = (("Manager API", w["manager_url"], w["api_user"]), ("Indexer", w["indexer_url"], w["indexer_user"]))
        urls_html = "".join(
            f'<span class="text-secondary">{name}</span>'
            f'<span class="mono-ellipsis" title="Signs in as {escape(who)}">{escape(url or "-")}</span>'
            for name, url, who in rows)
        type_attrs = (f'data-manager-url="{escape(w["manager_url"])}" data-api-user="{escape(w["api_user"])}" '
                      f'data-indexer-url="{escape(w["indexer_url"])}" data-indexer-user="{escape(w["indexer_user"])}" ')
    else:
        urls_html = (f'<span class="text-secondary">Elasticsearch</span>'
                     f'<span class="mono-ellipsis">{escape(s.get("elasticsearch_url") or "-")}</span>'
                     f'<span class="text-secondary">Kibana</span>'
                     f'<span class="mono-ellipsis">{escape(s.get("kibana_url") or "-")}</span>')
        type_attrs = (f'data-es-url="{escape(s.get("elasticsearch_url") or "")}" '
                      f'data-kb-url="{escape(s.get("kibana_url") or "")}" ')
    status_pill = _status_pill_html(s, target_id=f"siem-status-{sid}")
    tenant_chips = _tenant_chips_html(s.get("_clients", []))
    logging_block = _siem_logging_block_html(s)
    menu = _card_menu(
        "SIEM", _test_attrs("siems", sid, f"siem-status-{sid}"),
        f'data-click="mgmt.siemEdit" data-id="{sid}" data-label="{lbl_esc}" data-type="{stype_esc}" '
        f'{type_attrs}data-tls-verify="{"true" if s.get("tls_verify") else "false"}"',
        f'hx-delete="/api/management/siems/{sid}" hx-target="#mgmt-integrations" hx-swap="innerHTML" '
        f'hx-confirm="Delete SIEM \'{lbl_esc}\'? This will unlink it from all clients."')

    return f'''
    <div class="system-card stack" data-integration="siem">
        <div class="system-card__title flex items-center justify-between">
            <div class="flex items-center gap-sm flex-wrap">
                <span class="fw-600">{lbl_esc}</span>
                <span class="badge badge-muted">SIEM &middot; {stype_esc}</span>
                {status_pill}
            </div>
            {menu}
        </div>
        <div class="system-card__desc mt-sm">
            <div class="kv-grid">{urls_html}</div>
        </div>
        {logging_block}
        <div id="siem-test-result-{sid}"></div>
        <div class="system-card__footer card-footer-wrap">
            {tenant_chips}
        </div>
    </div>'''


NO_MANAGE_TITLE = "Only a super admin can change a Platform Admin or a user who is also on a client you don&#39;t administer"
# A single sign-on user on a client Keycloak's Role mapping names (#133): set at each sign-in, not here.


def _source_badge(provider: str, kc_start=None) -> str:
    """How a user signs in, as Settings → Management → Users and a client's Assigned users show it; for a
    single sign-on user, the starting role Keycloak's Role mapping gives (#133) in its tip."""
    provider = (provider or "local").lower()
    if provider == "local":
        return '<span class="badge badge-secondary">Local</span>'
    start = ", ".join(r.title() for r in (kc_start or [])) or "none"
    tip = f"Signs in with Keycloak. Starting role from Role mapping: {start}"
    return (f'<span class="badge badge-{"info" if provider == "keycloak" else "primary"}" title="{_esc(tip)}">'
            f'{"SSO" if provider == "keycloak" else "Hybrid"}</span>')


def _render_users_tab(users: list, all_roles: list, clients: list,
                      current_user=None) -> str:
    """Render the Users tab content with Manage Clients action.

    The Roles column has moved to the Client Detail page — this tab is now
    a global directory only (username, source, active, last login, clients).
    A "Platform Admin" toggle column is rendered only when ``current_user``
    is a platform super-admin (so tenant admins cannot grant themselves
    cross-tenant powers). 4.1.6.
    """
    if not users:
        return '<p class="text-muted fs-base">No users found.</p>'

    show_super = bool(current_user and getattr(current_user, "is_superadmin", False))
    self_id = getattr(current_user, "id", None) if current_user else None

    rows = ""
    for u in users:
        provider = (u.get("auth_provider") or "local").lower()
        source_badge = _source_badge(provider, u.get("_kc_start"))

        active_checked = "checked" if u.get("is_active") else ""
        manage = u.get("_manage", True)
        manage_title = "" if manage else ' title="%s"' % NO_MANAGE_TITLE
        manage_disabled = "" if manage else " disabled"
        last_login = str(u["last_login"])[:19] if u.get("last_login") else "Never"

        # Platform Admin toggle (super-admin viewers only). Self-revoke is
        # blocked at the endpoint AND disabled in the UI so the operator
        # cannot accidentally lock themselves out.
        super_cell = ""
        if show_super:
            sa_checked = "checked" if u.get("is_superadmin") else ""
            disabled = "disabled" if (self_id and u["id"] == self_id) else ""
            title = (
                "You cannot change your own platform-admin flag"
                if disabled else "Grant or revoke platform-admin (cross-tenant)"
            )
            super_cell = f'''<td title="{title}">
                <label class="toggle-switch toggle-sm">
                    <input type="checkbox" {sa_checked} {disabled}
                           hx-post="/api/management/users/{u['id']}/superadmin"
                           hx-target="#management-content"
                           hx-swap="innerHTML"
                           hx-trigger="change"
                           hx-confirm="{'Revoke' if u.get('is_superadmin') else 'Grant'} platform-admin for {_esc(u['username'])}?">
                    <span class="toggle-slider"></span>
                </label>
            </td>'''

        rows += f'''<tr id="user-row-{u['id']}">
            <td>{u['username']}</td>
            <td>{u.get('email') or '-'}</td>
            <td>{source_badge}</td>
            <td{manage_title}>
                <label class="toggle-switch toggle-sm">
                    <input type="checkbox" {active_checked}{manage_disabled}
                           hx-post="/api/management/users/{u['id']}/toggle-active"
                           hx-target="#management-content"
                           hx-swap="innerHTML"
                           hx-trigger="change">
                    <span class="toggle-slider"></span>
                </label>
            </td>
            {super_cell}
            <td>{last_login}</td>
            <td class="mgmt-users__more">{_user_menu(u, manage, u["id"] == self_id)}</td>
        </tr>'''

    add_form = '''
    <details class="add-user-details mb-lg">
        <summary class="btn btn-secondary btn-sm cursor-pointer">+ Add local user</summary>
        <p class="text-secondary fs-sm m-0 mt-sm">
            Roles are assigned per-tenant from the Client Detail page after creation.
        </p>
        <form hx-post="/api/management/users" hx-target="#management-content" hx-swap="innerHTML"
              class="inset-form">
            <div>
                <label class="form-label text-sm">Username *</label>
                <input type="text" name="new_username" class="form-input" required placeholder="username" autocomplete="off">
            </div>
            <div>
                <label class="form-label text-sm">Email</label>
                <input type="email" name="new_email" class="form-input" placeholder="user@example.com">
            </div>
            <div>
                <label class="form-label">Full name</label>
                <input type="text" name="new_full_name" class="form-input" placeholder="Full Name">
            </div>
            <div>
                <label class="form-label text-sm">Password *</label>
                <input type="password" name="new_password" class="form-input" required minlength="8" placeholder="Min 8 chars" autocomplete="new-password">
            </div>
            <div class="span-all">
                <button type="submit" class="btn btn-primary btn-sm">Create user</button>
            </div>
        </form>
    </details>'''

    super_th = "<th>Platform Admin</th>" if show_super else ""
    return f'''
    {add_form}
    <table class="mapping-table">
        <thead><tr>
            <th>Username</th><th>Email</th><th>Source</th>
            <th>Active</th>{super_th}<th>Last Login</th>
            <th class="mgmt-users__more"><span class="sr-only">Actions</span></th>
        </tr></thead>
        <tbody>{rows}</tbody>
    </table>'''


def _render_role_templates(request: Request, db, client_id: Optional[str]) -> str:
    """The Role Templates grid (partials/role_templates.html): a client's, or with ``client_id`` None
    the install-wide defaults."""
    from app.services import permissions
    by_name = {r["name"]: r for r in db.get_all_roles()}
    roles = [{"id": by_name[n]["id"], "name": n, "label": permissions.role_label(n), "locked": permissions.LOCKED.get(n)}
             for n in permissions.GRID_ROLES if n in by_name]
    if client_id:
        access, post_url, target_id = (db.get_role_access(client_id), f"/api/management/clients/{client_id}/permissions",
                                       f"role-templates-{client_id}")
    else:
        access, post_url, target_id = db.get_role_defaults(), "/api/management/role-defaults", "role-defaults"
    return request.app.state.templates.env.get_template("partials/role_templates.html").render(
        roles=roles, groups=permissions.GROUPS, access=access, fixed=permissions.FIXED_ROWS,
        labels=permissions.ACCESS_LABELS, post_url=post_url, target_id=target_id)


def _gitlab_card(i: dict) -> str:
    """One GitLab instance's card in the Integrations list (``i["_clients"]``: its clients)."""
    from html import escape
    iid = i["id"]
    lbl_esc = escape(i["label"])
    url_esc = escape(i["url"])
    status_pill = _status_pill_html(i, target_id=f"gitlab-status-{iid}")
    tenant_chips = _tenant_chips_html(i.get("_clients", []))
    menu = _card_menu(
        "GitLab", _test_attrs("gitlab", iid, f"gitlab-status-{iid}"),
        f'data-click="mgmt.gitlabEdit" data-id="{iid}" data-label="{lbl_esc}" data-url="{url_esc}" '
        f'data-tls-verify="{"true" if i.get("tls_verify") else "false"}"',
        f'hx-delete="/api/management/gitlab/{iid}" hx-target="#mgmt-integrations" hx-swap="innerHTML" '
        f'hx-confirm="Delete GitLab instance \'{lbl_esc}\'? Every client&#39;s projects on it are unlinked too."')

    return f'''
    <div class="system-card stack" data-integration="gitlab">
        <div class="system-card__title flex items-center justify-between">
            <div class="flex items-center gap-sm flex-wrap">
                <span class="fw-600">{lbl_esc}</span>
                <span class="badge badge-muted">GitLab</span>
                {status_pill}
            </div>
            {menu}
        </div>
        <div class="system-card__desc mt-sm">
            <div class="kv-grid">
                <span class="text-secondary">URL</span>
                <span class="mono-ellipsis" title="{url_esc}">{url_esc}</span>
            </div>
        </div>
        <div class="system-card__footer card-footer-wrap">
            {tenant_chips}
        </div>
    </div>'''


def _keycloak_card(i: dict) -> str:
    """The Keycloak card in the Integrations list: the Keycloak TIDE signs people in with
    (app.services.keycloak_config), or one recorded before 6.3.0 that it doesn't."""
    from html import escape

    def configured(v):
        return _icon_text('check', 'configured', '12') if v else _icon_text('x', 'not set', '12')

    iid = i["id"]
    lbl_esc = escape(i["label"])
    url_esc = escape(i["url"])
    internal_esc = escape(i.get("internal_url") or "")
    realm_esc = escape(i.get("realm") or "master")
    client_esc = escape(i.get("client_id_enc") or "")
    pg_esc = escape(i.get("pg_client_id") or "")
    signin = bool(i.get("used_for_signin"))
    status_pill = _status_pill_html(i, target_id=f"keycloak-status-{iid}")
    tenant_chips = _tenant_chips_html([], all_tenants=True)
    role_badge = ('<span class="badge badge-info" title="TIDE signs people in with this Keycloak">Sign-in</span>'
                  if signin else
                  '<span class="badge badge-secondary badge--xs" title="Recorded before 6.3.0; TIDE signs in with '
                  'the Keycloak marked Sign-in">Not used for sign-in</span>')
    confirm = ("Delete the Keycloak integration TIDE signs in with? Sign-in then uses the Keycloak settings in "
               ".env, and TIDE makes this integration again from them at its next start; with none, SSO sign-in stops."
               if signin else f"Delete Keycloak instance &#39;{lbl_esc}&#39;?")
    menu = _card_menu(
        "Keycloak", _test_attrs("keycloak", iid, f"keycloak-status-{iid}"),
        f'data-click="mgmt.keycloakEdit" data-id="{iid}" data-label="{lbl_esc}" data-url="{url_esc}" '
        f'data-internal-url="{internal_esc}" data-realm="{realm_esc}" data-client-id="{client_esc}" '
        f'data-pg-client-id="{pg_esc}" data-tls-verify="{"true" if i.get("tls_verify") else "false"}"',
        f'hx-delete="/api/management/keycloak/{iid}" hx-target="#mgmt-integrations" hx-swap="innerHTML" '
        f'hx-confirm="{confirm}"',
        # Which Keycloak groups give which role on which clients (#133): the sign-in Keycloak's.
        _menu_item("Role mapping", "users", "Role mapping",
                   'hx-get="/api/management/keycloak/role-mapping" hx-target="#modal-container" hx-swap="innerHTML"')
        if signin else "")

    return f'''
    <div class="system-card stack" data-integration="keycloak">
        <div class="system-card__title flex items-center justify-between">
            <div class="flex items-center gap-sm flex-wrap">
                <span class="fw-600">{lbl_esc}</span>
                <span class="badge badge-muted">Keycloak</span>
                {role_badge}
                {status_pill}
            </div>
            {menu}
        </div>
        <div class="system-card__desc mt-sm">
            <div class="kv-grid">
                <span class="text-secondary">Address</span>
                <span class="mono-ellipsis" title="{url_esc}">{url_esc}</span>
                {f'<span class="text-secondary">Internal address</span><span class="mono-ellipsis" title="{internal_esc}">{internal_esc}</span>' if internal_esc else ''}
                <span class="text-secondary">Realm</span>
                <span class="mono text-sm">{realm_esc}</span>
                <span class="text-secondary">Client ID</span>
                <span class="mono text-sm">{client_esc or '—'}</span>
                <span class="text-secondary">Client secret</span>
                <span class="text-secondary fs-sm">{configured(i.get("client_secret_enc"))}</span>
                <span class="text-secondary">Password-grant client</span>
                <span class="mono text-sm">{pg_esc or '—'}</span>
            </div>
        </div>
        <div class="system-card__footer card-footer-wrap">
            {tenant_chips}
        </div>
    </div>'''


# ---------------------------------------------------------------------------
# Client detail page partial helpers
# ---------------------------------------------------------------------------

def client_data_windows_context(client_id: str, db) -> dict:
    """For the client's Rule Monitoring settings, below the validation thresholds: how often it expects
    new data by default (``default_data_window``, in hours), TIDE's other defaults
    (``monitoring_defaults``), and the index patterns given a window of their own (``data_windows``)."""
    from app.services import data_freshness as df
    from app.services.tenant_manager import tenant_context_for
    rows = []
    try:
        with tenant_context_for(client_id), db.get_connection() as conn:
            own = df.windows(conn)
        labels = {s["id"]: s.get("label") or s["id"] for s in db.list_siem_inventory() or []}
        for (siem_id, pattern), w in sorted(own.items(), key=lambda kv: (kv[0][1].lower(), kv[0][0])):
            rows.append({"siem_id": siem_id, "pattern": pattern, "siem": labels.get(siem_id, siem_id),
                         "expected": "Not expected (a retired source)" if w["hours"] == df.NOT_EXPECTED
                         else f"Every {df.hours_text(w['hours'])}", "by": w["by"], "at": w["at"], "note": w["note"]})
    except Exception:
        logger.warning("Could not read the data windows of client %s", client_label(client_id), exc_info=True)
    from app.services.rule_alerts import DEFAULTS
    return {"data_windows": rows, "default_data_window": df.DEFAULT_HOURS, "monitoring_defaults": DEFAULTS}


def _refresh_monitoring(db, client_id: str) -> None:
    """Find again what the client's rules need (Rule Monitoring) after a setting it uses changed."""
    from app.services import rule_issues
    rule_issues.refresh_tenant(db, client_id, db.get_client_siem_scopes(client_id) or [])


@router.post("/clients/{client_id}/data-window/remove", response_class=HTMLResponse)
async def remove_data_window(request: Request, client_id: str, db: DbDep, user: ClientAdmin):
    """An index pattern's own window goes: new data is expected in it as in the client's others."""
    from starlette.concurrency import run_in_threadpool
    from app.services import data_freshness as df
    from app.services.tenant_manager import tenant_context_for
    form = await request.form()
    siem_id, pattern = str(form.get("siem_id") or ""), str(form.get("pattern") or "")
    with tenant_context_for(client_id), db.get_connection() as conn:
        df.set_window(conn, [siem_id], pattern, None, "", user.username)
    await run_in_threadpool(_refresh_monitoring, db, client_id)
    logger.info("Client %s: %s removed the data window of %s on %s", client_label(client_id), user.username, pattern,
                siem_label(siem_id))
    return _render_client_settings_partial(client_id, db, "monitoring", toast=f"{pattern}: new data is expected as for the client.")


def _render_client_siems_partial(client_id: str, db, toast: str = None, warning: str = None) -> HTMLResponse:
    """Re-render the client SIEMs section using Jinja2 partial, with a success toast and/or a warning."""
    import os
    from jinja2 import Environment, FileSystemLoader

    client = db.get_client(client_id)
    client_siems = db.get_client_siems(client_id)
    all_siems = db.list_siem_inventory()
    available_siems = all_siems

    # SIEM rule counts keyed by (siem_id, space). Keying by space alone
    # collapses two SIEMs that share a Kibana space-name into one bucket and
    # mis-labels rules in the grid (CLAUDE.md §8.2 guarantee 4). The legacy
    # space-only ``siem_rule_counts`` dict is kept (last-writer-wins) only
    # for templates that have not been migrated to the per-SIEM map yet.
    siem_rule_counts: dict = {}
    siem_rule_counts_by_pair: dict = {}
    siem_space_counts: dict = {}
    try:
        # Detection rules are per-tenant since 4.1.13 — read this client's
        # tenant DB directly, not the shared cache (which no longer holds
        # detection_rules).
        from app.services.tenant_manager import resolve_tenant_db_path
        from app.config import get_settings
        import duckdb, os
        tenant_path = resolve_tenant_db_path(client_id, get_settings().data_dir)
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
                siem_space_counts.setdefault(str(sid), {})[str(space)] = entry
                siem_rule_counts_by_pair[f'{sid}|{str(space).lower()}'] = entry
                siem_rule_counts[str(space)] = entry  # legacy fallback only
    except Exception:
        pass

    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
    template = env.get_template("partials/client_siems.html")
    from app.config import get_settings as _get_settings
    _settings = _get_settings()
    # Build a per-SIEM map of Kibana spaces so the Add-SIEM picker can show
    # ONLY the spaces that exist on the SIEM the operator selected. CLAUDE.md
    # §8.2 guarantee 1: a flat union across SIEMs leaks SIEM B's spaces into
    # SIEM A's picker, then the live-Kibana validator 404s the submission.
    # 4.1.5 → 4.1.9 used a flat ``known_kibana_spaces`` union; that is the
    # bug, and no template has one any more.
    siem_spaces_by_id: dict = {}
    try:
        for _si in (available_siems or []):
            _sid = _si.get("id") if isinstance(_si, dict) else getattr(_si, "id", None)
            if not _sid:
                continue
            collected: set = set()
            # 1. Persisted cache (siem_kibana_spaces, populated on Test
            # Connection success and on sync). Survives Kibana outages.
            try:
                for sp in (db.get_persisted_kibana_spaces(_sid) or []):
                    if sp:
                        collected.add(str(sp))
            except AttributeError:
                # Older db service without the helper — fall back to a
                # direct SELECT so we don't regress.
                try:
                    with db.get_shared_connection() as _c:
                        for (sp,) in _c.execute(
                            "SELECT DISTINCT space FROM siem_kibana_spaces "
                            "WHERE siem_id = ? AND space IS NOT NULL", [_sid]
                        ).fetchall():
                            if sp:
                                collected.add(str(sp))
                except Exception:
                    pass
            except Exception:
                pass
            # 2. Live discovery via the cached resolver (60s TTL).
            try:
                _live = _list_kibana_spaces(db, _sid)
                for sp in (_live or set()):
                    if sp:
                        collected.add(str(sp))
            except Exception as exc:
                logger.debug(
                    f"_render_client_siems_partial: live spaces for {_sid} failed: {exc!r}"
                )
            # 3. Spaces this SIEM has rules in (always trustworthy).
            for sp in (siem_space_counts.get(str(_sid), {}) or {}):
                collected.add(str(sp))
            siem_spaces_by_id[str(_sid)] = sorted(collected, key=str.lower)
    except Exception as exc:
        logger.warning(f"_render_client_siems_partial: per-SIEM space build failed: {exc!r}")

    html = template.render(
        client=client, client_siems=client_siems,
        available_siems=available_siems, siem_rule_counts=siem_rule_counts,
        siem_rule_counts_by_pair=siem_rule_counts_by_pair,
        siem_space_counts=siem_space_counts,
        siem_spaces_by_id=siem_spaces_by_id,
        settings=_settings,
        **destination_colors_context(client_siems),
    )
    return HTMLResponse(html + _toast_oob(toast) + _toast_oob(warning, "warning"))


def destination_colors_context(client_siems: list) -> dict:
    """The colours Linked SIEMs offers (partials/client_siems.html): the palette's swatches, and the
    first of them none of this client's destinations has, which a new link starts on. The client
    page passes it as this section's redraw does, so its swatches are there from the start."""
    from app.services.database import DESTINATION_COLOR_PALETTE
    used = {s.get("color") for s in client_siems or [] if s.get("color")}
    return {
        "destination_color_palette": DESTINATION_COLOR_PALETTE,
        "next_free_color": next((c for c in DESTINATION_COLOR_PALETTE if c not in used),
                                DESTINATION_COLOR_PALETTE[len(used) % len(DESTINATION_COLOR_PALETTE)]),
    }


def _toast_oob(toast: str = None, kind: str = "success") -> str:
    """A toast (success, or ``warning``) to send beside a re-rendered section (out of band), or nothing."""
    from html import escape
    if not toast:
        return ""
    return f'<div hx-swap-oob="afterbegin:#toast-container"><div class="toast toast-{kind}">{escape(toast)}</div></div>'


def _render_client_settings_partial(client_id: str, db, part: str, toast: str = None) -> HTMLResponse:
    """Re-render one of the sections of the client's Rule settings tab (#108): ``part`` is
    "validation" (partials/client_validation.html) or "monitoring" (partials/client_monitoring.html)."""
    import os
    from jinja2 import Environment, FileSystemLoader
    from app.config import get_settings
    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
    html = env.get_template(f"partials/client_{part}.html").render(
        client=db.get_client(client_id), settings=get_settings(), **client_data_windows_context(client_id, db))
    return HTMLResponse(html + _toast_oob(toast))


def _client_connector_rows(client_id: str, db) -> tuple[list, list]:
    """Return ``(linked, available)`` connector dicts for ``client_id``.

    Each entry carries the vendor label (resolved against the connector
    registry) so the partial doesn't have to know how vendors are
    registered. Used by both the client detail page renderer in
    :mod:`app.main` and :func:`_render_client_connectors_partial` below
    so the two surfaces stay in sync after every link / unlink.
    """
    from app.services.cti_connectors import all_vendors
    vendor_by_name = {v.name: v.label for v in all_vendors()}
    all_connectors = db.list_cti_connectors()
    linked_ids: set[str] = set()
    linked: list = []
    for c in all_connectors:
        members = db.get_cti_connector_clients(c["id"])
        if any((m.get("id") == client_id) for m in members):
            linked_ids.add(c["id"])
            linked.append({
                "id": c["id"],
                "vendor": c.get("vendor"),
                "vendor_label": vendor_by_name.get(c.get("vendor")) or c.get("vendor"),
                "label": c.get("label"),
                "is_active": c.get("is_active", True),
                "last_status": c.get("last_status"),
                "last_run_at": c.get("last_run_at"),
            })
    available = [
        {
            "id": c["id"],
            "vendor": c.get("vendor"),
            "vendor_label": vendor_by_name.get(c.get("vendor")) or c.get("vendor"),
            "label": c.get("label"),
        }
        for c in all_connectors if c["id"] not in linked_ids
    ]
    return linked, available


def _render_client_connectors_partial(client_id: str, db, toast: str = None) -> HTMLResponse:
    """Re-render the per-tenant ``Linked CTI connectors`` section.

    Like the other client sections' renderers, so the link / unlink
    endpoints can swap just the affected section instead of repainting
    the full client detail page.
    """
    from html import escape
    import os
    from jinja2 import Environment, FileSystemLoader

    client = db.get_client(client_id)
    linked, available = _client_connector_rows(client_id, db)

    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
    template = env.get_template("partials/client_connectors.html")
    html = template.render(
        client=client,
        client_connectors=linked,
        available_connectors=available,
    )

    toast_html = ""
    if toast:
        toast_html = (
            f'<div hx-swap-oob="afterbegin:#toast-container">'
            f'<div class="toast toast-success">{escape(toast)}</div></div>'
        )

    return HTMLResponse(f"{html}{toast_html}")


def _decorate_client_users(db, client_id: str, client_users: list) -> None:
    """Give each assigned user their roles on this client (``_roles``) and how they sign in (``_source``,
    as Settings → Management → Users shows it)."""
    starts = db.keycloak_defaults()
    for u in client_users:
        u["_roles"] = db.get_user_roles(u["id"], client_id=client_id)
        u["_source"] = _source_badge(u.get("auth_provider"), starts.get(u["id"]))


def _render_client_users_partial(client_id: str, db, toast: str = None, viewer=None,
                                 toast_level: str = "success") -> HTMLResponse:
    """Re-render the client users section using Jinja2 partial."""
    from html import escape
    import os
    from jinja2 import Environment, FileSystemLoader

    client = db.get_client(client_id)
    client_users = db.get_client_users(client_id)
    all_users = db.get_all_users()
    all_roles = db.get_all_roles()
    # Decorate each assigned user with their roles for THIS tenant (several allowed) so
    # the template can tick them without doing N queries itself.
    _decorate_client_users(db, client_id, client_users)
    assigned_ids = {u["id"] for u in client_users}
    available_users = [u for u in all_users if u["id"] not in assigned_ids]

    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
    template = env.get_template("partials/client_users.html")
    html = template.render(
        client=client, client_users=client_users,
        available_users=available_users,
        all_roles=all_roles, viewer=viewer,
    )

    toast_html = ""
    if toast:
        toast_html = (
            f'<div hx-swap-oob="afterbegin:#toast-container">'
            f'<div class="toast toast-{toast_level}">{escape(toast)}</div></div>'
        )

    return HTMLResponse(f"{html}{toast_html}")


def _render_client_systems_partial(client_id: str, db, toast: str = None) -> HTMLResponse:
    """Re-render the client systems section using Jinja2 partial."""
    from html import escape
    import os
    from jinja2 import Environment, FileSystemLoader
    from app.inventory_engine import list_systems, list_playbooks, get_system_summaries
    from app.services.tenant_manager import tenant_context_for

    client = db.get_client(client_id)
    with tenant_context_for(client_id):
        client_systems = list_systems(client_id=client_id)
        all_systems = list_systems()
        system_summaries = get_system_summaries(client_id=client_id)
    assigned_ids = {s.id for s in client_systems}
    available_systems = [s for s in all_systems if s.id not in assigned_ids]
    all_clients = [c for c in db.list_clients() if c["id"] != client_id]

    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
    template = env.get_template("partials/client_systems.html")
    html = template.render(
        client=client, client_systems=client_systems,
        system_summaries=system_summaries,
        available_systems=available_systems,
        all_clients=all_clients,
    )

    # OOB update the edit-systems-modal in client_detail.html
    sys_options = "".join(
        f'<option value="{s.id}">{escape(s.name)}'
        f'{" (" + escape(s.classification) + ")" if s.classification else ""}'
        f'</option>'
        for s in available_systems
    )
    client_opts = "".join(
        f'<option value="{c["id"]}">{escape(c["name"])}</option>'
        for c in all_clients
    )

    # Rebuild the edit-systems-modal OOB
    sys_list_items = ""
    for s in client_systems:
        cls_badge = f' <span class="badge badge-muted fs-2xs">{escape(s.classification)}</span>' if s.classification else ""
        sys_list_items += (
            f'<div class="list-row">'
            f'<span>{escape(s.name)}{cls_badge}</span>'
            f'<div class="flex gap-xs">'
            f'<button class="btn btn-ghost btn-xs" data-click="clientDetail.moveSystem" data-id="{s.id}" data-name="{escape(s.name)}">'
            f'{_icon("arrow-right-left", "12")} Move</button>'
            f'<button class="btn btn-ghost btn-xs text-danger" hx-delete="/api/management/clients/{client_id}/systems/{s.id}" hx-target="#client-systems-section" hx-swap="innerHTML" hx-confirm="Remove \'{escape(s.name)}\' from this client?">'
            f'{_icon("x", "12")} Remove</button>'
            f'</div></div>'
        )

    modal_body = '<div class="stack gap-md">'
    if client_systems:
        modal_body += f'<div><label class="form-label">Current systems</label><div class="stack gap-xs">{sys_list_items}</div></div>'
    if available_systems:
        modal_body += (
            f'<hr class="divider-line">'
            f'<form hx-post="/api/management/clients/{client_id}/systems" hx-target="#client-systems-section" hx-swap="innerHTML" class="stack gap-ms" data-request-hides="edit-systems-modal">'
            f'<label class="form-label">Add system</label>'
            f'<select name="system_id" class="form-input" required><option value="" disabled selected>Select a system&hellip;</option>{sys_options}</select>'
            f'<button type="submit" class="btn btn-primary btn-sm">{_icon("plus", "14")} Add system</button></form>'
        )
    if all_clients:
        modal_body += (
            f'<hr class="divider-line">'
            f'<form hx-post="/api/management/clients/{client_id}/move-from" hx-target="#client-systems-section" hx-swap="innerHTML" class="stack gap-ms" data-request-hides="edit-systems-modal">'
            f'<label class="form-label">Move from Another Client</label>'
            f'<select name="source_client_id" class="form-input" required hx-get="/api/management/clients/{client_id}/move-from/systems" hx-target="#edit-move-from-system-select" hx-trigger="change" hx-include="this" hx-swap="innerHTML">'
            f'<option value="" disabled selected>Select source client&hellip;</option>{client_opts}</select>'
            f'<select name="system_id" id="edit-move-from-system-select" class="form-input" required><option value="" disabled selected>Select a source client first&hellip;</option></select>'
            f'<button type="submit" class="btn btn-primary btn-sm">{_icon("arrow-right-left", "14")} Move here</button></form>'
        )
    modal_body += (
        f'<div class="flex justify-end">'
        f'<button type="button" class="btn btn-secondary btn-sm" data-click="el.hide" data-target="edit-systems-modal">Close</button></div></div>'
    )

    edit_modal_oob = (
        f'<div id="edit-systems-modal" class="modal-overlay" style="display:none;" hx-swap-oob="true" '
        f'data-click="backdrop.hide">'
        f'<div class="modal-content modal-md"><div class="modal-header">'
        f'<h3 class="modal-title">Manage systems — {escape(client["name"])}</h3>'
        f'{_close_button('data-click="el.hide" data-target="edit-systems-modal"')}</div>'
        f'{modal_body}</div></div>'
    )

    toast_html = ""
    if toast:
        toast_html = (
            f'<div hx-swap-oob="afterbegin:#toast-container">'
            f'<div class="toast toast-success">{escape(toast)}</div></div>'
        )

    return HTMLResponse(f"{html}{edit_modal_oob}{toast_html}")


def can_switch_to_client(user, client_id: str, db) -> bool:
    """Whether ``user`` may make ``client_id`` their active client (the rule /api/clients/switch
    enforces): superadmins may use any client, everyone else only those they are assigned to."""
    return bool(user) and (user.is_superadmin or client_id in db.get_user_client_ids(user.id))


def _render_client_baselines_partial(client_id: str, db, user, toast: str = None) -> HTMLResponse:
    """Re-render the client baselines section using Jinja2 partial."""
    from html import escape
    import os
    from jinja2 import Environment, FileSystemLoader
    from app.inventory_engine import list_playbooks
    from app.services.tenant_manager import tenant_context_for

    client = db.get_client(client_id)
    with tenant_context_for(client_id):
        client_baselines = list_playbooks(client_id=client_id)
        all_baselines = list_playbooks()
    assigned_ids = {b.id for b in client_baselines}
    available_baselines = [b for b in all_baselines if b.id not in assigned_ids]
    other_clients = [c for c in db.list_clients() if c["id"] != client_id]

    templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
    env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
    template = env.get_template("partials/client_baselines.html")
    html = template.render(
        client=client, client_baselines=client_baselines,
        available_baselines=available_baselines,
        all_clients=other_clients,
        can_switch=can_switch_to_client(user, client_id, db),
    )

    # OOB update the edit-baselines-modal
    bl_list_items = ""
    for b in client_baselines:
        bl_list_items += (
            f'<div class="list-row">'
            f'<span>{escape(b.name)}</span>'
            f'<button class="btn btn-ghost btn-xs text-danger" hx-delete="/api/management/clients/{client_id}/baselines/{b.id}" hx-target="#client-baselines-section" hx-swap="innerHTML" hx-confirm="Remove \'{escape(b.name)}\' from this client?">'
            f'{_icon("x", "12")} Remove</button></div>'
        )

    bl_options = "".join(
        f'<option value="{b.id}">{escape(b.name)}</option>'
        for b in available_baselines
    )
    client_opts = "".join(
        f'<option value="{c["id"]}">{escape(c["name"])}</option>'
        for c in other_clients
    )

    modal_body = '<div class="stack gap-md">'
    if client_baselines:
        modal_body += f'<div><label class="form-label">Current baselines</label><div class="stack gap-xs">{bl_list_items}</div></div>'
    if available_baselines:
        modal_body += (
            f'<hr class="divider-line">'
            f'<form hx-post="/api/management/clients/{client_id}/baselines" hx-target="#client-baselines-section" hx-swap="innerHTML" class="stack gap-ms" data-request-hides="edit-baselines-modal">'
            f'<label class="form-label">Add baseline</label>'
            f'<select name="baseline_id" class="form-input" required><option value="" disabled selected>Select a baseline&hellip;</option>{bl_options}</select>'
            f'<button type="submit" class="btn btn-primary btn-sm">{_icon("plus", "14")} Add baseline</button></form>'
        )
    if other_clients:
        modal_body += (
            f'<hr class="divider-line">'
            f'<form hx-post="/api/management/clients/{client_id}/clone-baseline" hx-target="#client-baselines-section" hx-swap="innerHTML" class="stack gap-ms" data-request-hides="edit-baselines-modal">'
            f'<label class="form-label">Clone from Another Client</label>'
            f'<select name="source_client_id" class="form-input" required hx-get="/api/management/clients/{client_id}/clone-baseline/baselines" hx-target="#edit-clone-baseline-select" hx-trigger="change" hx-include="this" hx-swap="innerHTML">'
            f'<option value="" disabled selected>Select source client&hellip;</option>{client_opts}</select>'
            f'<select name="baseline_id" id="edit-clone-baseline-select" class="form-input" required><option value="" disabled selected>Select a source client first&hellip;</option></select>'
            f'<button type="submit" class="btn btn-primary btn-sm">{_icon("copy", "14")} Clone baseline</button></form>'
        )
    modal_body += (
        f'<div class="flex justify-end">'
        f'<button type="button" class="btn btn-secondary btn-sm" data-click="el.hide" data-target="edit-baselines-modal">Close</button></div></div>'
    )

    edit_modal_oob = (
        f'<div id="edit-baselines-modal" class="modal-overlay" style="display:none;" hx-swap-oob="true" '
        f'data-click="backdrop.hide">'
        f'<div class="modal-content modal-md"><div class="modal-header">'
        f'<h3 class="modal-title">Manage baselines — {escape(client["name"])}</h3>'
        f'{_close_button('data-click="el.hide" data-target="edit-baselines-modal"')}</div>'
        f'{modal_body}</div></div>'
    )

    toast_html = ""
    if toast:
        toast_html = (
            f'<div hx-swap-oob="afterbegin:#toast-container">'
            f'<div class="toast toast-success">{escape(toast)}</div></div>'
        )

    return HTMLResponse(f"{html}{edit_modal_oob}{toast_html}")



# ===========================================================================
# Phase E (4.1.7): Read-only Query tab
# ---------------------------------------------------------------------------
# Super-admin diagnostic surface for inspecting the shared TIDE catalog and
# any per-tenant DuckDB file. All execution paths are read-only:
#   - DuckDB is opened with read_only=True on a snapshot copy (live writer
#     holds an exclusive file lock, so we never contend with it)
#   - SQL is single-statement and the leading keyword must be allow-listed
#   - Results are capped at MAX_ROWS to keep the UI responsive
#   - Target databases are resolved against the on-disk data dir; arbitrary
#     filesystem paths are rejected
# ===========================================================================

import os as _os_q
import re as _re_q
import time as _time_q

from starlette.concurrency import run_in_threadpool as _run_in_threadpool_q

from app.services.sql_guard import SqlRejected, check_references, own_tables

try:
    import duckdb as _duckdb_q
except Exception:  # pragma: no cover - duckdb is a hard dep at runtime
    _duckdb_q = None

_QUERY_MAX_ROWS = 500
_QUERY_ALLOWED_KEYWORDS = {
    "SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "SUMMARIZE",
}
_QUERY_FORBIDDEN_TOKENS = (
    "ATTACH", "COPY", "EXPORT", "IMPORT", "INSTALL", "LOAD",
    "PRAGMA", "CALL", "CREATE", "DROP", "INSERT", "UPDATE",
    "DELETE", "ALTER", "TRUNCATE", "VACUUM", "CHECKPOINT",
)

_QUERY_PRESETS = [
    {"id": "schema_version", "label": "Schema version (current)", "target": "shared",
     "sql": "SELECT MAX(version) AS schema_version FROM schema_version"},
    {"id": "schema_history", "label": "Schema migration history", "target": "shared",
     "sql": "SELECT version, applied_at FROM schema_version ORDER BY version DESC LIMIT 50"},
    {"id": "tenants", "label": "Tenants and their DuckDB files", "target": "shared",
     "sql": ("SELECT id, name, slug, db_filename, is_default, created_at "
             "FROM clients ORDER BY is_default DESC, name")},
    {"id": "siem_inventory", "label": "SIEM inventory", "target": "shared",
         "sql": ("SELECT id, label, siem_type, base_url, kibana_url, "
             "(api_token_enc IS NOT NULL AND LENGTH(TRIM(api_token_enc)) > 0) "
             "AS has_token, created_at "
             "FROM siem_inventory ORDER BY label")},
    {"id": "client_siem_map", "label": "Tenant - SIEM - space mappings", "target": "shared",
     "sql": ("SELECT csm.client_id, c.name AS client_name, csm.siem_id, "
             "s.label AS siem_name, csm.name AS destination_name, csm.space "
             "FROM client_siem_map csm "
             "LEFT JOIN clients c ON c.id = csm.client_id "
             "LEFT JOIN siem_inventory s ON s.id = csm.siem_id "
             "ORDER BY c.name, s.label, csm.name")},
    {"id": "siem_kibana_spaces", "label": "Persisted Kibana space cache (Migration 41)",
     "target": "shared",
     "sql": ("SELECT siem_id, space, discovered_at "
             "FROM siem_kibana_spaces ORDER BY siem_id, space")},
    {"id": "sync_history_recent", "label": "Recent sync runs (Migration 42)",
     "target": "shared",
     "sql": ("SELECT started_at, sync_kind, status, total_count, duration_ms, "
             "substr(coalesce(error,''), 1, 200) AS error_preview "
             "FROM sync_history ORDER BY started_at DESC LIMIT 50")},
    {"id": "sync_history_failures", "label": "Sync failures and partials (last 50)",
     "target": "shared",
     "sql": ("SELECT started_at, sync_kind, status, total_count, duration_ms, "
             "substr(coalesce(error,''), 1, 500) AS error_preview "
             "FROM sync_history WHERE status IN ('failed','partial') "
             "ORDER BY started_at DESC LIMIT 50")},
    {"id": "users_overview", "label": "Users and superadmin flag", "target": "shared",
     "sql": ("SELECT id, username, email, is_superadmin, created_at "
             "FROM users ORDER BY username")},
    {"id": "tenant_tables", "label": "Tables in selected tenant DB", "target": "tenant",
     "sql": ("SELECT table_name FROM information_schema.tables "
             "WHERE table_schema = 'main' ORDER BY table_name")},
    {"id": "tenant_systems", "label": "Systems in selected tenant DB", "target": "tenant",
     "sql": "SELECT id, name, classification, created_at FROM systems ORDER BY name"},
    {"id": "tenant_threat_actors", "label": "Threat actors in selected tenant DB",
     "target": "tenant",
     "sql": ("SELECT name, origin, ttp_count, source, last_updated FROM threat_actors "
             "ORDER BY last_updated DESC NULLS LAST LIMIT 100")},
    # 4.1.14: SIEM/space introspection presets. Pinned to target='tenant'
    # because since 4.1.13 (Migration 45) `detection_rules` lives in each
    # tenant DB, not the shared DB. Running these in shared scope would
    # error with `Table does not exist`.
    {"id": "rules_per_siem_space_role",
     "label": "Rule count per SIEM/space destination",
     "target": "tenant",
     "sql": ("SELECT m.siem_id, m.space, m.name AS destination_name, "
             "COUNT(r.rule_id) AS rule_count "
             "FROM client_siem_map m "
             "LEFT JOIN detection_rules r "
             "ON m.siem_id = r.siem_id AND m.space = r.space "
             "GROUP BY m.siem_id, m.space, m.name;")},
    {"id": "top10_rules_prod_vs_staging",
     "label": "Top 10 rules per destination",
     "target": "tenant",
     "sql": ("SELECT m.name AS destination_name, m.siem_id, m.space, r.name "
             "FROM client_siem_map m "
             "JOIN detection_rules r "
             "ON m.siem_id = r.siem_id AND m.space = r.space "
             "ORDER BY m.name, r.name LIMIT 10;")},
]


def _query_toast(message: str, level: str = "success") -> str:
    css = {
        "success": "toast-success",
        "warning": "toast-warning",
        "error": "toast-error",
    }.get(level, "toast-success")
    return (
        '<div hx-swap-oob="afterbegin:#toast-container">'
        f'<div class="toast {css}">{_esc(message)}</div>'
        '</div>'
    )


def _all_query_presets(db) -> list:
    """Built-ins + saved templates as a single preset payload."""
    presets = [dict(p) for p in _QUERY_PRESETS]
    for row in db.list_query_templates():
        presets.append({
            "id": f"custom:{row['id']}",
            "label": row.get("name") or "(unnamed)",
            "target": row.get("target_key") or "shared",
            "sql": row.get("sql_text") or "",
            "kind": "custom",
            "template_id": row.get("id"),
            "name": row.get("name") or "",
        })
    return presets


def _resolve_query_targets(db) -> list:
    """Enumerate the DuckDB files we are willing to query."""
    targets: list = []
    shared_path = db.db_path
    targets.append({
        "key": "shared",
        "label": f"Shared catalog ({_os_q.path.basename(shared_path)})",
        "path": shared_path,
        "kind": "shared",
    })
    data_dir = _os_q.path.dirname(shared_path)
    try:
        clients = db.list_clients()
    except Exception:
        clients = []
    for c in clients:
        fname = c.get("db_filename")
        if not fname:
            continue
        if "/" in fname or "\\" in fname or fname.startswith("."):
            continue
        path = _os_q.path.join(data_dir, fname)
        if not _os_q.path.exists(path):
            continue
        targets.append({
            "key": f"tenant:{c['id']}",
            "label": f"{c['name']} ({fname})",
            "path": path,
            "kind": "tenant",
            "client_id": c["id"],
            "client_name": c["name"],
        })
    return targets


def _target_path(db, key: str):
    for t in _resolve_query_targets(db):
        if t["key"] == key:
            return t["path"]
    return None


def _validate_sql(sql: str):
    """Return (cleaned_sql, error). Read-only, single-statement only."""
    if not sql or not sql.strip():
        return None, "SQL is empty."
    s = sql.strip()
    if s.endswith(";"):
        s = s[:-1].rstrip()
    if ";" in s:
        return None, "Only a single statement is allowed (no ';' in body)."
    head = s
    while head.startswith("--"):
        nl = head.find("\n")
        if nl < 0:
            return None, "SQL is empty after comments."
        head = head[nl + 1:].lstrip()
    m = _re_q.match(r"\s*([A-Za-z]+)", head)
    if not m:
        return None, "Could not parse a leading keyword."
    kw = m.group(1).upper()
    if kw not in _QUERY_ALLOWED_KEYWORDS:
        return None, f"Statement type '{kw}' is not allowed (read-only mode)."
    upper = s.upper()
    for tok in _QUERY_FORBIDDEN_TOKENS:
        if _re_q.search(r"(^|[^A-Z_])" + _re_q.escape(tok) + r"([^A-Z_]|$)", upper):
            return None, f"Forbidden token '{tok}' present."
    return s, None


_QUERY_TABLE_NAME = _re_q.compile(r'"?([A-Za-z_][A-Za-z0-9_]*)"?')


def _check_query(conn, sql: str) -> None:
    """Raise SqlRejected unless the statement reads only the target database's own tables, so it
    cannot read a file (a path as a table, read_csv, query('...')). SHOW, DESCRIBE and SUMMARIZE
    name one of those tables or wrap a query; EXPLAIN wraps a query."""
    m = _re_q.match(r"\s*(?:--[^\n]*\n\s*)*([A-Za-z]+)\b(.*)", sql, _re_q.S)
    kw, rest = m.group(1).upper(), m.group(2).strip()
    if kw in ("SELECT", "WITH"):
        check_references(conn, sql, catalog_views=True)
    elif kw == "EXPLAIN":
        check_references(conn, _re_q.sub(r"^ANALYZE\b", "", rest, flags=_re_q.I).strip(), catalog_views=True)
    elif kw == "SHOW" and _re_q.fullmatch(r"(ALL\s+)?TABLES", rest, _re_q.I):
        return
    elif kw in ("SHOW", "DESCRIBE", "DESC", "SUMMARIZE"):
        name = _QUERY_TABLE_NAME.fullmatch(rest)
        if name:
            if name.group(1).lower() not in own_tables(conn):
                raise SqlRejected(f"Unknown table: {name.group(1)}")
        elif kw == "SHOW":
            raise SqlRejected("SHOW takes TABLES or a table name.")
        else:
            check_references(conn, rest, catalog_views=True)
    else:
        raise SqlRejected(f"Statement type '{kw}' is not allowed (read-only mode).")


def _render_query_results(rows, cols, elapsed_ms, truncated, source=""):
    source_note = f'<div class="text-secondary text-sm m-0 mb-sm">{_esc(source)}</div>' if source else ""
    if not rows:
        return (
            f'{source_note}<div class="text-secondary p-ms">'
            f'No rows. ({elapsed_ms} ms)</div>'
        )
    head = "".join(f"<th>{_esc(c)}</th>" for c in cols)
    body_rows = []
    for r in rows:
        cells = []
        for v in r:
            if v is None:
                cells.append('<td class="text-secondary"><em>null</em></td>')
            else:
                txt = str(v)
                if len(txt) > 500:
                    txt = txt[:500] + "…"
                cells.append(f"<td>{_esc(txt)}</td>")
        body_rows.append("<tr>" + "".join(cells) + "</tr>")
    note = ""
    if truncated:
        note = (
            f'<div class="text-secondary text-sm py-sm">'
            f'Truncated to {_QUERY_MAX_ROWS} rows.</div>'
        )
    return (
        f'{source_note}<div class="text-secondary text-sm m-0 mb-sm">'
        f'{len(rows)} row(s) - {elapsed_ms} ms</div>'
        f'<div class="table-scroll">'
        f'<table class="data-table w-full text-sm">'
        f'<thead><tr>{head}</tr></thead><tbody>{"".join(body_rows)}</tbody></table>'
        f'</div>{note}'
    )


def _render_query_tab(
    targets,
    presets,
    *,
    selected_preset: str = "",
    target_value: str = "shared",
    sql_value: str = "",
    query_name: str = "",
):
    _snapshot_sweep()                       # opening the page frees expired query copies
    selected_preset = (selected_preset or "").strip()
    target_value = (target_value or "shared").strip() or "shared"
    sql_value = sql_value or ""
    query_name = query_name or ""

    target_options = "".join(
        f'<option value="{_esc(t["key"])}"'
        f'{" selected" if t["key"] == target_value else ""}>'
        f'{_esc(t["label"])}</option>'
        for t in targets
    )

    builtins = [p for p in presets if p.get("kind") != "custom"]
    custom = [p for p in presets if p.get("kind") == "custom"]

    def _opts(rows):
        return "".join(
            f'<option value="{_esc(p["id"])}"'
            f'{" selected" if p["id"] == selected_preset else ""}>'
            f'{_esc(p["label"])}</option>'
            for p in rows
        )

    preset_options = '<option value="">-- pick a preset --</option>'
    if builtins:
        preset_options += f'<optgroup label="Built-in">{_opts(builtins)}</optgroup>'
    if custom:
        preset_options += f'<optgroup label="Saved">{_opts(custom)}</optgroup>'

    presets_json = htmlsafe_json_dumps({p["id"]: p for p in presets})
    is_custom_selected = selected_preset.startswith("custom:")
    return f"""
<div id="mgmt-query-root">
<div class="text-secondary section-intro">
  Read-only DuckDB query manager. Save reusable SQL snippets, run them against
  shared or tenant DuckDB targets, and delete saved templates when obsolete.
  Only <code>SELECT / WITH / SHOW / DESCRIBE /
  EXPLAIN / SUMMARIZE</code> statements are allowed and results are capped at
  {_QUERY_MAX_ROWS} rows. Targets are resolved from the on-disk data directory;
  arbitrary file paths are rejected. Queries run against a read-only copy of the
  database, so the live one is never touched or blocked. A copy is reused for
  {_SNAPSHOT_TTL // 60} minutes; tick <strong>Fresh copy</strong> to query the data as it is now.
</div>
<form id="mgmt-query-form"
      hx-post="/api/management/query/exec"
      hx-target="#mgmt-query-results"
      hx-swap="innerHTML"
      class="stack gap-sm">
  <div class="flex items-end gap-sm flex-wrap">
    <label class="field-col">
      <span class="form-label m-0">Database</span>
            <select id="mgmt-query-target" name="target" class="form-input" required>{target_options}</select>
    </label>
    <label class="field-col">
      <span class="form-label m-0">Predefined query</span>
            <select id="mgmt-query-preset" name="preset_id" class="form-input"
              data-change="mgmt.queryPreset">{preset_options}</select>
    </label>
  </div>
    <label class="stack gap-xs field-narrow">
        <span class="form-label m-0">Template name</span>
        <input id="mgmt-query-name" name="query_name" type="text" class="form-input"
                     maxlength="120" placeholder="e.g. Recent failed syncs"
                     value="{_esc(query_name)}">
    </label>
  <label class="stack gap-xs">
    <span class="form-label m-0">SQL</span>
    <textarea id="mgmt-query-sql" name="sql" class="form-input mono text-sm" rows="6" required
              placeholder="SELECT * FROM clients LIMIT 10"
                           >{_esc(sql_value)}</textarea>
  </label>
  <div class="flex items-center gap-sm flex-wrap">
    <button type="submit" class="btn btn-primary btn-sm">Run query</button>
    <label class="flex items-center gap-xs text-sm" title="Take a new copy of the database for this query, instead of reusing one up to {_SNAPSHOT_TTL // 60} minutes old">
      <input type="checkbox" name="fresh" value="1"> Fresh copy
    </label>
        <button type="button" class="btn btn-secondary btn-sm"
                        hx-post="/api/management/query/save"
                        hx-include="#mgmt-query-form"
                        hx-target="#mgmt-query-root"
                        hx-swap="outerHTML">Save</button>
        <button id="mgmt-query-delete" type="button" class="btn btn-secondary btn-sm"
                        hx-post="/api/management/query/delete"
                        hx-include="#mgmt-query-form"
                        hx-target="#mgmt-query-root"
                        hx-swap="outerHTML"
                        {"" if is_custom_selected else "disabled"}>Delete</button>
    <button type="button" class="btn btn-secondary btn-sm"
            data-click="mgmt.queryNew">Add / New</button>
    <span class="text-secondary fs-sm">
      Read-only - {_QUERY_MAX_ROWS}-row cap
    </span>
  </div>
</form>
<div id="mgmt-query-results" class="mt-md"></div>
<script type="application/json" id="mgmt-query-presets">{presets_json}</script>
</div>
"""


@router.get("/tab/query", response_class=HTMLResponse)
def tab_query(request: Request, db: DbDep, user: RequireSuperadmin):
    """Read-only Query tab partial with template CRUD. Super-admin only."""
    targets = _resolve_query_targets(db)
    presets = _all_query_presets(db)
    return HTMLResponse(_render_query_tab(targets, presets))


@router.post("/query/save", response_class=HTMLResponse)
async def query_save(request: Request, db: DbDep, user: RequireSuperadmin):
    """Create/update a saved query template, then re-render the query tab."""
    form = await request.form()
    query_name = str(form.get("query_name", "")).strip()
    target_key = str(form.get("target", "shared")).strip() or "shared"
    selected_preset = str(form.get("preset_id", "")).strip()
    sql_raw = str(form.get("sql", ""))

    targets = _resolve_query_targets(db)
    presets = _all_query_presets(db)

    if not _target_path(db, target_key):
        body = _render_query_tab(
            targets,
            presets,
            selected_preset=selected_preset,
            target_value=target_key,
            sql_value=sql_raw,
            query_name=query_name,
        )
        return HTMLResponse(_query_toast("Unknown or unavailable database target.", "warning") + body)

    cleaned, err = _validate_sql(sql_raw)
    if err:
        body = _render_query_tab(
            targets,
            presets,
            selected_preset=selected_preset,
            target_value=target_key,
            sql_value=sql_raw,
            query_name=query_name,
        )
        return HTMLResponse(_query_toast(err, "warning") + body)

    if not query_name:
        body = _render_query_tab(
            targets,
            presets,
            selected_preset=selected_preset,
            target_value=target_key,
            sql_value=cleaned,
            query_name=query_name,
        )
        return HTMLResponse(_query_toast("Template name is required to save.", "warning") + body)

    try:
        row, created = db.save_query_template(
            query_name,
            cleaned,
            target_key=target_key,
            created_by_user_id=user.id,
        )
    except ValueError as exc:
        body = _render_query_tab(
            targets,
            presets,
            selected_preset=selected_preset,
            target_value=target_key,
            sql_value=cleaned,
            query_name=query_name,
        )
        return HTMLResponse(_query_toast(str(exc), "warning") + body)

    presets = _all_query_presets(db)
    selected = f"custom:{row['id']}"
    body = _render_query_tab(
        targets,
        presets,
        selected_preset=selected,
        target_value=row.get("target_key") or target_key,
        sql_value=row.get("sql_text") or cleaned,
        query_name=row.get("name") or query_name,
    )
    action = "saved" if created else "updated"
    return HTMLResponse(_query_toast(f"Query template '{row.get('name')}' {action}.") + body)


@router.post("/query/delete", response_class=HTMLResponse)
async def query_delete(request: Request, db: DbDep, user: RequireSuperadmin):
    """Delete a saved query template, then re-render the query tab."""
    form = await request.form()
    selected_preset = str(form.get("preset_id", "")).strip()
    target_key = str(form.get("target", "shared")).strip() or "shared"
    sql_raw = str(form.get("sql", ""))
    query_name = str(form.get("query_name", "")).strip()

    targets = _resolve_query_targets(db)
    presets = _all_query_presets(db)

    if not selected_preset.startswith("custom:"):
        body = _render_query_tab(
            targets,
            presets,
            selected_preset=selected_preset,
            target_value=target_key,
            sql_value=sql_raw,
            query_name=query_name,
        )
        return HTMLResponse(_query_toast("Pick a saved query in the dropdown before deleting.", "warning") + body)

    template_id = selected_preset.split(":", 1)[1].strip()
    deleted = db.delete_query_template(template_id)
    presets = _all_query_presets(db)
    body = _render_query_tab(targets, presets)
    if deleted:
        return HTMLResponse(_query_toast("Saved query deleted.") + body)
    return HTMLResponse(_query_toast("Saved query not found (it may already be deleted).", "warning") + body)


@router.post("/query/exec", response_class=HTMLResponse)
async def query_exec(request: Request, db: DbDep, user: RequireSuperadmin):
    """Execute a single read-only SQL statement against a known DuckDB file."""
    if _duckdb_q is None:
        return HTMLResponse(
            '<div class="alert alert-danger">DuckDB driver not available.</div>'
        )
    form = await request.form()
    target_key = str(form.get("target", "")).strip()
    sql_raw = str(form.get("sql", ""))
    path = _target_path(db, target_key)
    if not path:
        return HTMLResponse(
            '<div class="alert alert-danger">Unknown or unavailable database target.</div>'
        )
    cleaned, err = _validate_sql(sql_raw)
    if err:
        return HTMLResponse(f'<div class="alert alert-danger">{_esc(err)}</div>')
    fresh = str(form.get("fresh", "")).lower() in ("1", "true", "on")
    # Copying the file and running the query can take seconds: keep it off the event loop.
    return HTMLResponse(await _run_in_threadpool_q(_run_query, path, target_key, cleaned, fresh))


# ── Query snapshots ──────────────────────────────────────────────────────────────────────────────
# A query never touches the live file: it runs on a private copy, opened read-only with DuckDB's
# own file and network access switched off, so even a statement that slipped past _validate_sql /
# _check_query can neither change TIDE's data nor read anything but that copy. The copy is reused
# for _SNAPSHOT_TTL seconds (each target has its own), because copying a multi-GB tenant database
# for every query made the page take tens of seconds per query. Old copies are removed when a
# later query finds them, and at startup; there is no timer. Each process keeps its copies in a
# folder of its own (its pid): another process starting (a maintenance script, a test) clears only
# folders whose process has gone, never copies a running query is reading.
import threading as _threading_q
import tempfile as _tempfile_q
import shutil as _shutil_q

_SNAPSHOT_TTL = 300
_SNAPSHOT_PARENT = _os_q.path.join(_tempfile_q.gettempdir(), "tide_query_snapshots")
_SNAPSHOT_ROOT = _os_q.path.join(_SNAPSHOT_PARENT, str(_os_q.getpid()))


def _pid_alive(pid: int) -> bool:
    try:
        _os_q.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _clear_stale_snapshots() -> None:
    """Remove copies left by processes that have ended (and any from before per-process folders),
    and this process's own folder should a dead process have had the same pid."""
    try:
        names = _os_q.listdir(_SNAPSHOT_PARENT)
    except OSError:
        return
    me = _os_q.getpid()
    for name in names:
        if name.isdigit() and int(name) != me and _pid_alive(int(name)):
            continue
        _shutil_q.rmtree(_os_q.path.join(_SNAPSHOT_PARENT, name), ignore_errors=True)
_SNAPSHOT_CONFIG = {"enable_external_access": False, "lock_configuration": True,
                    "autoinstall_known_extensions": False, "autoload_known_extensions": False}
_snapshots: dict = {}                       # live path -> {"file", "dir", "taken", "readers", "retired"}
_snapshots_lock = _threading_q.Lock()       # guards _snapshots
_snapshot_build_locks: dict = {}            # live path -> Lock: one copy at a time per target
_clear_stale_snapshots()   # leftovers from before a restart, or from processes that have ended


def _snapshot_connect(file: str):
    return _duckdb_q.connect(file, read_only=True, config=_SNAPSHOT_CONFIG)


def _snapshot_copy(path: str) -> dict:
    """A new copy of ``path`` (and its WAL). One taken while the app was writing may not open:
    it is thrown away and taken again, never kept."""
    _os_q.makedirs(_SNAPSHOT_ROOT, exist_ok=True)
    need = sum(_os_q.path.getsize(p) for p in (path, path + ".wal") if _os_q.path.exists(p)) * 1.2
    if _shutil_q.disk_usage(_SNAPSHOT_ROOT).free < need:
        raise RuntimeError(f"Not enough free disk space for a copy of this database "
                           f"({need / 1073741824:.1f} GB needed in {_SNAPSHOT_ROOT}).")
    last_error = None
    for _ in range(2):
        tmpd = _tempfile_q.mkdtemp(prefix="snap_", dir=_SNAPSHOT_ROOT)
        snap = _os_q.path.join(tmpd, _os_q.path.basename(path))
        try:
            _shutil_q.copy2(path, snap)
            if _os_q.path.exists(path + ".wal"):
                _shutil_q.copy2(path + ".wal", snap + ".wal")
            conn = _snapshot_connect(snap)
            try:
                conn.execute("SELECT count(*) FROM duckdb_tables()").fetchone()
            finally:
                conn.close()
            # "Taken" is when the copy was complete: a large copy can take tens of seconds.
            return {"file": snap, "dir": tmpd, "taken": _time_q.time(), "readers": 0, "retired": False}
        except Exception as exc:              # a torn copy, or the file changed under us
            last_error = exc
            _shutil_q.rmtree(tmpd, ignore_errors=True)
    raise RuntimeError(f"Couldn't take a readable copy of the database: {last_error}")


def _snapshot_release(snap: dict) -> None:
    with _snapshots_lock:
        snap["readers"] -= 1
        gone = snap["retired"] and snap["readers"] <= 0
    if gone:
        _shutil_q.rmtree(snap["dir"], ignore_errors=True)


def _snapshot_retire(path: str, snap: dict) -> None:
    """Stop handing ``snap`` out; delete it once nobody is reading it."""
    with _snapshots_lock:
        if _snapshots.get(path) is snap:
            del _snapshots[path]
        snap["retired"] = True
        gone = snap["readers"] <= 0
    if gone:
        _shutil_q.rmtree(snap["dir"], ignore_errors=True)


def _snapshot_sweep(keep: str = "") -> None:
    """Delete expired copies (other than ``keep``'s) to free the disk. Called by each query and
    when the Query page opens, so a copy outlives its last use only until the page is next used."""
    now = _time_q.time()
    with _snapshots_lock:
        stale = [(p, s) for p, s in _snapshots.items() if p != keep and now - s["taken"] >= _SNAPSHOT_TTL]
    for p, s in stale:
        _snapshot_retire(p, s)


def _snapshot_acquire(path: str, fresh: bool) -> dict:
    """The current copy of ``path`` (taken now when there is none, it is older than
    _SNAPSHOT_TTL or ``fresh``), marked as being read. Release it with _snapshot_release."""
    _snapshot_sweep(keep=path)
    now = _time_q.time()
    with _snapshots_lock:
        build_lock = _snapshot_build_locks.setdefault(path, _threading_q.Lock())
    with build_lock:
        with _snapshots_lock:
            snap = _snapshots.get(path)
            if snap and not fresh and now - snap["taken"] < _SNAPSHOT_TTL:
                snap["readers"] += 1
                return snap
        if snap:
            _snapshot_retire(path, snap)
        snap = _snapshot_copy(path)
        with _snapshots_lock:
            _snapshots[path] = snap
            snap["readers"] += 1
        return snap


def _snapshot_age(taken: float) -> str:
    seconds = max(0, int(_time_q.time() - taken))
    when = _time_q.strftime("%H:%M:%S", _time_q.localtime(taken))
    return "just now" if seconds < 5 else f"{seconds} s ago" if seconds < 90 else f"{round(seconds / 60)} min ago (at {when})"


def _run_query(path: str, target_key: str, cleaned: str, fresh: bool = False) -> str:
    """Run a validated statement against a copy of ``path`` (see Query snapshots) and render it."""
    upper = cleaned.upper()
    is_select = upper.startswith("SELECT") or upper.startswith("WITH")
    wrapped = f"SELECT * FROM ({cleaned}) AS _q LIMIT {_QUERY_MAX_ROWS + 1}" if is_select and "LIMIT" not in upper else cleaned
    started = _time_q.monotonic()
    try:
        snap = _snapshot_acquire(path, fresh)
    except Exception as exc:
        logger.warning("query_exec: no snapshot of %s: %s", target_key, exc)
        return f'<div class="alert alert-danger">Could not run the query: {_esc(str(exc))}</div>'
    try:
        conn = _snapshot_connect(snap["file"])
        try:
            _check_query(conn, cleaned)
            cur = conn.execute(wrapped)
            cols = [d[0] for d in (cur.description or [])]
            rows = cur.fetchall()
        finally:
            conn.close()
    except SqlRejected as exc:
        return f'<div class="alert alert-danger">{_esc(str(exc))}</div>'
    except Exception as exc:
        logger.warning("query_exec failed on %s: %s", target_key, exc)
        if isinstance(exc, (_duckdb_q.IOException, _duckdb_q.InternalException, _duckdb_q.FatalException)):
            _snapshot_retire(path, snap)     # a damaged copy: the next query takes a new one
        return f'<div class="alert alert-danger">Could not run the query: {_esc(str(exc))}</div>'
    finally:
        _snapshot_release(snap)
    elapsed_ms = int((_time_q.monotonic() - started) * 1000)
    truncated = is_select and len(rows) > _QUERY_MAX_ROWS
    source = (f"From a copy of the database taken {_snapshot_age(snap['taken'])}; "
              f"copies are reused for {_SNAPSHOT_TTL // 60} min. Tick Fresh copy for a new one.")
    return _render_query_results(rows[:_QUERY_MAX_ROWS] if truncated else rows, cols, elapsed_ms, truncated, source)


# ===========================================================================
# CTI Connectors (multi-vendor framework — F5)
# ---------------------------------------------------------------------------
# Lives alongside the legacy ``/opencti/*`` endpoints. The connectors framework
# uses the vendor registry in ``app/services/cti_connectors/`` (FieldSpec +
# ConnectorVendor) and the shared ``cti_connectors`` / ``cti_connector_clients``
# tables (Migration 47). Storage CRUD already lives in ``app/services/database``.
# ===========================================================================

import json as _cn_json
from datetime import datetime as _cn_datetime


def _connector_status_pill(connector: dict, *, target_id: str | None = None) -> str:
    """Adapter: connectors persist ``last_status`` / ``last_run_at`` /
    ``last_message`` instead of the inventory ``last_test_*`` triplet. Wrap
    so we can reuse :func:`_status_pill_html` verbatim.
    """
    adapted = {
        "last_test_status": connector.get("last_status"),
        "last_test_at": connector.get("last_run_at"),
        "last_test_message": connector.get("last_message"),
    }
    return _status_pill_html(adapted, target_id=target_id)


def _render_vendor_fields_html(vendor, current_cfg: dict | None = None) -> str:
    """Render a vendor's :class:`FieldSpec` list as a stack of form inputs.

    Inputs are named ``cfg_<key>`` so the form-submit JS can scoop them up
    without knowing the schema. Secret fields render as ``<input type=password>``
    with a placeholder reminder so operators don't accidentally blank stored
    credentials.
    """
    current_cfg = current_cfg or {}
    rows: list[str] = []
    for spec in vendor.fields:
        key = spec.key
        name = f"cfg_{key}"
        label = _esc(spec.label or key)
        required = ' <span class="req">*</span>' if spec.required else ""
        help_html = (
            f'<span class="text-secondary fs-sm">{_esc(spec.help)}</span>'
            if spec.help else ""
        )
        existing = current_cfg.get(key)
        if spec.type == "bool":
            checked = "checked" if (existing if existing is not None else spec.default) else ""
            field = (
                f'<label class="check-label">'
                f'<input type="checkbox" name="{name}" {checked}> {label}</label>'
            )
            rows.append(f'<div>{field}{help_html}</div>')
            continue
        if spec.type == "select":
            opts_html = "".join(
                f'<option value="{_esc(str(o))}"'
                f'{" selected" if str(existing) == str(o) else ""}>{_esc(str(o))}</option>'
                for o in (spec.options or [])
            )
            field = (
                f'<select name="{name}" class="form-input"'
                f'{" required" if spec.required else ""}>{opts_html}</select>'
            )
        elif spec.type == "textarea":
            field = (
                f'<textarea name="{name}" class="form-input" rows="3"'
                f'{" required" if spec.required else ""}>{_esc(str(existing or spec.default or ""))}</textarea>'
            )
        else:
            input_type = {
                "password": "password",  # nosec B105 # a form field's input type, not a password
                "url": "url",
                "number": "number",
            }.get(spec.type, "text")
            placeholder = ""
            value_attr = ""
            if spec.secret:
                placeholder = ' placeholder="Leave blank to keep existing"'
            else:
                v = existing if existing is not None else spec.default
                if v is not None:
                    value_attr = f' value="{_esc(str(v))}"'
            field = (
                f'<input type="{input_type}" name="{name}" class="form-input"'
                f'{value_attr}{placeholder}'
                f'{" required" if (spec.required and not spec.secret) else ""}>'
            )
        rows.append(
            f'<div><label class="form-label" for="{name}">{label}{required}</label>'
            f'{field}{help_html}</div>'
        )
    if not rows:
        return '<div class="text-secondary fs-md">This vendor has no configuration fields.</div>'
    return "".join(rows)


def _connector_card(c: dict, vendor_by_name: dict) -> str:
    """One connector's card in the Integrations list (``c["_clients"]``: the clients it is linked to)."""
    from html import escape as _e
    cid = c["id"]
    vendor = vendor_by_name.get(c.get("vendor"))
    vendor_label = _e(vendor.label if vendor else (c.get("vendor") or "Unknown"))
    lbl_esc = _e(c.get("label") or "(unnamed)")
    status_pill = _connector_status_pill(c, target_id=f"connector-status-{cid}")
    tenant_chips = _tenant_chips_html(c.get("_clients", []))
    cfg = c.get("config") or {}
    # Config summary line — non-secret keys only
    summary_pairs = []
    if vendor:
        for spec in vendor.fields:
            if spec.secret:
                has = bool(cfg.get(spec.key))
                summary_pairs.append(
                    (spec.label, f'<span class="text-secondary">{_icon_text("check", "set", "12")}</span>' if has else f'<span class="text-secondary">{_icon_text("x", "missing", "12")}</span>')
                )
            else:
                v = cfg.get(spec.key)
                if v is None or v == "":
                    continue
                summary_pairs.append((spec.label, _e(str(v))))
    summary_html = "".join(
        f'<span class="text-secondary">{_e(k)}</span>'
        f'<span class="mono-ellipsis" title="{_e(str(v))}">{v}</span>'
        for k, v in summary_pairs
    )
    menu = _card_menu(
        "Connector", _test_attrs("connectors", cid, f"connector-status-{cid}"),
        f'data-click="mgmt.connectorEdit" data-id="{cid}"',
        f'hx-delete="/api/management/connectors/{cid}" hx-target="#mgmt-integrations" hx-swap="innerHTML" '
        f'hx-confirm="Delete connector \'{lbl_esc}\'? This will unlink it from all clients."')
    return f'''
    <div class="system-card stack" data-integration="intel">
        <div class="system-card__title flex items-center justify-between">
            <div class="flex items-center gap-sm flex-wrap">
                <span class="fw-600">{lbl_esc}</span>
                <span class="badge badge-muted">{vendor_label}</span>
                {status_pill}
            </div>
            {menu}
        </div>
        <div class="system-card__desc mt-sm">
            <div class="kv-grid">
                {summary_html}
            </div>
        </div>
        <div class="system-card__footer card-footer-wrap">
            {tenant_chips}
        </div>
    </div>'''


def _connector_payload(connectors: list, vendors: list) -> str:
    """Vendors and connector rows for the connector dialogs (management.js reads #connector-data)."""
    return htmlsafe_json_dumps({"vendors": [
        {"name": v.name, "label": v.label} for v in vendors
    ], "rows": [
        {
            "id": c["id"],
            "vendor": c.get("vendor"),
            "label": c.get("label"),
            "config": c.get("config") or {},
        } for c in connectors
    ]})


# ── The Integrations section: every integration in one list ─────────────────
# Group by is remembered per browser in a cookie, set when it is chosen, so the list a dialog's save
# or a Delete re-draws keeps it.
INTEGRATION_GROUPS = (("none", "None"), ("type", "Type"))
INTEGRATIONS_GROUP_COOKIE = "tide_integrations_group"


def _integrations_html(request: Request, db, group: Optional[str] = None, banner: str = "") -> str:
    """The Integrations list (partials/integrations.html): the Keycloak TIDE signs in with first,
    then SIEMs, OpenCTI connectors and GitLab; with Group by → Type, a group for each type."""
    from app.services.cti_connectors import all_vendors
    if group is None:
        group = request.cookies.get(INTEGRATIONS_GROUP_COOKIE, "none")
    if group not in dict(INTEGRATION_GROUPS):
        group = "none"
    keycloaks = db.list_keycloak_inventory()
    siems = db.list_siem_inventory()
    for s in siems:
        s["_clients"] = db.get_siem_clients(s["id"])
    vendors = all_vendors()
    vendor_by_name = {v.name: v for v in vendors}
    connectors = db.list_cti_connectors()
    for c in connectors:
        c["_clients"] = db.get_cti_connector_clients(c["id"])
    gitlabs = db.list_gitlab_inventory()
    for i in gitlabs:
        i["_clients"] = db.get_gitlab_clients(i["id"])
    groups = [
        {"key": "identity", "title": "Identity", "icon": "key", "what": "Keycloak, which TIDE signs people in with",
         "cards": [_keycloak_card(k) for k in keycloaks]},
        {"key": "siem", "title": "SIEMs", "icon": "shield-check", "what": "Elastic, Wazuh, Splunk, Sentinel",
         "cards": [_siem_card(s) for s in siems]},
        {"key": "intel", "title": "Threat intel", "icon": "target", "what": "OpenCTI, for the threat actors in Threat Landscape",
         "cards": [_connector_card(c, vendor_by_name) for c in connectors]},
        {"key": "source", "title": "Source control", "icon": "gitlab", "what": "GitLab: each client links its projects, for rule backup and issues",
         "cards": [_gitlab_card(i) for i in gitlabs]},
    ]
    total = sum(len(g["cards"]) for g in groups)
    return request.app.state.templates.env.get_template("partials/integrations.html").render(
        group=group, group_options=INTEGRATION_GROUPS, groups=[g for g in groups if g["cards"]], total=total,
        can_add_keycloak=not keycloaks, banner=banner,
        empty=_empty_state("link", "No integrations yet.", "Add one with Add integration.") if not total else "",
        connector_payload=_connector_payload(connectors, vendors),
    )


def _integrations_response(request: Request, db, toast: str = "", level: str = "success") -> HTMLResponse:
    """The re-drawn Integrations list, after a change, with a toast when ``toast`` is given."""
    html = _integrations_html(request, db)
    if toast:
        html = (f'<div hx-swap-oob="afterbegin:#toast-container"><div class="toast toast-{level}">'
                f'{_esc(toast)}</div></div>') + html
    return HTMLResponse(html)


@router.get("/tab/integrations", response_class=HTMLResponse)
def tab_integrations(request: Request, db: DbDep, user: RequireSuperadmin, group: Optional[str] = None):
    """The Integrations section's list. ``group`` (Group by) is remembered for this browser.

    Platform super admins only (4.1.6): integrations serve every client and hold their credentials.
    Client admins link SIEMs and connectors to their clients from the client's page."""
    resp = HTMLResponse(_integrations_html(request, db, group))
    if group in dict(INTEGRATION_GROUPS):
        resp.set_cookie(INTEGRATIONS_GROUP_COOKIE, group, max_age=365 * 86400, httponly=True, samesite="lax",
                        secure=request.url.scheme == "https")
    return resp


def _parse_connector_form(form, vendor, *, existing_cfg: dict | None = None) -> tuple[dict, dict, list[str]]:
    """Extract generic + per-vendor config from a form submission.

    Returns ``(generic_fields, config_dict, problems)``. Secret fields left
    blank fall back to ``existing_cfg`` so editing without re-entering the
    password works as operators expect.
    """
    existing_cfg = existing_cfg or {}
    problems: list[str] = []
    generic = {
        "label": str(form.get("label", "")).strip(),
    }
    if not generic["label"]:
        problems.append("Label is required.")
    cfg: dict = {}
    for spec in vendor.fields:
        raw = form.get(f"cfg_{spec.key}")
        if spec.type == "bool":
            cfg[spec.key] = (str(raw).lower() == "true") if raw is not None else bool(spec.default)
            continue
        s = "" if raw is None else str(raw).strip()
        if not s:
            if spec.secret and spec.key in existing_cfg:
                cfg[spec.key] = existing_cfg[spec.key]  # preserve
                continue
            if spec.required and (spec.default is None):
                problems.append(f"{spec.label} is required.")
                continue
            cfg[spec.key] = spec.default
            continue
        if spec.type == "number":
            try:
                cfg[spec.key] = int(s) if s.isdigit() else float(s)
            except Exception:
                problems.append(f"{spec.label} must be numeric.")
                cfg[spec.key] = s
        else:
            cfg[spec.key] = s
    return generic, cfg, problems


@router.get("/connectors/vendor-fields/{vendor_name}", response_class=HTMLResponse)
def connector_vendor_fields(vendor_name: str, user: RequireSuperadmin):
    """Return the FieldSpec form-fragment for the chosen vendor.

    Fired by the vendor ``<select onchange>`` in the connector modal so the
    form can render the right inputs without a page reload.
    """
    from app.services.cti_connectors import get as get_vendor
    vendor = get_vendor(vendor_name)
    if vendor is None:
        return HTMLResponse(
            f'<span class="badge badge-danger">Unknown vendor: {_esc(vendor_name)}</span>',
            status_code=404,
        )
    return HTMLResponse(_render_vendor_fields_html(vendor))


@router.post("/connectors", response_class=HTMLResponse)
async def create_connector(request: Request, db: DbDep, user: RequireSuperadmin):
    """Create a new connector. Vendor + label + per-vendor cfg required."""
    from app.services.cti_connectors import get as get_vendor
    form = await request.form()
    vendor_name = str(form.get("vendor", "")).strip()
    vendor = get_vendor(vendor_name)
    if vendor is None:
        return HTMLResponse(
            f'<span class="badge badge-danger">Unknown vendor: {_esc(vendor_name)}</span>',
            status_code=400,
        )
    generic, cfg, problems = _parse_connector_form(form, vendor)
    if problems:
        return _form_refused("; ".join(problems))
    try:
        created = db.create_cti_connector(
            vendor=vendor_name,
            label=generic["label"],
            is_active=True,
            config=cfg,
        )
        cid = (created or {}).get("id", "?")
    except Exception as exc:
        return HTMLResponse(errors.could_not_alert("create the connector", exc), status_code=500)
    logger.info("Connector created: %s (%s) by %s", cid, vendor_name, user.username)
    return _integrations_response(request, db, f"Connector '{generic['label']}' created.")


@router.post("/connectors/import", response_class=HTMLResponse)
async def import_connectors(request: Request, db: DbDep, user: RequireSuperadmin):
    """Bulk-create connectors from a pasted JSON payload.

    Accepts either a single connector object or ``{"connectors": [...]}``.
    Each entry must specify ``vendor`` + ``label``; ``config`` is validated
    against the vendor's FieldSpec list using the same parser as the create
    form. A ``kind`` from an export made before 6.3.0 is ignored.
    """
    from app.services.cti_connectors import get as get_vendor
    form = await request.form()
    raw = str(form.get("payload", "")).strip()
    if not raw:
        return HTMLResponse(
            '<div class="alert alert-danger">Paste a JSON payload to import.</div>',
            status_code=400,
        )
    try:
        data = _cn_json.loads(raw)
    except Exception as exc:
        return HTMLResponse(
            f'<div class="alert alert-danger">Invalid JSON: {_esc(str(exc))}</div>',
            status_code=400,
        )
    entries = data.get("connectors") if isinstance(data, dict) and "connectors" in data else data
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list) or not entries:
        return HTMLResponse(
            '<div class="alert alert-danger">Payload must be a connector object or a list of connectors.</div>',
            status_code=400,
        )
    created_ids: list[str] = []
    problems: list[str] = []
    for idx, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            problems.append(f"Entry {idx}: must be an object.")
            continue
        vendor_name = str(entry.get("vendor", "")).strip().lower()
        try:
            vendor = get_vendor(vendor_name) if vendor_name else None
        except KeyError:
            vendor = None
        if vendor is None:
            problems.append(f"Entry {idx}: unknown vendor '{vendor_name}'.")
            continue
        label = str(entry.get("label", "")).strip()
        if not label:
            problems.append(f"Entry {idx} ({vendor_name}): label is required.")
            continue
        cfg_in = entry.get("config") or {}
        if not isinstance(cfg_in, dict):
            problems.append(f"Entry {idx} ({label}): config must be an object.")
            continue
        cfg: dict = {}
        missing: list[str] = []
        for spec in vendor.fields:
            if spec.key in cfg_in:
                cfg[spec.key] = cfg_in[spec.key]
            elif spec.required and spec.default is None:
                missing.append(spec.label)
            else:
                cfg[spec.key] = spec.default
        if missing:
            problems.append(f"Entry {idx} ({label}): missing required field(s): {', '.join(missing)}.")
            continue
        try:
            created = db.create_cti_connector(
                vendor=vendor_name,
                label=label,
                is_active=bool(entry.get("is_active", True)),
                config=cfg,
            )
            created_ids.append((created or {}).get("id", "?"))
        except Exception as exc:
            logger.error("import create_cti_connector failed: %s", exc, exc_info=True)
            problems.append(f"Entry {idx} ({label}): {exc}")
    logger.info(
        "Connector import by %s: %d created, %d problems", user.username, len(created_ids), len(problems)
    )
    if problems and not created_ids:
        return HTMLResponse(
            '<div class="alert alert-danger"><strong>Could not import the connectors.</strong><ul class="list-indent">'
            + "".join(f"<li>{_esc(e)}</li>" for e in problems)
            + "</ul></div>",
            status_code=400,
        )
    # Partial or full success: the re-drawn list, with a banner about errors if any.
    banner = (
        f'<div class="alert alert-success mb-md">Imported {len(created_ids)} connector(s).</div>'
    )
    if errors:
        banner += (
            '<div class="alert alert-warning mb-md"><strong>Some entries skipped:</strong>'
            '<ul class="list-indent">'
            + "".join(f"<li>{_esc(e)}</li>" for e in errors)
            + "</ul></div>"
        )
    return HTMLResponse(_integrations_html(request, db, banner=banner))


@router.put("/connectors/{connector_id}", response_class=HTMLResponse)
async def update_connector(request: Request, connector_id: str, db: DbDep, user: RequireSuperadmin):
    """Update generic + vendor-specific fields on an existing connector."""
    from app.services.cti_connectors import get as get_vendor
    existing = db.get_cti_connector(connector_id)
    if not existing:
        return HTMLResponse(
            '<div class="alert alert-danger">Connector not found.</div>',
            status_code=404,
        )
    vendor = get_vendor(existing.get("vendor") or "")
    if vendor is None:
        return HTMLResponse(
            f'<div class="alert alert-danger">Vendor {_esc(existing.get("vendor") or "?")} is no longer registered</div>',
            status_code=400,
        )
    form = await request.form()
    generic, cfg, errors = _parse_connector_form(
        form, vendor, existing_cfg=(existing.get("config") or {}),
    )
    if errors:
        return _form_refused("; ".join(errors))
    try:
        db.update_cti_connector(
            connector_id,
            label=generic["label"],
            config=cfg,
        )
    except Exception as exc:
        return HTMLResponse(errors.could_not_alert("update the connector", exc), status_code=500)
    logger.info("Connector updated: %s by %s", connector_label({"id": connector_id, "label": generic["label"]}),
                user.username)
    return _integrations_response(request, db)


@router.delete("/connectors/{connector_id}", response_class=HTMLResponse)
def delete_connector(request: Request, connector_id: str, db: DbDep, user: RequireSuperadmin):
    """Delete a connector and all its client links."""
    existing = db.get_cti_connector(connector_id)
    if not existing:
        return _integrations_response(request, db)
    try:
        db.delete_cti_connector(connector_id)
    except Exception as exc:
        return HTMLResponse(errors.could_not_alert("delete the connector", exc), status_code=500)
    logger.info("Connector deleted: %s by %s", connector_label(existing), user.username)
    return _integrations_response(request, db, "Connector deleted.")


@router.post("/connectors/{connector_id}/test", response_class=HTMLResponse)
def test_connector(connector_id: str, db: DbDep, user: RequireSuperadmin):
    """Run a lightweight connectivity probe and persist the result.

    Every supported vendor wires a ``tester=`` callable on its
    :class:`ConnectorVendor`; this endpoint dispatches to that probe
    and persists ``last_status`` / ``last_run_at`` / ``last_message``
    so the per-card pill reflects the most recent attempt. Vendors
    without a probe registered surface that fact instead of silently
    flashing fail.
    """
    from app.services.cti_connectors import get as get_vendor
    connector = db.get_cti_connector(connector_id)
    if not connector:
        return HTMLResponse(
            '<span class="status-pill status-pill--fail">Not found</span>',
            status_code=404,
        )
    vendor_name = connector.get("vendor") or ""
    try:
        vendor = get_vendor(vendor_name)
    except KeyError:
        vendor = None
    status = "fail"
    message = ""
    try:
        if vendor is None:
            message = (
                f"Vendor '{vendor_name}' is not registered. "
                f"This usually means a legacy connector row survived a "
                f"vendor cutover; delete the connector and recreate it "
                f"under the current vendor list."
            )
        elif vendor.tester is not None:
            result = vendor.tester(connector) or {}
            ok = bool(result.get("ok"))
            err = (result.get("error") or "").strip()
            if ok:
                status = "pass"
                message = (result.get("message") or "").strip() or "connection ok"
            else:
                status = "fail"
                message = err or "connection probe returned ok=false"
        else:
            message = "No test probe registered for this vendor yet"
            status = "fail"
    except Exception as exc:
        message = str(exc)[:200]
        status = "fail"
    try:
        db.update_cti_connector(
            connector_id,
            last_status=status,
            last_message=message[:500],
            last_run_at=_cn_datetime.utcnow(),
        )
        logger.info(
            "connector test %s (%s) -> %s: %s",
            connector_label(connector), connector.get("vendor"), status, message[:200],
        )
    except Exception as exc:
        logger.warning(
            "Failed to persist test status for connector %s: %s",
            connector_label(connector), exc,
        )
    refreshed = db.get_cti_connector(connector_id) or connector
    return HTMLResponse(_connector_status_pill(refreshed, target_id=f"connector-status-{connector_id}"))


@router.post("/clients/{client_id}/connectors/{connector_id}", response_class=HTMLResponse)
def link_connector_to_client(client_id: str, connector_id: str, db: DbDep, user: ClientAdmin):
    """Link a connector to a client (positional path variant)."""
    try:
        db.link_cti_connector_client(connector_id, client_id)
    except Exception as exc:
        return HTMLResponse(errors.could_not_alert("link the connector", exc), status_code=500)
    logger.info("Connector %s linked to client %s by %s", connector_label(connector_id), client_label(client_id),
                user.username)
    return _render_client_connectors_partial(client_id, db, toast="Connector linked.")


@router.post("/clients/{client_id}/connectors", response_class=HTMLResponse)
async def add_connector_to_client(request: Request, client_id: str,
                                  db: DbDep, user: ClientAdmin):
    """Link a connector via form body (mirrors the SIEM/OpenCTI add pattern).

    Used by the per-tenant ``Linked Connectors`` modal on the client
    detail page; the dropdown posts ``connector_id`` here so the same
    surface adds and removes connectors via the same partial swap.
    """
    form = await request.form()
    connector_id = (form.get("connector_id") or "").strip()
    if not connector_id:
        return HTMLResponse("")
    try:
        db.link_cti_connector_client(connector_id, client_id)
    except Exception as exc:
        return HTMLResponse(errors.could_not_alert("link the connector", exc), status_code=500)
    logger.info(
        "Connector %s linked to client %s by %s (form)",
        connector_label(connector_id), client_label(client_id), user.username,
    )
    return _render_client_connectors_partial(client_id, db, toast="Connector linked.")


@router.delete("/clients/{client_id}/connectors/{connector_id}", response_class=HTMLResponse)
def unlink_connector_from_client(client_id: str, connector_id: str, db: DbDep, user: ClientAdmin):
    """Unlink a connector from a client."""
    try:
        db.unlink_cti_connector_client(connector_id, client_id)
    except Exception as exc:
        return HTMLResponse(errors.could_not_alert("unlink the connector", exc), status_code=500)
    logger.info("Connector %s unlinked from client %s by %s", connector_label(connector_id), client_label(client_id),
                user.username)
    return _render_client_connectors_partial(client_id, db, toast="Connector unlinked.")


# ---------------------------------------------------------------------------
# Data export / import (portable JSON; supplements copying data/)
# ---------------------------------------------------------------------------

_DATA_MAX_BYTES = 200 * 1024 * 1024


@router.get("/tab/data-transfer", response_class=HTMLResponse)
def tab_data_transfer(request: Request, db: DbDep, user: RequireSuperadmin):
    """Export / import card for the management hub."""
    options = "".join(
        f'<option value="{_esc(c["id"])}">{_esc(c["name"])}</option>' for c in db.list_clients()
    )
    return HTMLResponse(f"""
<div class="auto-grid">
  <div class="card p-md">
    <h4 class="m-0 mb-sm">Export</h4>
    <p class="text-secondary fs-base mt-0">
      Rules with their metadata, validation and history, baselines with their rule mappings, systems and
      related data for one tenant, as a JSON file. No credentials, threat-actor data or SIEM connections.</p>
    <form method="get" action="/api/management/export-data" hx-boost="false" class="stack gap-ms">
      <label>Tenant <select name="tenant" class="form-input" required>{options}</select></label>
      <label class="flex items-center gap-sm">
        <input type="checkbox" name="include_users" value="true">
        Include users, tenant roles and permissions (no passwords or Keycloak IDs)</label>
      <button class="btn btn-primary" type="submit">Download export</button>
    </form>
  </div>
  <div class="card p-md">
    <h4 class="m-0 mb-sm">Import</h4>
    <p class="text-secondary fs-base mt-0">
      Merges an export into the chosen tenant. Existing rows are kept and nothing is deleted. Tables
      without a key (score history) are only filled when empty. Run a SIEM sync afterwards.
      Imported local users have no password and must be given one; SSO users link by username or email at
      first login.</p>
    <form hx-post="/api/management/import-data" hx-encoding="multipart/form-data"
          hx-target="#data-transfer-result" hx-swap="innerHTML"
          class="stack gap-ms">
      <label>Into tenant
        <select name="tenant" class="form-input" required data-change="mgmt.importTenant">
          {options}<option value="__new__">+ Create a new client&hellip;</option></select></label>
      <label id="data-new-client" style="display:none;">New client name
        <input type="text" name="new_name" class="form-input" maxlength="80" placeholder="e.g. Acme Corp"></label>
      <label>Export file <input type="file" name="file" accept=".json,application/json" class="form-input" required></label>
      <label class="flex items-center gap-sm">
        <input type="checkbox" name="include_users" value="true"> Also import users (if present in the file)</label>
      <button class="btn btn-secondary" type="submit">Import</button>
    </form>
    <div id="data-transfer-result" class="mt-ms"></div>
  </div>
</div>""")


@router.get("/export-data")
def export_data(db: DbDep, user: RequireSuperadmin, tenant: str, include_users: bool = False):
    """Download a portable JSON export of one tenant (optionally with users)."""
    from datetime import datetime as _dt
    from app.config import get_settings
    from app.services import data_transfer as dtx
    from app.services.tenant_manager import tenant_context_for

    client = next((c for c in db.list_clients() if c["id"] == tenant), None)
    if not client:
        return HTMLResponse('<div class="alert alert-danger">Unknown tenant.</div>', status_code=404)
    with tenant_context_for(tenant):
        with db.get_connection(read_only=True) as conn:
            tables = dtx.export_tenant(conn)
    users = None
    if include_users:
        with db.get_shared_connection(read_only=True) as conn:
            users = dtx.export_users(conn)
    payload = dtx.build_export(client["slug"], tables, users, get_settings().tide_version)
    logger.info("Data export of tenant %s (users=%s) by %s", client["slug"], include_users, user.username)
    filename = f"tide-export-{client['slug']}-{_dt.utcnow():%Y%m%d-%H%M}.json"
    return Response(
        dtx.dumps(payload),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/import-data", response_class=HTMLResponse)
async def import_data(
    db: DbDep, user: RequireSuperadmin,
    tenant: str = Form(...), file: UploadFile = File(...), include_users: bool = Form(False),
    new_name: str = Form(""),
):
    """Merge a JSON export into a tenant (and, when asked, the user directory)."""
    import json as _json
    from app.services import data_transfer as dtx
    from app.services.tenant_manager import tenant_context_for

    def _err(msg: str, code: int = 400):
        return HTMLResponse(f'<div class="alert alert-danger">{_esc(msg)}</div>', status_code=code)

    creating = tenant == "__new__"
    if not creating and not any(c["id"] == tenant for c in db.list_clients()):
        return _err("Unknown tenant.", 404)
    new_name = (new_name or "").strip()
    if creating and not new_name:
        return _err("Enter a name for the new client.")
    raw = await file.read(_DATA_MAX_BYTES + 1)
    if len(raw) > _DATA_MAX_BYTES:
        return _err("File is larger than 200 MB.", 413)
    try:
        payload = _json.loads(raw)
    except Exception as exc:
        return _err(f"Invalid JSON: {exc}")
    bad = dtx.validate_envelope(payload)
    if bad:
        return _err(bad)

    lines: list[str] = []
    if creating:
        import re as _re
        from app.config import get_settings
        from app.services.tenant_manager import create_tenant_db
        slug = _re.sub(r"[^a-z0-9]+", "-", new_name.lower()).strip("-")[:40] or "client"
        taken = {c["slug"] for c in db.list_clients()}
        base, n = slug, 2
        while slug in taken:
            slug, n = f"{base}-{n}", n + 1
        try:
            client = db.create_client(new_name, slug, f"Created by data import of '{payload.get('tenant', '')}'")
            settings = get_settings()
            create_tenant_db(client["id"], client["slug"], settings.data_dir, settings.db_path)
        except Exception as exc:
            logger.exception("Client creation during import failed")
            return _err(f"Could not create the client: {exc}", 500)
        tenant = client["id"]
        lines.append(f"Created client '{new_name}' ({slug}).")
    try:
        if payload.get("tenant_data"):
            with tenant_context_for(tenant):
                with db.get_connection() as conn:
                    summary = dtx.import_tenant(conn, payload["tenant_data"], client_id=tenant)
            added = sum(v["added"] for v in summary.values())
            lines.append(f"Tenant data: {added} rows added across {len(summary)} tables.")
            for table, v in summary.items():
                if v["skipped"] and v["note"]:
                    lines.append(f"{table}: {v['skipped']} skipped ({v['note']}).")
        if include_users and payload.get("user_data"):
            with db.get_shared_connection() as conn:
                res = dtx.import_users(conn, payload["user_data"], {payload.get("tenant"): tenant},
                                       new_clients=[tenant] if creating else [])
            lines.append(
                f"Users: {len(res['added'])} added, {len(res['existing'])} already existed (left unchanged)."
            )
            if res["role_templates_set"]:
                lines.append("Role Templates: as exported.")
            if res["local_without_password"]:
                lines.append(f"{res['local_without_password']} local user(s) need a password set.")
    except Exception as exc:
        logger.exception("Data import failed")
        return _err(f"Could not import: {exc}", 500)
    logger.info("Data import into tenant %s by %s: %s", tenant, user.username, " | ".join(lines))
    body = "".join(f"<div>{_esc(l)}</div>" for l in lines) or "Nothing to import."
    return HTMLResponse(f'<div class="alert alert-success">{body}</div>')


# ── Backups (super admins): schedule, run now, list, how to restore (app.services.backups) ──

def _backups_panel(request: Request, message: str = "", ok: bool = True, restore: str = ""):
    """The panel; ``restore`` names the backup whose restore steps to show (default the newest)."""
    from app.config import get_settings
    from app.services import backups
    found = backups.list_backups()
    chosen = next((b for b in found if b["name"] == restore), found[0] if found else None)
    return request.app.state.templates.TemplateResponse(request, "partials/backups_panel.html", {
        "schedule": backups.get_schedule(), "backups": found, "run": backups.running(),
        "last": backups.last_result(), "mapped": backups.folder_is_mapped(), "disk": backups.disk(),
        "host_folder": backups.host_folder(), "restore_backup": chosen, "restore_open": bool(restore and chosen),
        "restore": backups.restore_steps(chosen["name"], chosen["tide_version"]) if chosen else backups.restore_steps(),
        "restore_relation": backups.version_relation(chosen["tide_version"]) if chosen else None,
        "running_version": get_settings().tide_version, "size": backups.size, "message": message, "ok": ok,
        "window": _window_backup(),
    })


def _window_backup() -> str:
    """When the maintenance window (#82) makes the backup instead of the daily schedule: when it runs."""
    from app.services import maintenance
    return maintenance.summary().lower() if maintenance.takes_backup() else ""


@router.get("/backups", response_class=HTMLResponse)
def backups_panel(request: Request, user: RequireSuperadmin, restore: str = ""):
    return _backups_panel(request, restore=restore)


@router.post("/backups/schedule", response_class=HTMLResponse)
async def backups_schedule(request: Request, user: RequireSuperadmin):
    from app.services import backups
    from app.services.log_context import audit_admin
    form = await request.form()
    try:
        keep = int(str(form.get("keep", "")).strip())
    except ValueError:
        return _backups_panel(request, "Enter how many backups to keep as a number.", ok=False)
    try:
        schedule = backups.save_schedule(form.get("enabled") == "on", str(form.get("time", "")).strip(), keep)
    except ValueError as exc:
        return _backups_panel(request, str(exc), ok=False)
    from app.main import reschedule_backup_job
    reschedule_backup_job()
    removed = backups.prune(schedule["keep"])
    audit_admin("backup_schedule", user, **schedule)
    note = f"Backups run every day at {schedule['time']}." if schedule["enabled"] else "Scheduled backups are off."
    return _backups_panel(request, note + (f" Removed {len(removed)} older backup(s)." if removed else ""))


@router.post("/backups/run", response_class=HTMLResponse)
def backups_run(request: Request, db: DbDep, user: RequireSuperadmin):
    from app.services import backups
    if not backups.start(db, trigger="manual", by=user.username):
        return _backups_panel(request, "A backup is already running.", ok=False)
    return _backups_panel(request)
