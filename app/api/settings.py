"""
Settings API endpoints for TIDE.
Handles reading/writing app settings, API key management, user management, and triggering rule log exports.
"""

import logging
from html import escape
from typing import Optional

from fastapi import APIRouter, File, Request, Form, UploadFile
from fastapi.responses import HTMLResponse, Response

from app.api.deps import (ActiveClient, DbDep, RequireUser, RequireAdmin, admin_client_ids, can_manage_user,
                          require_client_member, require_manageable_user)
from app.models.auth import User
from app.services.log_context import audit_admin

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/settings", tags=["settings"])


def _is_local_only_account(db_user: dict) -> bool:
    return (db_user.get("auth_provider") or "").lower() == "local"


@router.get("", response_class=HTMLResponse)
def get_settings_data(request: Request, db: DbDep, user: RequireAdmin, client_id: ActiveClient):
    """Get current app settings as JSON."""
    settings = db.get_all_settings(client_id=client_id)
    import json
    return HTMLResponse(json.dumps(settings), media_type="application/json")


@router.post("/save", response_class=HTMLResponse)
async def save_settings(request: Request, db: DbDep, user: RequireAdmin, client_id: ActiveClient):
    """
    Save app settings from form submission.
    Returns a toast notification on success.
    """
    form = await request.form()
    
    # Extract settings from form
    settings_to_save = {}
    
    # Rule logging settings
    settings_to_save["rule_log_enabled"] = "true" if form.get("rule_log_enabled") == "on" else "false"
    
    schedule = form.get("rule_log_schedule", "").strip()
    if schedule:
        settings_to_save["rule_log_schedule"] = schedule
    
    retention = form.get("rule_log_retention_days", "").strip()
    if retention:
        try:
            days = int(retention)
            if 1 <= days <= 365:
                settings_to_save["rule_log_retention_days"] = str(days)
        except ValueError:
            pass
    
    db.save_settings(settings_to_save, client_id=client_id)
    
    # Reschedule rule log job if needed
    try:
        from app.main import reschedule_rule_log_job
        reschedule_rule_log_job()
    except Exception as e:
        logger.warning(f"Could not reschedule rule log job: {e}")
    
    logger.info(f"Settings saved: {list(settings_to_save.keys())}")
    
    return HTMLResponse("""
    <div id="settings-toast" hx-swap-oob="afterbegin:#toast-container">
        <div class="toast toast-success">Settings saved successfully</div>
    </div>
    """)


@router.post("/rule-log/export", response_class=HTMLResponse)
def trigger_rule_log_export(request: Request, db: DbDep, user: RequireAdmin, client_id: ActiveClient):
    """Manually trigger a rule log export.

    Honours the per-SIEM model (``siem_inventory.log_enabled`` /
    ``log_destination_path`` / ``log_retention_days``) by delegating to
    ``run_rule_log_export``, which falls back to the legacy global path when no
    SIEM has logging turned on.
    """
    from app.services.rule_logger import run_rule_log_export, _get_write_paths

    count = run_rule_log_export(db)

    # Build a human-readable destination string for the toast: per-SIEM
    # destinations when configured, otherwise the legacy fan-out paths.
    try:
        per_siem = db.list_logging_enabled_siems() or []
    except Exception:
        per_siem = []
    if per_siem:
        dests = []
        base_paths = _get_write_paths()
        for s in per_siem:
            label = (s.get("label") or s.get("id") or "siem").strip()
            safe_label = "".join(
                c if c.isalnum() or c in ("-", "_", ".") else "_" for c in label
            ) or "siem"
            for base in base_paths:
                dests.append(f"{base}/{safe_label}/")
        path_list = ", ".join(dests) if dests else "(no destinations)"
    else:
        path_list = ", ".join(_get_write_paths())

    if count > 0:
        return HTMLResponse(f"""
        <div id="export-toast" hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-success">Exported {count} rules to {path_list}</div>
        </div>
        """)
    else:
        return HTMLResponse("""
        <div id="export-toast" hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">No rules exported. Check that at least one SIEM has logging enabled, then run a sync first.</div>
        </div>
        """)


# ── External API Key management (admins only, #133) ─────────────────────────

def _may_manage_key(db, user, key: dict) -> bool:
    """Whose API keys an admin may see and revoke: a super admin every key; another admin their own,
    and those of users they may manage (deps.can_manage_user: every client of the owner is one
    they administer, and the owner isn't a Platform Admin). Keys with no owner: super admins only."""
    if user.is_superadmin:
        return True
    owner_id = key.get("created_by_user_id")
    if not owner_id:
        return False
    if owner_id == user.id:
        return True
    owner = db.get_user_by_id(owner_id)
    return bool(owner) and can_manage_user(db, user, owner)


@router.get("/api-keys", response_class=HTMLResponse)
def list_api_keys(request: Request, db: DbDep, user: RequireAdmin):
    """Return the API key list as an HTML partial: the keys this user may manage (_may_manage_key)."""
    is_admin = user.is_superadmin or bool(admin_client_ids(user))
    keys = [k for k in db.list_api_keys() if _may_manage_key(db, user, k)] if is_admin \
        else db.list_api_keys(created_by_user_id=user.id)
    if not keys:
        return HTMLResponse('<p class="text-muted fs-base">No API keys created yet.</p>')
    rows = ""
    for k in keys:
        created = str(k["created_at"])[:19] if k["created_at"] else "-"
        used = str(k["last_used_at"])[:19] if k["last_used_at"] else "Never"
        short_hash = k["key_hash"][:12] + "…"
        owner = k.get("created_by_user_id") or "legacy"
        owner_col = f"<td class=\"api-key-owner\">{escape(owner)}</td>" if is_admin else ""
        rows += f"""<tr>
            <td>{escape(k["label"] or "")}</td>
            <td class="mono fs-md">{short_hash}</td>
            <td>{created}</td>
            <td>{used}</td>
            {owner_col}
            <td>
                <button class="btn btn-danger btn-sm"
                        hx-delete="/api/settings/api-keys/{k["key_hash"]}"
                        hx-target="#api-key-list"
                        hx-confirm="Revoke this API key?">Revoke</button>
            </td>
        </tr>"""
    owner_head = "<th>Owner</th>" if is_admin else ""
    return HTMLResponse(f"""
    <table class="mapping-table">
        <thead><tr><th>Label</th><th>Key ID</th><th>Created</th><th>Last Used</th>{owner_head}<th></th></tr></thead>
        <tbody>{rows}</tbody>
    </table>
    """)


@router.post("/api-keys", response_class=HTMLResponse)
async def create_api_key(request: Request, db: DbDep, user: RequireAdmin):
    """Create a new API key and return the raw key (shown once)."""
    form = await request.form()
    label = str(form.get("api_key_label", "")).strip()
    if not label:
        label = "Untitled key"
    raw_key = db.create_api_key(label, created_by_user_id=user.id)
    audit_admin("api_key_create", user, key_label=label)
    return HTMLResponse(f"""
    <div id="api-key-created-toast" hx-swap-oob="afterbegin:#toast-container">
        <div class="toast toast-success">API key created — copy it now, it won't be shown again.</div>
    </div>
    <div class="alert alert-success mb-md fs-base">
        <strong>New API Key (copy now — shown only once):</strong><br>
        <code class="api-key-reveal">{raw_key}</code>
    </div>
    <div id="api-key-list" hx-get="/api/settings/api-keys" hx-trigger="load" hx-swap="innerHTML"></div>
    """)


@router.delete("/api-keys/{key_hash}", response_class=HTMLResponse)
def revoke_api_key(request: Request, key_hash: str, db: DbDep, user: RequireAdmin):
    """Revoke (delete) an API key."""
    key = db.get_api_key(key_hash)
    if not key:
        return list_api_keys(request, db, user)

    if not _may_manage_key(db, user, key):
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">You can revoke your own API keys, and those of users on clients you administer.</div>
        </div>
        """ + list_api_keys(request, db, user).body.decode())

    db.delete_api_key(key_hash)
    audit_admin("api_key_revoke", user, key_label=key.get("label"), owner_id=key.get("created_by_user_id"))
    return list_api_keys(request, db, user)


# ── Profile Management (self-service; local-only accounts) ───────────────────

@router.post("/profile/email", response_class=HTMLResponse)
async def update_profile_email(request: Request, db: DbDep, user: RequireUser):
    """Update the authenticated user's email (local-only accounts)."""
    form = await request.form()
    new_email = str(form.get("email", "")).strip().lower()

    if not new_email or "@" not in new_email:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">Enter a valid email address.</div>
        </div>""")

    db_user = db.get_user_by_id(user.id)
    if not db_user:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">User account not found.</div>
        </div>""")

    if not _is_local_only_account(db_user):
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">This account is managed by SSO.</div>
        </div>""")

    existing = db.get_user_by_email(new_email)
    if existing and existing.get("id") != user.id:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">Email address is already in use.</div>
        </div>""")

    db.update_user(user.id, email=new_email)
    return HTMLResponse(f"""
    <div hx-swap-oob="afterbegin:#toast-container">
        <div class="toast toast-success">Email updated to {escape(new_email)}.</div>
    </div>""")


@router.post("/profile/password", response_class=HTMLResponse)
async def update_profile_password(request: Request, db: DbDep, user: RequireUser):
    """Update the authenticated user's password (local-only accounts)."""
    form = await request.form()
    current_password = str(form.get("current_password", ""))
    new_password = str(form.get("new_password", ""))
    confirm_password = str(form.get("confirm_password", ""))

    if len(new_password) < 8:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">New password must be at least 8 characters.</div>
        </div>""")

    if new_password != confirm_password:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">New password and confirmation do not match.</div>
        </div>""")

    db_user = db.get_user_by_id(user.id)
    if not db_user:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">User account not found.</div>
        </div>""")

    if not _is_local_only_account(db_user):
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">This account is managed by SSO.</div>
        </div>""")

    stored_hash = db_user.get("password_hash")
    if not stored_hash:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">No local password is set for this account.</div>
        </div>""")

    import bcrypt
    if not bcrypt.checkpw(current_password.encode(), stored_hash.encode()):
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">Current password is incorrect.</div>
        </div>""")
    if new_password == current_password:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">Choose a new password, not the one you have now.</div>
        </div>""")

    pw_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
    db.update_user(user.id, password_hash=pw_hash, change_on_next_login=False)
    # A new password ends every other session (#30); this browser gets a fresh one and stays signed in.
    db.end_user_sessions(user.id)
    response = HTMLResponse("""
    <div hx-swap-oob="afterbegin:#toast-container">
        <div class="toast toast-success">Password updated. You've been signed out everywhere else.</div>
    </div>""")
    if User.password_change_due(db_user):
        response.headers["HX-Redirect"] = "/"     # an admin's reset, now changed: the rest of TIDE opens
    if request.cookies.get("session_token"):
        from app.config import get_settings
        from app.services.auth import get_auth_service
        response.set_cookie(key="session_token", value=get_auth_service().create_session_token(user.id),
                            httponly=True, secure=get_settings().app_url.startswith("https://"),
                            samesite="lax", max_age=86400)
    return response


# ── Profile name and picture (self-service; any account, SSO included) ──────

AVATAR_MAX_BYTES = 256 * 1024
DISPLAY_NAME_MAX = 64


def _avatar_type(data: bytes) -> Optional[str]:
    """The picture's media type, judged by its bytes, never by its name or the browser's claim.
    SVG is refused: it can carry script."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    return None


def _profile_identity(request: Request, user, message: str = "", ok: bool = True) -> HTMLResponse:
    """The Profile card, plus the sidebar's name and picture out of band, so both show the change."""
    return request.app.state.templates.TemplateResponse(
        request, "partials/profile_identity.html", {"user": user, "message": message, "ok": ok, "oob": True})


@router.post("/profile/display-name", response_class=HTMLResponse)
async def update_profile_display_name(request: Request, db: DbDep, user: RequireUser):
    """Set the name TIDE shows for you; empty goes back to your full name or username."""
    form = await request.form()
    name = " ".join(str(form.get("display_name", "")).split())
    if len(name) > DISPLAY_NAME_MAX:
        return _profile_identity(request, user, f"A display name can be up to {DISPLAY_NAME_MAX} characters.", ok=False)
    db.update_user(user.id, display_name=name or None)
    user.display_name = name or None
    return _profile_identity(request, user, "Display name saved." if name else "Display name cleared.")


@router.get("/profile/avatar")
def get_profile_avatar(db: DbDep, user: RequireUser):
    """Your own picture. Its URL carries ?v=<version>, so it can be cached until it changes."""
    found = db.get_user_avatar(user.id)
    if not found:
        return Response(status_code=404)
    data, media_type = found
    return Response(content=data, media_type=media_type, headers={
        "Cache-Control": "private, max-age=31536000, immutable", "X-Content-Type-Options": "nosniff"})


@router.post("/profile/avatar", response_class=HTMLResponse)
async def upload_profile_avatar(request: Request, db: DbDep, user: RequireUser, avatar: UploadFile = File(...)):
    """Set your picture: PNG, JPEG, WebP or GIF, up to 256 KB."""
    data = await avatar.read(AVATAR_MAX_BYTES + 1)
    if len(data) > AVATAR_MAX_BYTES:
        return _profile_identity(request, user, "That picture is larger than 256 KB.", ok=False)
    media_type = _avatar_type(data)
    if not media_type:
        return _profile_identity(request, user, "Choose a PNG, JPEG, WebP or GIF picture.", ok=False)
    db.set_user_avatar(user.id, data, media_type)
    user.avatar_version = User._profile(db.get_user_by_id(user.id))["avatar_version"]
    return _profile_identity(request, user, "Picture saved.")


@router.delete("/profile/avatar", response_class=HTMLResponse)
def delete_profile_avatar(request: Request, db: DbDep, user: RequireUser):
    db.set_user_avatar(user.id, None, None)
    user.avatar_version = None
    return _profile_identity(request, user, "Picture removed.")


# ── User Management (ADMIN only) ────────────────────────────────────────────

def _render_user_row(u: dict, all_roles: list, user_roles: list, may_support: bool = False,
                     manage: bool = True) -> str:
    """Render a single user table row HTML. ``manage``: may the viewer reset, deactivate or delete this
    user (deps.can_manage_user); when not, those controls are left out and the reason shown."""
    provider = (u.get("auth_provider") or "local").lower()
    if provider == "keycloak":
        source_badge = '<span class="badge badge-info">SSO</span>'
    elif provider == "hybrid":
        source_badge = '<span class="badge badge-primary">Hybrid</span>'
    else:
        source_badge = '<span class="badge badge-secondary">Local</span>'
    active_checked = "checked" if u.get("is_active") else ""
    role_checkboxes = ""
    for r in all_roles:
        checked = "checked" if r["name"] in user_roles else ""
        # Only a super admin grants or removes SUPPORT (set_user_roles enforces it too).
        locked = r["name"] == "SUPPORT" and not may_support
        role_checkboxes += (
            f'<label class="role-checkbox"{" title=\"Only a super admin can grant or remove Support\"" if locked else ""}>'
            f'<input type="checkbox" name="roles" value="{r["name"]}" {checked}{" disabled" if locked else ""}> '
            f'{r["name"]}</label> '
        )
    last_login = str(u["last_login"])[:19] if u.get("last_login") else "Never"
    reset_controls = f'''
        <form class="inline-role-form mt-sm flex flex-wrap gap-xs items-center"
              hx-post="/api/settings/users/{u['id']}/reset-password"
              hx-swap="none"
             >
            <input type="password" name="new_password" class="form-input user-reset-input" minlength="8" required
                   placeholder="New password">
            <label class="role-checkbox fs-xs">
                <input type="checkbox" name="change_on_next_login" checked> Require change next login
            </label>
            <button type="submit" class="btn btn-sm btn-secondary">Reset</button>
        </form>
    '''
    if manage:
        active_cell = f'''<label class="toggle-switch toggle-sm">
                <input type="checkbox" {active_checked}
                       hx-post="/api/settings/users/{u['id']}/toggle-active"
                       hx-target="#user-list"
                       hx-swap="innerHTML">
                <span class="toggle-slider"></span>
            </label>'''
        actions_cell = f'''<button class="btn btn-danger btn-sm"
                    hx-delete="/api/settings/users/{u['id']}"
                    hx-target="#user-list"
                    hx-swap="innerHTML"
                    hx-confirm="Delete user {escape(u['username'])}?">Delete</button>
            {reset_controls}'''
    else:
        active_cell = "Yes" if u.get("is_active") else "No"
        actions_cell = (f'<span class="text-muted fs-sm">'
                        f'{"A Platform Admin" if u.get("is_superadmin") else "Also on a client you don&#39;t administer"}: '
                        f'only a super admin can reset, deactivate or delete them.</span>')
    return f"""<tr id="user-row-{u['id']}">
        <td>{escape(u['username'])}</td>
        <td>{escape(u.get('email') or '-')}</td>
        <td>{source_badge}</td>
        <td>
            <form class="inline-role-form"
                  hx-post="/api/settings/users/{u['id']}/roles"
                  hx-target="#user-list"
                  hx-swap="innerHTML">
                {role_checkboxes}
                <button type="submit" class="btn btn-sm btn-secondary">Save</button>
            </form>
        </td>
        <td>{active_cell}</td>
        <td>{last_login}</td>
        <td>{actions_cell}</td>
    </tr>"""


def _render_user_table(db, client_id: str, viewer) -> str:
    """Render the users table with roles from the active client only. A super admin sees every
    user; a client admin sees the active client's users."""
    users = db.get_all_users()
    if not viewer.is_superadmin:
        members = {u["id"] for u in db.get_client_users(client_id)}
        users = [u for u in users if u["id"] in members]
    all_roles = db.get_all_roles()
    if not users:
        return '<p class="text-muted fs-base">No users found.</p>'
    rows = ""
    for u in users:
        user_roles = db.get_user_roles(u["id"], client_id=client_id)
        rows += _render_user_row(u, all_roles, user_roles, viewer.is_superadmin, can_manage_user(db, viewer, u))
    return f"""
    <table class="mapping-table">
        <thead><tr>
            <th>Username</th><th>Email</th><th>Source</th>
            <th>Roles</th><th>Active</th><th>Last Login</th><th></th>
        </tr></thead>
        <tbody>{rows}</tbody>
    </table>"""


@router.get("/users", response_class=HTMLResponse)
def list_users(request: Request, db: DbDep, user: RequireAdmin, client_id: ActiveClient):
    """Return the users list as an HTML partial (ADMIN only)."""
    return HTMLResponse(_render_user_table(db, client_id, user))


@router.post("/users", response_class=HTMLResponse)
async def create_user(request: Request, db: DbDep, user: RequireAdmin, client_id: ActiveClient):
    """Create a new local user (ADMIN only)."""
    form = await request.form()
    username = str(form.get("new_username", "")).strip()
    email = str(form.get("new_email", "")).strip() or None
    full_name = str(form.get("new_full_name", "")).strip() or None
    password = str(form.get("new_password", ""))
    roles = form.getlist("new_roles")

    if not username or not password:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">Username and password are required.</div>
        </div>""")

    if len(password) < 8:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">Password must be at least 8 characters.</div>
        </div>""")

    # Check uniqueness
    existing = db.get_user_by_username(username)
    if existing:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">Username already exists.</div>
        </div>""")

    import bcrypt
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    uid = db.create_user(username=username, email=email, full_name=full_name,
                         password_hash=pw_hash, auth_provider="local")
    db.assign_user_to_client(uid, client_id, is_default=True)
    if roles:
        db.set_user_roles(uid, roles, client_id=client_id, grant_support=user.is_superadmin)
    audit_admin("user_create", user, target_id=uid, target_username=username, client=client_id,
                roles=db.get_user_roles(uid, client_id=client_id))

    html = _render_user_table(db, client_id, user)
    return HTMLResponse(f"""
    <div hx-swap-oob="afterbegin:#toast-container">
        <div class="toast toast-success">User '{escape(username)}' created.</div>
    </div>
    {html}""")


@router.post("/users/{user_id}/roles", response_class=HTMLResponse)
async def update_user_roles(request: Request, user_id: str, db: DbDep,
                            user: RequireAdmin, client_id: ActiveClient):
    """Update roles for a user in the active client only (ADMIN only), who must be on that client."""
    require_client_member(db, user, user_id, client_id)
    form = await request.form()
    roles = form.getlist("roles")
    db.set_user_roles(user_id, roles, client_id=client_id, grant_support=user.is_superadmin)
    audit_admin("role_change", user, target_id=user_id, client=client_id,
                roles=db.get_user_roles(user_id, client_id=client_id))
    return HTMLResponse(_render_user_table(db, client_id, user))


@router.post("/users/{user_id}/toggle-active", response_class=HTMLResponse)
def toggle_user_active(request: Request, user_id: str, db: DbDep,
                       user: RequireAdmin, client_id: ActiveClient):
    """Toggle user active status (ADMIN only; deps.can_manage_user). Not your own account."""
    if user_id == user.id:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">You cannot deactivate your own account.</div>
        </div>""")
    db_user = require_manageable_user(db, user, user_id)
    new_status = not db_user.get("is_active", True)
    db.update_user(user_id, is_active=new_status)
    if not new_status:
        db.end_user_sessions(user_id)   # reactivating means signing in again (#30)
    audit_admin("user_activate" if new_status else "user_deactivate", user, target_id=user_id,
                target_username=db_user.get("username"))
    return HTMLResponse(_render_user_table(db, client_id, user))


def _reset_refusal(user, target: dict) -> str:
    """Why ``user`` may not reset ``target``'s password, or '': not their own (Profile has it), and
    only a TIDE account's (Keycloak holds a single sign-on account's)."""
    if target["id"] == user.id:
        return "Change your own password on your Profile."
    if (target.get("auth_provider") or "local").lower() != "local":
        return f"{escape(target.get('username') or 'That user')} signs in with single sign-on: reset their password in Keycloak."
    return ""


def _warning_toast(message: str) -> HTMLResponse:
    return HTMLResponse(f"""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">{message}</div>
        </div>""")


@router.get("/users/{user_id}/reset-password", response_class=HTMLResponse)
def reset_password_dialog(request: Request, user_id: str, db: DbDep, user: RequireAdmin):
    """Settings → Users' Reset password dialog, for a user the admin manages (deps.can_manage_user)."""
    target = require_manageable_user(db, user, user_id)
    refusal = _reset_refusal(user, target)
    if refusal:
        return _warning_toast(refusal)
    return request.app.state.templates.TemplateResponse(request, "components/user_reset_password.html",
                                                        {"target": target})


@router.post("/users/{user_id}/reset-password", response_class=HTMLResponse)
async def reset_user_password(request: Request, user_id: str, db: DbDep, user: RequireAdmin):
    """Reset a TIDE account's password to a temporary one: a super admin for anyone, a client admin
    only for users whose every client they administer (deps.can_manage_user), never a Platform Admin,
    never their own or a single sign-on account (_reset_refusal). The user's sessions end, and unless
    ``change_on_next_login`` is off their next session opens only Profile until they choose their own
    (User.must_change_password). Closes the dialog (#modal-container) when it's done."""
    from app.services.log_context import audit_log
    target_user = require_manageable_user(db, user, user_id)
    refusal = _reset_refusal(user, target_user)
    if refusal:
        return _warning_toast(refusal)
    form = await request.form()
    new_password = str(form.get("new_password", ""))
    confirm = form.get("confirm_password")
    change_on_next_login = str(form.get("change_on_next_login", "on")).lower() in {"on", "true", "1"}
    if len(new_password) < 8:
        return _warning_toast("Password must be at least 8 characters.")
    if confirm is not None and str(confirm) != new_password:
        return _warning_toast("The two passwords don't match.")

    import bcrypt
    pw_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
    db.update_user(user_id, password_hash=pw_hash, change_on_next_login=change_on_next_login)
    db.end_user_sessions(user_id)   # a reset password ends the sessions the old one opened (#30)
    audit_log("password_reset", actor_id=user.id, actor_username=user.username, target_id=user_id,
              target_username=target_user.get("username"), change_on_next_login=change_on_next_login)
    name = escape(target_user.get("username") or "")
    status_text = (f"Password reset. {name} chooses a new one when they next sign in."
                   if change_on_next_login else f"Password reset for {name}.")
    return HTMLResponse(f"""
    <div id="modal-container" hx-swap-oob="innerHTML"></div>
    <div hx-swap-oob="afterbegin:#toast-container">
        <div class="toast toast-success">{status_text}</div>
    </div>""")


@router.delete("/users/{user_id}", response_class=HTMLResponse)
def delete_user(request: Request, user_id: str, db: DbDep,
                user: RequireAdmin, client_id: ActiveClient):
    """Delete a user (ADMIN only; deps.can_manage_user). Cannot delete yourself."""
    if user_id == user.id:
        return HTMLResponse("""
        <div hx-swap-oob="afterbegin:#toast-container">
            <div class="toast toast-warning">You cannot delete your own account.</div>
        </div>""")
    target = require_manageable_user(db, user, user_id)
    db.delete_user(user_id)
    audit_admin("user_delete", user, target_id=user_id, target_username=target.get("username"))
    return HTMLResponse(_render_user_table(db, client_id, user))
