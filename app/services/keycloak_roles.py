"""Keycloak's Role mapping (#133): a Keycloak group or realm role gives a starting role, and optionally clients.

A super admin maps them on the Keycloak integration (Settings → Management → Integrations → the
Keycloak card's ⋮ → Role mapping). Keycloak only gives a start:
- The sign-in that makes someone's account puts it on the clients its matching mappings name, with
  their roles (DatabaseService.start_keycloak_user). With no client named, the account joins none.
- Every sign-in through Keycloak remembers the starting role its groups give, ticked when an admin adds
  the person to a client (DatabaseService.note_keycloak_defaults), and the names it carried.
After that a user's clients and roles are set in TIDE, and Keycloak changes nothing. SUPPORT, SIM_ADMIN
and Platform Admin are only ever set in TIDE.

Keycloak sends groups only when TIDE's clients in Keycloak have a Group Membership mapper (claim
``groups``): with "Full group path" on a group comes as ``/team/analyst-l1``, off as ``analyst-l1``.
A mapping matches either: the path without its first ``/``, or the group's own name.
"""
import logging
from typing import Dict

logger = logging.getLogger(__name__)

# Realm roles every Keycloak user has: not worth offering as a mapping.
_EVERYONE_ROLES = {"offline_access", "uma_authorization"}


def names(token_data) -> Dict[str, str]:
    """The groups and realm roles a token carries, {name: "group" | "role"}."""
    found: Dict[str, str] = {}
    for group in getattr(token_data, "groups", None) or []:
        path = str(group).strip().strip("/")
        if path:
            found[path] = "group"
            found.setdefault(path.rsplit("/", 1)[-1], "group")
    for role in getattr(token_data, "roles", None) or []:
        role = str(role).strip()
        if role and role not in _EVERYONE_ROLES and not role.startswith("default-roles-"):
            found.setdefault(role, "role")
    return found


def signed_in(db, user: Dict, token_data) -> None:
    """A sign-in through Keycloak: remember what it carried and the starting role it gives; for an account
    this sign-in made (``user["_new"]``), put it on the clients its mappings name. Never stops a sign-in:
    a failure is logged and the user stays as they were."""
    from app.services.log_context import audit_log
    try:
        found = names(token_data)
        db.note_keycloak_names(found)
        roles, clients = db.keycloak_start(found)
        db.note_keycloak_defaults(user["id"], roles)
        if user.get("_new"):
            for client_id, given in db.start_keycloak_user(user["id"], clients):
                audit_log("keycloak_role_start", target_id=user["id"], target_username=user.get("username"),
                          client=client_id, roles=given)
    except Exception:
        logger.exception("Could not apply Keycloak's Role mapping for %s", user.get("username"))
