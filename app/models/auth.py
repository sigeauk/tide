"""
Pydantic models for Authentication and User data.
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict
from datetime import datetime


class TokenData(BaseModel):
    """Decoded JWT token data."""
    sub: str  # Subject (user ID)
    exp: Optional[int] = None  # Expiration timestamp
    iat: Optional[int] = None  # Issued at timestamp
    iss: Optional[str] = None  # Issuer
    aud: Optional[str] = None  # Audience
    
    # Keycloak-specific claims
    preferred_username: Optional[str] = None
    email: Optional[str] = None
    email_verified: bool = False
    name: Optional[str] = None
    given_name: Optional[str] = None
    family_name: Optional[str] = None
    
    # Roles and groups
    realm_access: Optional[dict] = None
    resource_access: Optional[dict] = None
    groups: List[str] = Field(default_factory=list)

    @property
    def roles(self) -> List[str]:
        """Extract realm roles from token."""
        if self.realm_access:
            return self.realm_access.get("roles", [])
        return []
    
    def has_role(self, role: str) -> bool:
        """Check if user has a specific role."""
        return role in self.roles


# Where a TIDE account whose password an admin reset chooses its own (User.must_change_password).
PASSWORD_CHANGE_PAGE = "/settings/profile"


class User(BaseModel):
    """Application user model."""
    id: str  # Internal DB user ID
    username: str
    email: Optional[str] = None
    name: Optional[str] = None
    roles: List[str] = Field(default_factory=list)
    groups: List[str] = Field(default_factory=list)
    auth_provider: str = "keycloak"  # 'keycloak' or 'local'
    is_active: bool = True
    is_superadmin: bool = False  # Platform Admin, granted in TIDE only (#133); bypasses tenant role checks.
    permissions: Dict[str, Dict[str, bool]] = Field(default_factory=dict)

    # Multi-tenant fields
    clients: List[str] = Field(default_factory=list)  # Assigned client IDs
    active_client_id: Optional[str] = None  # Currently selected client
    # Per-tenant role membership: {client_id: [role_name, ...]}.
    # `roles` reflects the *active* tenant only; this map is the source of truth.
    client_roles: Dict[str, List[str]] = Field(default_factory=dict)

    # Profile: the name and picture the user chose (Settings & Administration -> Profile).
    # avatar_version changes with each new picture, so its URL can be cached.
    display_name: Optional[str] = None
    avatar_version: Optional[str] = None

    # An admin reset this TIDE account's password: until it chooses its own, its session opens
    # Profile only (AuthMiddleware). Set when a session is read (AuthService._session_user).
    must_change_password: bool = False

    # Session info
    authenticated_at: Optional[datetime] = None

    @property
    def label(self) -> str:
        """The name to show for this user: their chosen name, else their full name, else username."""
        return self.display_name or self.name or self.username

    @property
    def initials(self) -> str:
        """For a picture-less avatar: the first and last name's initials ("Jane Smith" -> "JS"),
        or one letter for a one-word name ("hulk" -> "H")."""
        words = (self.label or "?").split()
        return (words[0][0] + (words[-1][0] if len(words) > 1 else "")).upper()

    @staticmethod
    def password_change_due(db_user: Optional[dict]) -> bool:
        """Must this account choose a new password before anything else? A TIDE account whose password
        an admin reset; never a single sign-on account (Keycloak holds its password)."""
        return bool(db_user and db_user.get("change_on_next_login")
                    and (db_user.get("auth_provider") or "local").lower() == "local")

    @staticmethod
    def _profile(db_user: dict) -> dict:
        stamp = db_user.get("avatar_updated_at")
        return {"display_name": db_user.get("display_name") or None,
                "avatar_version": str(int(stamp.timestamp())) if stamp else None}
    
    @classmethod
    def from_token(cls, token: TokenData, db_user: dict = None, db_roles: List[str] = None,
                   client_roles: Dict[str, List[str]] = None) -> "User":
        """Create User from decoded JWT token, enriched with DB data."""
        if db_user:
            return cls(
                id=db_user["id"],
                username=db_user.get("username") or token.preferred_username or token.sub,
                email=db_user.get("email") or token.email,
                name=db_user.get("full_name") or token.name,
                roles=db_roles or [],
                groups=token.groups,
                auth_provider="keycloak",
                is_active=db_user.get("is_active", True),
                is_superadmin=bool(db_user.get("is_superadmin", False)),
                client_roles=client_roles or {},
                authenticated_at=datetime.now(),
                **cls._profile(db_user),
            )
        return cls(
            id=token.sub,
            username=token.preferred_username or token.sub,
            email=token.email,
            name=token.name,
            roles=token.roles,
            groups=token.groups,
            auth_provider="keycloak",
            authenticated_at=datetime.now(),
        )

    @classmethod
    def from_db(cls, db_user: dict, db_roles: List[str] = None,
                client_roles: Dict[str, List[str]] = None) -> "User":
        """Create User from database row."""
        return cls(
            id=db_user["id"],
            username=db_user["username"],
            email=db_user.get("email"),
            name=db_user.get("full_name"),
            roles=db_roles or [],
            auth_provider=db_user.get("auth_provider", "local"),
            is_active=db_user.get("is_active", True),
            is_superadmin=bool(db_user.get("is_superadmin", False)),
            client_roles=client_roles or {},
            authenticated_at=datetime.now(),
            **cls._profile(db_user),
        )
    
    @classmethod
    def dev_user(cls, client_ids: List[str] = None) -> "User":
        """Create mock user for local development."""
        return cls(
            id="dev-user-001",
            username="developer",
            email="dev@localhost",
            name="Local Developer",
            roles=["ADMIN", "ANALYST", "ENGINEER", "SIM_ADMIN"],
            groups=["/admins", "/developers"],
            auth_provider="local",
            is_superadmin=True,
            clients=client_ids or [],
            active_client_id=(client_ids[0] if client_ids else None),
            authenticated_at=datetime.now()
        )

    def is_admin(self, client_id: Optional[str] = None) -> bool:
        """Check if the user has admin powers.

        - Superadmins always return True.
        - With `client_id`: only True when ADMIN role is assigned in that tenant.
        - Without `client_id`: use the active tenant when one is selected.
          Only tenantless contexts fall back to checking all assigned tenants.
        """
        if self.is_superadmin:
            return True
        if client_id is None and self.active_client_id:
            client_id = self.active_client_id
        if client_id is not None:
            roles = self.client_roles.get(client_id, [])
            return any(r.upper() == "ADMIN" for r in roles)
        # No active tenant: accept a role loaded directly or from any assignment.
        if any(r.upper() == "ADMIN" for r in self.roles):
            return True
        for roles in self.client_roles.values():
            if any(r.upper() == "ADMIN" for r in roles):
                return True
        return False

    def is_support(self, client_id: Optional[str] = None) -> bool:
        """Holds the SUPPORT role on this client (the active one by default): Diagnostics for that
        client only. Unlike ADMIN it is never implied by another role, and super admins don't need it."""
        client_id = client_id or self.active_client_id
        return bool(client_id) and any(r.upper() == "SUPPORT" for r in self.client_roles.get(client_id, []))

    def has_role(self, role: str) -> bool:
        """Check if user has a specific role in the active tenant (case-insensitive)."""
        return role.upper() in [r.upper() for r in self.roles]

    def can_read(self, resource: str) -> bool:
        """Check if user can read a resource based on permissions.

        Bypass only for super-admins and tenant-ADMINs of the *active* tenant
        \u2014 a DC-only admin must NOT see Marvel-only sidebar items just because
        they hold ADMIN somewhere.
        """
        if self.is_superadmin:
            return True
        if self.active_client_id and self.is_admin(self.active_client_id):
            return True
        perm = self.permissions.get(resource)
        return perm.get("can_read", False) if perm else False

    def can_write(self, resource: str) -> bool:
        """Check if user can write a resource based on permissions (active tenant)."""
        if self.is_superadmin:
            return True
        if self.active_client_id and self.is_admin(self.active_client_id):
            return True
        perm = self.permissions.get(resource)
        return perm.get("can_write", False) if perm else False


class AuthState(BaseModel):
    """Authentication state for templates."""
    is_authenticated: bool = False
    user: Optional[User] = None
    login_url: Optional[str] = None
    logout_url: Optional[str] = None
