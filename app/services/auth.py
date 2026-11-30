"""
Authentication service for TIDE - Hybrid Keycloak OIDC + Local DB auth.
Supports stateless JWT validation with optional dev mode bypass,
plus local username/password authentication with signed session tokens.
"""

import bcrypt
import httpx
import jwt
import time
from jwt import PyJWKClient
from datetime import datetime
from typing import Optional, Union, Dict, List, Tuple
from urllib.parse import urlencode
from functools import lru_cache
from itsdangerous import URLSafeTimedSerializer

from app.config import get_settings
from app.models.auth import User, TokenData
from app.services import errors, keycloak_config

import logging

logger = logging.getLogger(__name__)


def _token_refusal(response) -> "errors.Failure":
    """Why Keycloak's token endpoint refused a sign-in's code, with its code."""
    try:
        body = response.json() or {}
    except ValueError:
        body = {}
    error = str(body.get("error") or "")
    if error in ("invalid_client", "unauthorized_client") or response.status_code == 401:
        return errors.Failure(errors.A460, "Keycloak didn't accept TIDE's client id or secret")
    if error == "invalid_grant":
        return errors.Failure(errors.A401, "The sign-in took too long or was already used: sign in again")
    return errors.Failure(errors.answer_code("A", response.status_code),
                          f"Keycloak answered HTTP {response.status_code}")

class AuthService:
    """
    Authentication service handling Keycloak OIDC.
    Validates JWTs using Keycloak's JWKS endpoint.
    """
    
    def __init__(self):
        self.settings = get_settings()
        self._jwks_client: Optional[PyJWKClient] = None
        self._jwks_for: Optional[tuple] = None

    @property
    def auth_disabled(self) -> bool:
        """Check if auth is disabled for development."""
        return self.settings.auth_disabled

    @property
    def keycloak(self) -> keycloak_config.KeycloakConfig:
        """The Keycloak sign-in uses: the Keycloak integration, else .env's (app.services.keycloak_config)."""
        return keycloak_config.current()

    @property
    def jwks_client(self) -> PyJWKClient:
        """Lazy-loaded JWKS client for public key retrieval, made again when the Keycloak changes."""
        kc = self.keycloak
        if self._jwks_client is None or self._jwks_for != (kc.jwks_url, kc.verify_tls):
            self._jwks_client = PyJWKClient(
                kc.jwks_url,
                cache_keys=True,
                lifespan=3600,  # Cache keys for 1 hour
                ssl_context=kc.ssl_context(),
            )
            self._jwks_for = (kc.jwks_url, kc.verify_tls)
        return self._jwks_client
    
    def get_login_url(self, redirect_uri: str, state: str = "") -> str:
        """Generate Keycloak authorization URL."""
        kc = self.keycloak
        params = {
            "client_id": kc.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
        }
        return f"{kc.auth_url}?{urlencode(params)}"

    def get_logout_url(self, redirect_uri: str) -> str:
        """Generate Keycloak logout URL."""
        kc = self.keycloak
        params = {
            "client_id": kc.client_id,
            "post_logout_redirect_uri": redirect_uri,
        }
        return f"{kc.logout_url}?{urlencode(params)}"

    async def exchange_code(self, code: str, redirect_uri: str) -> Optional[dict]:
        """Exchange authorization code for tokens. Raises errors.FailureError, with its code, when
        Keycloak refuses or doesn't answer: A460 for TIDE's client id or secret, A401 for a sign-in
        that took too long or was already used, A495 / A503 / A504 for the connection, else A502."""
        kc = self.keycloak
        data = {
            "grant_type": "authorization_code",
            "client_id": kc.client_id,
            "client_secret": kc.client_secret,
            "code": code,
            "redirect_uri": redirect_uri,
        }

        token_url = kc.token_url
        logger.info(f"Exchanging auth code at: {token_url}")
        logger.debug(f"Exchange data: client_id={data['client_id']}, redirect_uri={redirect_uri}")

        async with httpx.AsyncClient(verify=kc.ssl_context()) as client:
            try:
                response = await client.post(
                    token_url,
                    data=data,
                    timeout=10.0
                )
                response.raise_for_status()
                logger.info("Token exchange successful")
                return response.json()
            except httpx.HTTPStatusError as e:
                failure = _token_refusal(e.response)
                logger.error(f"Token exchange refused: HTTP {e.response.status_code}: {e.response.text[:500]}",
                             extra={"code": failure.code})
                raise errors.FailureError(failure) from e
            except httpx.HTTPError as e:
                failure = errors.connection_failure("A", "Keycloak", e)
                logger.error(f"Token exchange failed: {e}", extra={"code": failure.code})
                raise errors.FailureError(failure) from e
    
    async def refresh_token(self, refresh_token: str) -> Optional[dict]:
        """Refresh access token using refresh token."""
        kc = self.keycloak
        data = {
            "grant_type": "refresh_token",
            "client_id": kc.client_id,
            "client_secret": kc.client_secret,
            "refresh_token": refresh_token,
        }

        async with httpx.AsyncClient(verify=kc.ssl_context()) as client:
            try:
                response = await client.post(
                    kc.token_url,
                    data=data,
                    timeout=10.0
                )
                response.raise_for_status()
                return response.json()
            except httpx.HTTPError as e:
                logger.error(f"Token refresh failed: {e}")
                return None
    
    def validate_token(self, token: str) -> Optional[TokenData]:
        """
        Validate JWT token and return decoded data.
        Uses Keycloak's JWKS for signature verification.
        """
        import time
        kc = self.keycloak
        try:
            logger.debug(f"Validating token, expected issuer: {kc.issuer}")
            
            # First, decode without verification to check expiration time (for the log lines only;
            # the token is verified against Keycloak's signing keys below, and only that result is used)
            try:
                unverified = jwt.decode(token, options={"verify_signature": False})  # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode # read for logging; verified below
                exp_time = unverified.get("exp", 0)
                current_time = int(time.time())
                time_left = exp_time - current_time
                username = unverified.get("preferred_username", "unknown")
                
                if time_left < 0:
                    logger.warning(f"Token for {username} expired {abs(time_left)}s ago")
                elif time_left < 60:
                    logger.warning(f"Token for {username} expires in {time_left}s (nearly expired)")
                elif time_left < 300:
                    logger.debug(f"Token for {username} expires in {time_left}s")
            except Exception as e:
                logger.debug(f"Could not pre-decode token: {e}")
            
            # Get the signing key from JWKS
            signing_key = self.jwks_client.get_signing_key_from_jwt(token)
            
            # Decode and verify the token
            # Note: Keycloak tokens may have 'account' as audience or use azp (authorized party)
            # We verify the azp claim matches our client_id instead of aud
            payload = jwt.decode(
                token,
                signing_key.key,
                algorithms=[self.settings.jwt_algorithm],
                issuer=kc.issuer,
                options={
                    "verify_exp": True,
                    "verify_aud": False,  # Keycloak uses azp instead of aud for client verification
                    "verify_iss": True,
                }
            )
            
            logger.info(f"Token validated successfully for user: {payload.get('preferred_username', 'unknown')}")
            
            # Verify authorized party (azp) matches our client
            azp = payload.get("azp")
            if azp and azp != kc.client_id:
                logger.warning(f"Token azp '{azp}' doesn't match client_id '{kc.client_id}'")
                return None
            
            return TokenData(**payload)
        
        except jwt.ExpiredSignatureError:
            logger.error("Token validation failed: Token expired")
            return None
        except jwt.InvalidTokenError as e:
            logger.error(f"Token validation failed - Invalid token: {e}")
            return None
        except Exception as e:
            logger.error(f"Token validation error: {type(e).__name__}: {e}")
            return None
    
    def get_user_from_token(self, token: str, login: bool = False) -> Optional[User]:
        """Validate Keycloak JWT and return User model with JIT provisioning.

        ``login`` marks an actual sign-in (the OIDC callback), the only time it records ``last_login``
        and what Keycloak's Role mapping gives (app.services.keycloak_roles: a new account's start, the
        starting role); an ordinary request writes nothing."""
        token_data = self.validate_token(token)
        if not token_data:
            return None
        # JIT provision: sync the Keycloak user into the local DB
        try:
            from app.services import keycloak_roles
            from app.services.database import get_database_service
            db = get_database_service()
            db_user = db.jit_provision_keycloak_user(
                keycloak_id=token_data.sub,
                username=token_data.preferred_username or token_data.sub,
                email=token_data.email,
                full_name=token_data.name,
                login=login,
            )
            if db_user and not db_user.get("is_active", True):
                logger.warning(f"Keycloak user {token_data.preferred_username} is deactivated in TIDE")
                return None
            if db_user and (login or db_user.get("_new")):
                keycloak_roles.signed_in(db, db_user, token_data)
            client_role_map = db.get_user_role_map(db_user["id"]) if db_user else {}
            db_roles = db.get_user_roles(db_user["id"]) if db_user else []
            user = User.from_token(token_data, db_user=db_user, db_roles=db_roles,
                                    client_roles=client_role_map)
            return user
        except Exception as e:
            logger.warning(f"JIT provisioning failed, falling back to token-only user: {e}")
            return User.from_token(token_data)

    def token_expires_soon(self, token: str, threshold_seconds: int = 60) -> bool:
        """
        Check if token expires within threshold_seconds.
        Returns True if token will expire soon (should proactively refresh).
        Only asked about a token the same request has already verified (get_user_from_token).
        """
        try:
            unverified = jwt.decode(token, options={"verify_signature": False})  # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode # the caller verified this token first
            exp_time = unverified.get("exp", 0)
            current_time = int(time.time())
            time_left = exp_time - current_time
            return time_left > 0 and time_left < threshold_seconds
        except Exception:
            return False
    
    # --- Local (DB) Authentication ---

    def _get_signer(self) -> URLSafeTimedSerializer:
        return URLSafeTimedSerializer(self.settings.session_secret)

    def _password_grant_clients(self) -> List[Dict[str, str]]:
        clients: List[Dict[str, str]] = []
        kc = self.keycloak

        preferred_client_id = kc.pg_client_id.strip()
        preferred_client_secret = kc.pg_client_secret.strip()
        if preferred_client_id:
            clients.append(
                {
                    "client_id": preferred_client_id,
                    "client_secret": preferred_client_secret,
                }
            )

        browser_client_id = kc.client_id.strip()
        browser_client_secret = kc.client_secret.strip()
        if browser_client_id and all(c["client_id"] != browser_client_id for c in clients):
            clients.append(
                {
                    "client_id": browser_client_id,
                    "client_secret": browser_client_secret,
                }
            )

        return clients

    def _authenticate_via_keycloak(self, username: str, password: str) -> Tuple[Optional[dict], bool]:
        """Check a person's username and password with Keycloak, through a client that may use the
        password grant. Returns (the token payload, False) when Keycloak signs them in, (None, True)
        when it refuses them (a wrong password, or an account it disabled: ``invalid_grant``), and
        (None, False) when it couldn't be asked: no answer (A503, A504, A495), an error of its own, or
        no client TIDE may check passwords with. Only that last lets authenticate_local fall back on
        the password TIDE kept from an earlier Keycloak sign-in; it is logged as a warning with its code."""
        kc = self.keycloak
        try:
            with httpx.Client(verify=kc.ssl_context(), timeout=httpx.Timeout(10.0, connect=3.0)) as client:
                for client_cfg in self._password_grant_clients():
                    data = {
                        "grant_type": "password",
                        "client_id": client_cfg["client_id"],
                        "username": username,
                        "password": password,
                        "scope": "openid email profile",
                    }
                    if client_cfg.get("client_secret"):
                        data["client_secret"] = client_cfg["client_secret"]

                    response = client.post(kc.token_url, data=data)
                    if response.status_code == 200:
                        logger.info(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure # the username and the client id, no password
                            "Keycloak password grant auth succeeded for '%s' via client '%s'",
                            username,
                            client_cfg["client_id"],
                        )
                        return response.json(), False

                    error = ""
                    error_description = response.text
                    try:
                        body = response.json()
                        error = body.get("error", "")
                        error_description = body.get("error_description", error_description)
                    except ValueError:
                        body = {}

                    logger.warning(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure # the username, the client id and Keycloak's error, no password
                        "Keycloak password grant auth failed for '%s' via client '%s': %s %s",
                        username,
                        client_cfg["client_id"],
                        response.status_code,
                        error_description,
                    )

                    if error == "invalid_grant":        # Keycloak's answer about the person: no
                        return None, True
                    if response.status_code == 400 and error == "unauthorized_client":
                        continue
                    if error == "invalid_client":       # TIDE's settings, not the person's password
                        logger.error("Keycloak refused TIDE's client '%s'", client_cfg["client_id"],
                                     extra={"code": errors.A460})
                    break
        except httpx.HTTPError as e:
            failure = errors.connection_failure("A", "Keycloak", e)
            logger.warning(f"Keycloak didn't answer a password sign-in for '{username}': {failure.why}; "
                           "a person who signed in with Keycloak before signs in with the password TIDE kept",
                           extra={"code": failure.code})
        except Exception as e:
            logger.error(f"Keycloak password grant auth error for '{username}': {e}", exc_info=True)

        return None, False

    def _token_data_from_password_grant(self, tokens: dict) -> Optional[TokenData]:
        """Extract user claims from a successful password grant response.

        The token comes straight from Keycloak's token endpoint, in its answer to TIDE's own request,
        over the same TLS settings TIDE fetches Keycloak's signing keys with, so checking its signature
        would add nothing (OpenID Connect allows this for tokens received directly from the endpoint)."""
        raw_token = tokens.get("id_token") or tokens.get("access_token")
        if not raw_token:
            logger.warning("Password grant response did not include an ID or access token")
            return None

        try:
            payload = jwt.decode(
                raw_token,
                options={
                    "verify_signature": False,  # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode # straight from Keycloak's token endpoint
                    "verify_aud": False,
                    "verify_exp": False,
                    "verify_iss": False,
                },
            )
            return TokenData(**payload)
        except Exception as e:
            logger.error(f"Failed to decode password grant token claims: {e}")
            return None

    def authenticate_local(self, username: str, password: str) -> Union[User, str, None]:
        """Sign someone in through TIDE's own form. Returns User on success, None on failure.

        - A TIDE account: its bcrypt password hash.
        - A single sign-on account, or a username TIDE doesn't know yet: Keycloak first, through the
          password grant (#133), so a password changed there and an account it disabled count. Signed in, TIDE keeps the password's hash. Only when Keycloak can't be
          asked does that kept password sign them in, keeping the roles of their last Keycloak
          sign-in; when Keycloak refuses a password TIDE kept, TIDE forgets it.
        """
        from app.services.database import SSO_PROVIDERS, get_database_service
        db = get_database_service()
        db_user = db.get_user_by_username(username)
        if db_user and not db_user.get("is_active", True):
            logger.warning(f"Local login failed: user '{username}' is deactivated")
            return None

        provider = (db_user.get("auth_provider") or "local").lower() if db_user else ""
        stored_hash = db_user.get("password_hash") if db_user else None

        def kept_password_matches() -> bool:
            return bool(stored_hash) and bcrypt.checkpw(password.encode(), stored_hash.encode())

        def signed_in(row: dict, how: str) -> User:
            db.update_user(row["id"], last_login=datetime.now())
            db_roles = db.get_user_roles(row["id"])
            logger.info(f"Local login successful for '{username}' (provider={provider or 'keycloak'}, {how}) with roles {db_roles}")
            return User.from_db(row, db_roles, client_roles=db.get_user_role_map(row["id"]))

        if db_user and provider not in SSO_PROVIDERS:
            # A TIDE account: its own password.
            if not kept_password_matches():
                logger.warning(f"Local login failed: bad password for '{username}'")
                return None
            return signed_in(db_user, "TIDE password")

        tokens, refused = self._authenticate_via_keycloak(username, password)
        if tokens:
            from app.services import keycloak_roles
            token_data = self._token_data_from_password_grant(tokens)
            if not db_user:
                if not token_data:
                    return None
                db_user = db.jit_provision_keycloak_user(
                    keycloak_id=token_data.sub,
                    username=token_data.preferred_username or username,
                    email=token_data.email,
                    full_name=token_data.name,
                )
            elif token_data is not None:
                # Existing SSO user: refresh the profile (last_login is written below).
                db.jit_provision_keycloak_user(
                    keycloak_id=db_user.get("keycloak_id") or token_data.sub,
                    username=db_user.get("username") or username,
                    email=db_user.get("email") or token_data.email,
                    full_name=db_user.get("full_name") or token_data.name,
                )
            if token_data is not None:
                # A sign-in through Keycloak: its Role mapping gives a new account its start.
                keycloak_roles.signed_in(db, db_user, token_data)
            # Keep the password's hash (or bring it up to date, after a change in Keycloak), for a
            # sign-in while Keycloak can't be asked.
            try:
                if not kept_password_matches():
                    db.update_user(db_user["id"], password_hash=bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode())
                    logger.info("Kept the password of SSO user '%s' for when Keycloak can't be asked", username)
            except Exception as exc:
                logger.warning("Could not keep the password of SSO user '%s': %s", username, exc)
            return signed_in(db_user, "Keycloak")

        if refused:
            if kept_password_matches():
                # Keycloak no longer takes the password TIDE kept (changed there, or the account disabled).
                db.update_user(db_user["id"], password_hash=None)
                logger.warning(f"Keycloak refused the password TIDE kept for '{username}': TIDE no longer keeps it")
            logger.warning(f"Local login failed: Keycloak refused '{username}'")
            return None

        # Keycloak couldn't be asked: the password kept from their last Keycloak sign-in, if any.
        if db_user and kept_password_matches():
            return signed_in(db_user, "kept password, Keycloak not answering")
        if not db_user:
            logger.warning(f"Local login failed: unknown user '{username}'")
        else:
            logger.warning(f"Local login failed: Keycloak couldn't be asked and '{username}' has no matching kept password")
        return None

    def create_session_token(self, user_id: str) -> str:
        """Create a signed session token for local auth."""
        # ``iat``: when it was issued, to the microsecond, so ending a user's sessions
        # (users.sessions_valid_after, #30) is exact even within the same second.
        return self._get_signer().dumps({"uid": user_id, "iat": time.time()})

    def session_user_id(self, token: str) -> Optional[str]:
        """The user a validly signed session token belongs to, whatever its age (for signing out)."""
        try:
            return (self._get_signer().loads(token) or {}).get("uid")
        except Exception:
            return None

    def get_user_from_session(self, token: str, max_age: int = 86400) -> Optional[User]:
        """Validate a local session token and return User. A token that is badly signed, expired or
        ended gives None. A database error is tried once more before giving None: the shared
        connection is re-opened after a failure, and a brief database fault must not sign people out."""
        try:
            data, signed_at = self._get_signer().loads(token, max_age=max_age, return_timestamp=True)
        except Exception:
            return None
        for attempt in (1, 2):
            try:
                return self._session_user(data, signed_at)
            except Exception:
                logger.warning("Session check failed on a database error (attempt %d of 2)", attempt, exc_info=attempt == 2)
        return None

    def _session_user(self, data: dict, signed_at: datetime) -> Optional[User]:
        user_id = data.get("uid")
        if not user_id:
            return None
        from app.services.database import get_database_service
        db = get_database_service()
        db_user = db.get_user_by_id(user_id)
        if not db_user or not db_user.get("is_active", True):
            return None
        # Ended by signing out, a password change or reset, or deactivation (#30). Sessions from
        # before ``iat`` existed are judged by their signing time, in whole seconds.
        cutoff = db_user.get("sessions_valid_after")
        if cutoff:
            iat = data.get("iat")
            issued = datetime.utcfromtimestamp(iat) if isinstance(iat, (int, float)) else signed_at.replace(tzinfo=None)
            if issued < cutoff:
                return None
        db_roles = db.get_user_roles(db_user["id"])
        client_role_map = db.get_user_role_map(db_user["id"])
        # Its permissions are its active client's, set per request (deps.scope_user_to_request_client).
        user = User.from_db(db_user, db_roles, client_roles=client_role_map)
        user.must_change_password = User.password_change_due(db_user)
        return user

    def get_dev_user(self) -> User:
        """Get mock user for development mode."""
        return User.dev_user()


# Singleton accessor
@lru_cache()
def get_auth_service() -> AuthService:
    """Get the auth service singleton."""
    return AuthService()
