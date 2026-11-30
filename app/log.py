"""The older modules' log calls (elastic_helper, cti_helper, app/database.py). They go to TIDE's log,
under the calling module's name, so they reach data/log/tide.log and Diagnostics with the request,
client and run they belong to, and an error with its code (#117). A script that hasn't set up
logging gets them printed, as before."""
import logging
import sys
import time
from datetime import datetime
from typing import Optional

_COLOURS = {logging.INFO: "92", logging.ERROR: "91", logging.DEBUG: "94"}   # green, red, blue


def _log(level, message):
    if not logging.getLogger().handlers:
        print(f"\033[{_COLOURS[level]}m[{datetime.now().isoformat()}] {logging.getLevelName(level)}: {message}\033[0m")
        return
    extra = {}
    if level >= logging.ERROR and sys.exc_info()[1] is not None:
        from app.services.errors import classify      # called while handling an exception: its code
        extra["code"] = classify(sys.exc_info()[1]).code
    logging.getLogger(sys._getframe(2).f_globals.get("__name__", "tide")).log(level, message, extra=extra, stacklevel=3)


def log_info(message):
    _log(logging.INFO, message)


def log_error(message):
    _log(logging.ERROR, message)


def log_debug(message):
    _log(logging.DEBUG, message)


def rule_label(name, rule_id="") -> str:
    """A rule as a log line names it: 'its name', or its rule id when the name isn't known."""
    return f"'{name}'" if name else str(rule_id or "?")


def _open_database():
    """The database service this process already has open, else None: a log line never opens one."""
    from app.services.database import DatabaseService
    db = DatabaseService._instance
    return db if db is not None and getattr(db, "_initialized", False) else None


class _Names:
    """One kind of thing kept in the shared database (SIEMs, clients, users), named by id as log lines
    give it: every name read in one query, kept for a minute and read again for an id not among them.
    A log line never opens, waits on (no retries) or fails for the database: without it, the id."""

    def __init__(self, sql: str, field: str):
        self.sql, self.field = sql, field
        self.names: dict = {}       # replaced whole when read again: a line in another thread sees the old or the new
        self.read = 0.0

    def remember(self, key: str, name: str) -> None:
        self.names[key] = name

    def lookup(self, key: str, client_id: Optional[str] = None) -> Optional[str]:
        now = time.monotonic()
        if now - self.read > 60 or (key not in self.names and now - self.read > 5):
            self.read = now
            try:
                db = _open_database()
                if db:
                    with db.get_shared_connection(retries=1, delay=0) as conn:
                        self.names = dict(conn.execute(self.sql).fetchall())
            except Exception:  # noqa: BLE001 - the line gives the id
                pass
        return self.names.get(key)

    def label(self, thing, client_id: Optional[str] = None) -> str:
        """'Its name' from its record (which also updates the name kept, so a rename shows at once) or
        its id; the id itself when the name isn't known."""
        if isinstance(thing, dict):
            name = thing.get(self.field)
            if name:
                if thing.get("id"):
                    self.remember(str(thing["id"]), name)
                return f"'{name}'"
            thing = thing.get("id")
        if not thing:
            return "?"
        name = self.lookup(str(thing), client_id)
        return f"'{name}'" if name else str(thing)


class _ClientRows(_Names):
    """One kind of thing kept in each client's database (systems, baselines, dashboards): each id
    looked up when a line names it, in ``client_id``'s database or else the one the line runs
    against, and kept for a minute, found or not."""

    def remember(self, key: str, name: str) -> None:
        self.names[key] = (name, time.monotonic())

    def lookup(self, key: str, client_id: Optional[str] = None) -> Optional[str]:
        now = time.monotonic()
        hit = self.names.get(key)
        if hit and now - hit[1] < 60:
            return hit[0]
        name = None
        try:
            db = _open_database()
            if db:
                from contextlib import nullcontext
                from app.services.tenant_manager import tenant_context_for
                with tenant_context_for(client_id) if client_id else nullcontext(),                         db.get_connection(retries=1, delay=0) as conn:
                    row = conn.execute(self.sql, [key]).fetchone()
                    name = row[0] if row else None
        except Exception:  # noqa: BLE001 - the line gives the id
            pass
        if len(self.names) > 5000:
            self.names = {}
        self.names[key] = (name, now)
        return name


_SIEMS = _Names("SELECT id, label FROM siem_inventory", "label")
_CLIENTS = _Names("SELECT id, name FROM clients", "name")
_USERS = _Names("SELECT id, username FROM users", "username")
_CONNECTORS = _Names("SELECT id, label FROM cti_connectors", "label")
_GITLABS = _Names("SELECT id, label FROM gitlab_inventory", "label")
_KEYCLOAKS = _Names("SELECT id, label FROM keycloak_inventory", "label")
_SYSTEMS = _ClientRows("SELECT name FROM systems WHERE id = ?", "name")
_BASELINES = _ClientRows("SELECT name FROM playbooks WHERE id = ?", "name")
_DASHBOARDS = _ClientRows("SELECT name FROM dashboards WHERE id = ?", "name")


# Each takes the thing's record (with its name) or its id, and gives 'its name', else the id.
def siem_label(siem) -> str:
    return _SIEMS.label(siem)


def client_label(client) -> str:
    return _CLIENTS.label(client)


def user_label(user) -> str:
    return _USERS.label(user)


def connector_label(connector) -> str:
    return _CONNECTORS.label(connector)


def gitlab_label(gitlab) -> str:
    return _GITLABS.label(gitlab)


def keycloak_label(keycloak) -> str:
    return _KEYCLOAKS.label(keycloak)


def system_label(system, client_id: Optional[str] = None) -> str:
    return _SYSTEMS.label(system, client_id)


def baseline_label(baseline, client_id: Optional[str] = None) -> str:
    return _BASELINES.label(baseline, client_id)


def dashboard_label(dashboard, client_id: Optional[str] = None) -> str:
    return _DASHBOARDS.label(dashboard, client_id)

TIDE = r"""
===============================
 _______   _   _____    _______
|__   __| | | |  __ \  |  _____|
   | |    | | | |  | | | |_____
   | |    | | | |  | | |  _____|
   | |    | | | |__| | | |_____
~`~|~|~`~`|~|~|~____/`~|~`~`~`~|~
~`~`~`~`~`~`~`~`~`~`~`~`~`~`~`~`~
===============================
"""
def logo_sigea():
    print(f"\033[96m{TIDE}\033[0m")  # Blue

tide3d = r"""
==============================
######## ## ######   #####
   ##    ## ##   ##  ##
   ##    ## ##    ## ####
   ##    ## ##   ##  ##
   ##    ## ######   ######
==============================
"""
def logo_sigea():
    print(f"\033[96m{tide3d}\033[0m")  # Blue