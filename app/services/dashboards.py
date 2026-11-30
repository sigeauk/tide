"""Dashboards: a client's named dashboards, what each one shows, which one each user last opened, and
which one a user has made their Home.

A dashboard is a list of cards, each ``{"type": ..., "w": ...}``: a title or text block (plus
``text``), one of Home's lists (``type`` "list", plus ``list``: a key of ``home.TITLES``; it shows
what Home shows, and ``fit`` as below), or a section (``type`` "section", plus ``source``, ``name``, ``icon``, ``metrics``,
``filters`` and ``compare``, how many days back its cards show their change since, or "")
showing chosen metric cards from one source. A source mirrors a page's metric strip
(Rule Health, a system, Threat Landscape, ...): its cards and, where the page's cards follow its
filters, those filters. Any source can be added any number of times. ``w`` is the card's width in
twelfths of the page. A card that lists things (one of Home's lists, a ``FIT_SOURCES`` section) and has
a height scrolls inside it, or with ``fit`` shows what fits and counts the rest. One of Home's lists
that scrolls shows its first ``shown`` rows (its Items shown, 1 to ``home.MOST``; none saved shows
``home.SHOWN``) and counts the rest.

Someone who can open a dashboard can make it their own Home on the client (``set_home``): / then
shows it in place of Home's lists (app/main.py home), for them alone.

Dashboards belong to the client and live in its own database, made on first use. The client's
earlier layouts become dashboards then: its own layout (or TIDE's default) as "Overview", the
client's default, and each user's own layout as "<user>'s dashboard". Text is stored as typed and
escaped when the page shows it.
"""
import json
import logging
import re
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from app.services import builtin_data, past_figures
from app.services.database import normalize_rule_states
from app.services.tenant_manager import tenant_context_for

from app.log import client_label

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Source:
    label: str
    icon: str
    metrics: Tuple[Tuple[str, str], ...]     # (key, card label), in the page's order
    filters: Tuple[str, ...] = ()            # the page's filters its cards follow
    page: str = ""                           # where a card goes; "" = its cards are not links


# The State filter, one choice per card badge; a saved "live" (before 6.1.4) reads as Unlinked + Linked.
RULE_STATES = (("unlinked", "Unlinked"), ("linked", "Linked"), ("offline", "SIEM offline"), ("deprecated", "Deprecated"))

SOURCES: Dict[str, Source] = {
    "rule_health": Source("Rule Health", "shield-check", (
        ("total", "Total rules"), ("enabled", "Enabled"), ("validated", "Validated"),
        ("quality", "Avg quality"), ("severity", "Severity"), ("last_synced", "Last synced"),
    ), ("space", "enabled", "state", "min_score", "max_score", "validated_from", "validated_to", "updated_from",
        "updated_to", "search"), "/rules"),
    "rule_monitoring": Source("Rule Monitoring", "triangle-alert", (
        ("rules", "Rules needing action"), ("errors", "Errors"), ("warnings", "Warnings"), ("info", "Info"),
        ("causes", "Things to fix"), ("resolved", "Resolved"), ("last_synced", "Last synced"),
    ), ("scope", "severity", "fixer", "issue", "rules", "search"), "/rule-monitoring"),
    "system": Source("System", "server", (
        ("covered", "Covered"), ("effective", "Effective"), ("techniques", "Techniques"), ("no_coverage", "No coverage"),
        ("known_gaps", "Known gaps"), ("unmapped", "Unmapped"), ("not_counted", "Not counted"),
        ("vulnerabilities", "Vulnerabilities"), ("hardening", "Hardening"),
    ), ("system_id",), "/systems"),
    "threat_landscape": Source("Threat Landscape", "target", (
        ("actors", "Tracked actors"), ("ttps", "Unique TTPs"), ("coverage", "Global coverage"),
        ("gaps", "Coverage gaps"), ("fully_covered", "Fully covered"), ("last_synced", "Last synced"),
    ), (), "/threats"),
    "baselines": Source("Baselines", "shield", (
        ("templates", "Templates"), ("techniques", "Techniques defined"), ("system_baselines", "System baselines"),
        ("rules_mapped", "Rules mapped"), ("uncovered", "Uncovered"), ("fully_covered", "Fully covered"),
        ("not_effective", "Not effective"),
    ), (), "/baselines"),
    "asset_inventory": Source("Asset Inventory", "server", (
        ("systems", "Systems"), ("devices", "Devices"), ("packages", "Packages"),
        ("cve_matches", "CVE matches"), ("affected_devices", "Affected devices"), ("baseline_assignments", "Baseline assignments"),
    ), (), "/systems"),
    "cve_overview": Source("CVE Overview", "shield-alert", (
        ("total", "Total CVEs"), ("matched", "CVEs matched"), ("affected_devices", "Affected devices"),
        ("ransomware", "Ransomware CVEs"), ("detected", "Detections in place"), ("ransom_undetected", "Ransomware undetected"),
    ), (), "/cve-overview"),
    "connected_services": Source("Connected Services", "settings", (
        ("siems", "SIEMs"), ("opencti", "OpenCTI"), ("gitlab", "GitLab"), ("logging", "Logging"),
    )),
    # Shown as "Built-in data" since 6.1.3; the key stays, so saved dashboards keep the section.
    "repositories": Source("Built-in data", "database", builtin_data.ITEMS),
}
# A Built-in data section saved before 6.1.3 (when it was Repositories, with Elastic) showing every
# card it had then also shows the ones added since. Its old label, which 6.1.2 saved as its name,
# gives way to the new one.
_REPOSITORIES_BEFORE_6_1_3 = ("mitre_enterprise", "mitre_mobile", "mitre_ics", "mitre_pre", "sigma")
# A System, Baselines or Rule Monitoring section saved showing every card it had before 6.4.0 also
# shows the cards added then: Effective coverage's (#79), and Rule Monitoring's Info (#77).
_BEFORE_6_4_0 = {
    "system": ("covered", "techniques", "no_coverage", "known_gaps", "unmapped", "not_counted"),
    "baselines": ("templates", "techniques", "system_baselines", "rules_mapped", "uncovered", "fully_covered"),
    "rule_monitoring": ("rules", "errors", "warnings", "causes", "resolved", "last_synced"),
}
# A System section saved showing every card it had before 7.0.0 also shows the two its Wazuh devices add
# (Vulnerabilities and Hardening), which show only while the system has such devices.
_BEFORE_7_0_0 = {
    "system": ("covered", "effective", "techniques", "no_coverage", "known_gaps", "unmapped", "not_counted"),
}
TEXT_CARDS = {"title": 120, "text": 2000}      # type -> most characters
NAME_LIMIT = 80                                # a section's or a dashboard's name
WIDTH_MIN, WIDTH_MAX = 2, 12                   # a card's width: any whole number of twelfths of the page
DEFAULT_WIDTH = {"text": 6, "list": 6}         # a Home list is half the page, as Home lays them out
# A card is as tall as what it shows unless it is given a height (``h``, dragged out in the editor): so
# many rows of ROW_REM, inside which it scrolls. Titles have none.
ROW_REM = 1.25
HEIGHT_MIN, HEIGHT_MAX = 4, 80
# The cards that are lists of things (Home's lists, and these sections), each of which an editor sets to
# Scroll inside its height (no ``fit``) or Fit it (``fit``: what fits, and how many more).
FIT_SOURCES = ("connected_services", "repositories")

# The dashboard every client has besides Overview: Home's lists, two to a row, as Home laid them out. It
# is what / shows to everyone who hasn't made another dashboard their own Home (``home_for``).
HOME_ID, HOME_NAME = "home", "Home"
MAX_CARDS = 60
SEARCH_LIMIT = 200

DEFAULT_NAME = "Overview"
DEFAULT_LAYOUT = [{"type": "section", "source": s, "w": 12, "name": "",
                   "metrics": [k for k, _ in SOURCES[s].metrics], "filters": {}}
                  for s in ("rule_health", "threat_landscape", "baselines", "connected_services",
                            "repositories", "asset_inventory", "cve_overview")]


def new_section(source: str) -> dict:
    """A section as Add puts it on a dashboard: every card, no filters, no comparison, and no name
    or icon of its own, so it is headed by its source's (a System section by the system's name)
    until given one."""
    return {"type": "section", "source": source, "w": 12, "name": "", "icon": "",
            "metrics": [k for k, _ in SOURCES[source].metrics], "filters": {}, "compare": ""}


def new_list(key: str) -> dict:
    """One of Home's lists (``home.TITLES``) as Add puts it on a dashboard: half the page wide."""
    return {"type": "list", "list": key, "w": DEFAULT_WIDTH["list"]}


@lru_cache(maxsize=1)
def available_icons() -> Tuple[str, ...]:
    """Every icon TIDE has (the names in macros/icons.html), sorted: what a section's icon may be."""
    path = Path(__file__).resolve().parent.parent / "templates" / "macros" / "icons.html"
    try:
        names = re.findall(r"^\s*'([a-z0-9-]+)':\s*'<", path.read_text(encoding="utf-8"), re.M)
    except OSError as exc:
        logger.warning("Dashboards: could not read the icon set: %s", exc)
        names = []
    return tuple(sorted(set(names)))


def _one_line(text, limit: int, what: str) -> str:
    if text is None:
        return ""
    if not isinstance(text, str):
        raise ValueError(f"{what} must be text.")
    text = " ".join(text.split())
    if len(text) > limit:
        raise ValueError(f"{what} can be at most {limit} characters.")
    return text


def _clean_filters(source: str, raw) -> dict:
    """Only the source's own filters, each in the form its page takes; empty ones are dropped."""
    raw = raw if isinstance(raw, dict) else {}
    allowed, out = SOURCES[source].filters, {}
    for key in allowed:
        value = raw.get(key)
        if value in (None, "", []):
            continue
        if key == "state":
            states = normalize_rule_states([value] if isinstance(value, str) else value if isinstance(value, list) else [])
            picked = [s for s, _ in RULE_STATES if s in states]
            if picked:
                out[key] = picked
        elif key == "enabled":
            if value in ("true", "false"):
                out[key] = value
        elif key in ("min_score", "max_score"):
            try:
                out[key] = max(0, min(100, int(value)))
            except (TypeError, ValueError):
                raise ValueError("A score must be a number from 0 to 100.")
        elif key in ("validated_from", "validated_to", "updated_from", "updated_to"):
            try:
                out[key] = date.fromisoformat(str(value)).isoformat()
            except ValueError:
                what = "A validation date" if key.startswith("validated") else "A last updated date"
                raise ValueError(f"{what} must be a date (YYYY-MM-DD).")
        elif key == "search":
            text = _one_line(value, SEARCH_LIMIT, "A search")
            if text:
                out[key] = text
        elif key in ("space", "system_id", "scope"):
            if not isinstance(value, str) or len(value) > 300:
                raise ValueError("A destination or system is not recognised.")
            out[key] = value
        elif key in ("severity", "fixer", "issue", "kind"):        # Rule Monitoring's choices
            from app.services import rule_issues
            allowed_values = {"severity": {s for s, _ in rule_issues.SEVERITIES}, "fixer": set(rule_issues.FIXERS),
                              "issue": set(rule_issues.KNOWN), "kind": {k for k, _ in rule_issues.KINDS}}[key]
            values = [value] if isinstance(value, str) else value if isinstance(value, list) else []
            if key == "fixer":                              # a role from before 6.3.2 as the one it is now
                values = rule_issues.fixer_values(values)
            picked = [v for v in values if v in allowed_values]
            if picked:
                out[key] = picked
        elif key == "rules":
            if value == "all":                              # "enabled" is the page's default
                out[key] = value
    return out


def clean(cards) -> List[dict]:
    """A layout as it may be stored. Cards of a type TIDE no longer has and empty titles and text
    blocks are dropped; a width is kept within the page's twelve columns, and a height (``h``, where a
    card has been given one) within its limits; a section keeps only its
    source's cards and filters, and a comparison only when its source has changes to show. A section saved before dashboards ({"type": "rule_health"})
    becomes the same section with every card. Raises ValueError when ``cards`` is not a layout
    or a text is too long."""
    if not isinstance(cards, list) or len(cards) > MAX_CARDS:
        raise ValueError(f"A dashboard is a list of at most {MAX_CARDS} cards.")
    out = []
    for card in cards:
        if not isinstance(card, dict):
            raise ValueError("Each card must be an object.")
        kind = card.get("type")
        if kind in SOURCES:                      # a section as layouts stored it before 6.1.2
            card = {**new_section(kind), "w": card.get("w")}
            kind = "section"
        try:
            w = int(card.get("w") or DEFAULT_WIDTH.get(kind, 12))
        except (TypeError, ValueError):
            w = 12
        w = max(WIDTH_MIN, min(WIDTH_MAX, w))
        try:
            h = int(card.get("h") or 0)
        except (TypeError, ValueError):
            h = 0
        tall = {"h": max(HEIGHT_MIN, min(HEIGHT_MAX, h))} if h > 0 else {}     # no "h": its own height
        fits = {"fit": True} if card.get("fit") is True else {}                 # no "fit": it scrolls inside its height
        if kind == "section":
            source = card.get("source")
            if source not in SOURCES:
                continue
            keys = [k for k, _ in SOURCES[source].metrics]
            chosen = card.get("metrics") if isinstance(card.get("metrics"), list) else keys
            name = _one_line(card.get("name"), NAME_LIMIT, "A section's name")
            for before in (_BEFORE_6_4_0, _BEFORE_7_0_0):
                if source in before and set(before[source]) <= set(chosen):
                    chosen = keys  # saved showing every card before a release added new ones: show them too
            if source == "repositories":
                if {"elastic", *_REPOSITORIES_BEFORE_6_1_3} <= set(chosen):
                    chosen = keys  # saved showing every card before 6.1.3 added three: show them too
                if name == "Repositories":
                    name = ""      # its 6.1.2 label, saved as its name: show the label it has now
            out.append({
                "type": "section", "source": source, "w": w,
                "name": name,
                "icon": card.get("icon") if card.get("icon") in available_icons() else "",
                "metrics": [k for k in keys if k in chosen] or keys,
                "filters": _clean_filters(source, card.get("filters")),
                "compare": card["compare"] if (source in past_figures.FIGURES or source in past_figures.FLOWS)
                           and isinstance(card.get("compare"), str)
                           and card["compare"] in dict(past_figures.COMPARE) else "",
                **tall,
                **(fits if source in FIT_SOURCES else {}),
            })
        elif kind in TEXT_CARDS:
            text = card.get("text")
            if not isinstance(text, str):
                raise ValueError("A title or text block's text must be a string.")
            text = text.replace("\r\n", "\n").strip()
            if kind == "title":
                text = " ".join(text.split())
            if len(text) > TEXT_CARDS[kind]:
                raise ValueError(f"A {'title' if kind == 'title' else 'text block'} can be at most "
                                 f"{TEXT_CARDS[kind]} characters.")
            if text:
                out.append({"type": kind, "w": w, "text": text, **(tall if kind == "text" else {})})
        elif kind == "list":
            from app.services import home
            try:
                shown = int(card.get("shown") or 0)
            except (TypeError, ValueError):
                shown = 0
            counts = {"shown": min(home.MOST, shown)} if shown > 0 and not fits else {}   # no "shown": home.SHOWN
            if card.get("list") in home.TITLES:
                out.append({"type": "list", "list": card["list"], "w": w, **tall, **fits, **counts})
    return out


def clean_name(name) -> str:
    name = _one_line(name, NAME_LIMIT, "A dashboard's name")
    if not name:
        raise ValueError("A dashboard needs a name.")
    return name


def link_for(card: dict) -> str:
    """Where a section's cards go: its page, with the section's filters applied. "" when its
    cards are not links (Connected Services, Repositories) or a system is not chosen yet."""
    source = SOURCES[card["source"]]
    filters = card.get("filters") or {}
    if card["source"] == "system":
        return f"/systems/{quote(filters['system_id'])}" if filters.get("system_id") else ""
    if not source.page:
        return ""
    shown = {k: v for k, v in filters.items() if k in source.filters}
    if card["source"] == "rule_health":
        shown.setdefault("enabled", "")     # Rule Health opens on enabled rules; a section with no Status counts all
    query = urlencode(shown, doseq=True)
    return f"{source.page}?{query}" if query else source.page


# ── storage ──────────────────────────────────────────────────────────────────────────────────

def _ensure_tables(conn) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dashboards (
            id VARCHAR PRIMARY KEY,
            name VARCHAR NOT NULL,
            layout_json VARCHAR NOT NULL,
            is_default BOOLEAN DEFAULT false,
            created_at TIMESTAMP DEFAULT now(),
            created_by VARCHAR,
            updated_at TIMESTAMP DEFAULT now(),
            updated_by VARCHAR
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dashboard_choices (
            user_id VARCHAR PRIMARY KEY,
            dashboard_id VARCHAR NOT NULL,
            updated_at TIMESTAMP DEFAULT now()
        )
    """)
    # The dashboard a user has made their Home on this client (``set_home``): shown at / in place of
    # the client's Home dashboard. Theirs alone; nobody else's Home changes.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dashboard_homes (
            user_id VARCHAR PRIMARY KEY,
            dashboard_id VARCHAR NOT NULL,
            updated_at TIMESTAMP DEFAULT now()
        )
    """)
    # What TIDE has given this client once and won't give again: the Home dashboard ("home").
    conn.execute("CREATE TABLE IF NOT EXISTS dashboard_marks (name VARCHAR PRIMARY KEY, made_at TIMESTAMP DEFAULT now())")


def _usernames(db, user_ids: List[str]) -> Dict[str, str]:
    if not user_ids:
        return {}
    marks = ", ".join("?" for _ in user_ids)
    try:
        with db.get_shared_connection() as conn:
            rows = conn.execute(f"SELECT id, username FROM users WHERE id IN ({marks})", user_ids).fetchall()
        return {str(r[0]): r[1] for r in rows}
    except Exception as exc:
        logger.warning("Dashboards: could not read usernames for earlier layouts: %s", exc)
        return {}


def _seed(db, conn, client_id: str) -> None:
    """A client's first dashboards, from the layouts it had before dashboards (once: only while it
    has none). Fixed ids, so two requests doing this at once insert each one only once."""
    if conn.execute("SELECT count(*) FROM dashboards").fetchone()[0]:
        return
    layouts = {}
    has_old = conn.execute("SELECT count(*) FROM information_schema.tables "
                           "WHERE table_name = 'dashboard_layouts'").fetchone()[0]
    if has_old:
        for owner, raw in conn.execute("SELECT owner, layout_json FROM dashboard_layouts").fetchall():
            try:
                layouts[owner] = clean(json.loads(raw))
            except (ValueError, TypeError) as exc:
                logger.warning("Dashboards: client %s layout %s unreadable, not carried over: %s", client_label(client_id), owner, exc)
    rows = [("overview", DEFAULT_NAME, layouts.get("client", DEFAULT_LAYOUT), True)]
    users = sorted(o.split(":", 1)[1] for o in layouts if o.startswith("user:"))
    names = _usernames(db, users)
    for uid in users:
        rows.append((f"user-{uid}", f"{names.get(uid, 'A user')}'s dashboard", layouts[f"user:{uid}"], False))
    for did, name, cards, is_default in rows:
        conn.execute("INSERT INTO dashboards (id, name, layout_json, is_default, created_by, updated_by) "
                     "VALUES (?, ?, ?, ?, 'TIDE', 'TIDE') ON CONFLICT (id) DO NOTHING",
                     [did, name, json.dumps(cards), is_default])
    logger.info("Dashboards: client %s set up with %d dashboard(s) from its earlier layouts", client_label(client_id), len(rows))


def home_layout() -> List[dict]:
    """The Home dashboard as TIDE makes it: each of Home's lists, two to a row."""
    from app.services import home
    return [new_list(key) for key in home.TITLES]


def _seed_home(conn, client_id: str) -> None:
    """The client's Home dashboard, given once (``dashboard_marks``): to a new client with its Overview,
    and to one that had dashboards before there was a Home dashboard. Fixed id, as ``_seed``'s."""
    if conn.execute("SELECT 1 FROM dashboard_marks WHERE name = ?", [HOME_ID]).fetchone():
        return
    conn.execute("INSERT INTO dashboards (id, name, layout_json, is_default, created_by, updated_by) "
                 "VALUES (?, ?, ?, false, 'TIDE', 'TIDE') ON CONFLICT (id) DO NOTHING",
                 [HOME_ID, HOME_NAME, json.dumps(home_layout())])
    conn.execute("INSERT INTO dashboard_marks (name) VALUES (?) ON CONFLICT (name) DO NOTHING", [HOME_ID])
    logger.info("Dashboards: client %s given its Home dashboard", client_label(client_id))


@contextmanager
def _conn(db, client_id: str):
    """The client's database, with the dashboard tables ready."""
    with tenant_context_for(client_id), db.get_connection() as conn:
        _ensure_tables(conn)
        _seed(db, conn, client_id)
        _seed_home(conn, client_id)
        yield conn


def _row(r) -> dict:
    try:
        cards = clean(json.loads(r[2]))
    except (ValueError, TypeError) as exc:
        logger.warning("Dashboard %s is unreadable, shown empty: %s", r[0], exc)
        cards = []
    return {"id": r[0], "name": r[1], "cards": cards, "is_default": bool(r[3])}


_COLS = "id, name, layout_json, is_default"


def list_dashboards(db, client_id: str) -> List[dict]:
    """The client's dashboards, the default first, then by name (without their cards)."""
    with _conn(db, client_id) as conn:
        rows = conn.execute("SELECT id, name, is_default FROM dashboards "
                            "ORDER BY is_default DESC, lower(name), id").fetchall()
    return [{"id": r[0], "name": r[1], "is_default": bool(r[2])} for r in rows]


def get(db, client_id: str, dashboard_id: str) -> Optional[dict]:
    with _conn(db, client_id) as conn:
        r = conn.execute(f"SELECT {_COLS} FROM dashboards WHERE id = ?", [dashboard_id]).fetchone()
    return _row(r) if r else None


def resolve(db, client_id: str, user_id, dashboard_id: Optional[str] = None) -> Optional[dict]:
    """The dashboard to show: the one asked for, else the one this user last opened, else the
    client's default. None only when the one asked for doesn't exist."""
    with _conn(db, client_id) as conn:
        if dashboard_id:
            r = conn.execute(f"SELECT {_COLS} FROM dashboards WHERE id = ?", [dashboard_id]).fetchone()
            return _row(r) if r else None
        r = conn.execute(f"SELECT {_COLS} FROM dashboards d JOIN dashboard_choices c ON c.dashboard_id = d.id "
                         "WHERE c.user_id = ?", [str(user_id)]).fetchone() if user_id else None
        r = r or conn.execute(f"SELECT {_COLS} FROM dashboards ORDER BY is_default DESC, lower(name), id LIMIT 1").fetchone()
    return _row(r) if r else None


def remember(db, client_id: str, user_id, dashboard_id: str) -> None:
    """The dashboard ``user_id`` opened last, shown to them next time they open the Dashboard."""
    if not user_id:
        return
    with _conn(db, client_id) as conn:
        conn.execute("INSERT INTO dashboard_choices (user_id, dashboard_id, updated_at) VALUES (?, ?, now()) "
                     "ON CONFLICT (user_id) DO UPDATE SET dashboard_id = excluded.dashboard_id, updated_at = now()",
                     [str(user_id), dashboard_id])


def home_of(db, client_id: str, user_id) -> Optional[dict]:
    """The dashboard ``user_id`` has made their own Home on this client, or None: none chosen, or it
    has since been deleted."""
    if not user_id:
        return None
    with _conn(db, client_id) as conn:
        r = conn.execute(f"SELECT {_COLS} FROM dashboards d JOIN dashboard_homes h ON h.dashboard_id = d.id "
                         "WHERE h.user_id = ?", [str(user_id)]).fetchone()
    return _row(r) if r else None


def home_for(db, client_id: str, user_id) -> Tuple[Optional[dict], bool]:
    """What / shows this user on the client, and whether it is their own choice: the dashboard they
    made their Home, else the client's Home dashboard (``HOME_ID``). (None, False) if neither exists."""
    own = home_of(db, client_id, user_id)
    return (own, True) if own else (get(db, client_id, HOME_ID), False)


def home_id(db, client_id: str, user_id) -> Tuple[str, bool]:
    """The id of the dashboard that is this user's Home on the client ("" if none), and whether it is
    their own choice rather than the client's Home dashboard."""
    with _conn(db, client_id) as conn:
        r = conn.execute("SELECT h.dashboard_id FROM dashboard_homes h JOIN dashboards d ON d.id = h.dashboard_id "
                         "WHERE h.user_id = ?", [str(user_id)]).fetchone() if user_id else None
        if r:
            return r[0], True
        return (HOME_ID if conn.execute("SELECT 1 FROM dashboards WHERE id = ?", [HOME_ID]).fetchone() else ""), False


def set_home(db, client_id: str, user_id, dashboard_id: str) -> bool:
    """Make ``dashboard_id`` this user's own Home on the client; ``""`` gives them the client's Home
    dashboard back. False when the dashboard doesn't exist."""
    if not user_id:
        return False
    with _conn(db, client_id) as conn:
        if not dashboard_id:
            conn.execute("DELETE FROM dashboard_homes WHERE user_id = ?", [str(user_id)])
            return True
        if not conn.execute("SELECT 1 FROM dashboards WHERE id = ?", [dashboard_id]).fetchone():
            return False
        conn.execute("INSERT INTO dashboard_homes (user_id, dashboard_id, updated_at) VALUES (?, ?, now()) "
                     "ON CONFLICT (user_id) DO UPDATE SET dashboard_id = excluded.dashboard_id, updated_at = now()",
                     [str(user_id), dashboard_id])
    return True


def create(db, client_id: str, name: str, cards: List[dict], actor: str) -> str:
    did = uuid.uuid4().hex[:12]
    with _conn(db, client_id) as conn:
        conn.execute("INSERT INTO dashboards (id, name, layout_json, is_default, created_by, updated_by) "
                     "VALUES (?, ?, ?, false, ?, ?)", [did, clean_name(name), json.dumps(clean(cards)), actor, actor])
    return did


def save(db, client_id: str, dashboard_id: str, name: str, cards: List[dict], actor: str) -> bool:
    with _conn(db, client_id) as conn:
        found = conn.execute("SELECT 1 FROM dashboards WHERE id = ?", [dashboard_id]).fetchone()
        if found:
            conn.execute("UPDATE dashboards SET name = ?, layout_json = ?, updated_at = now(), updated_by = ? WHERE id = ?",
                         [clean_name(name), json.dumps(clean(cards)), actor, dashboard_id])
    return bool(found)


def set_default(db, client_id: str, dashboard_id: str) -> bool:
    with _conn(db, client_id) as conn:
        if not conn.execute("SELECT 1 FROM dashboards WHERE id = ?", [dashboard_id]).fetchone():
            return False
        conn.execute("UPDATE dashboards SET is_default = (id = ?)", [dashboard_id])
    return True


def delete(db, client_id: str, dashboard_id: str) -> str:
    """'deleted', 'default' (the default can't be deleted), 'home' (nor can the client's Home dashboard:
    it is what Home shows) or 'missing'."""
    with _conn(db, client_id) as conn:
        r = conn.execute("SELECT is_default FROM dashboards WHERE id = ?", [dashboard_id]).fetchone()
        if not r:
            return "missing"
        if r[0]:
            return "default"
        if dashboard_id == HOME_ID:
            return "home"
        conn.execute("DELETE FROM dashboard_choices WHERE dashboard_id = ?", [dashboard_id])
        conn.execute("DELETE FROM dashboard_homes WHERE dashboard_id = ?", [dashboard_id])   # their Home is TIDE's again
        conn.execute("DELETE FROM dashboards WHERE id = ?", [dashboard_id])
    return "deleted"
