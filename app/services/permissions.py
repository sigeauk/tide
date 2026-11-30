"""What each role may open and change on a client: Role Templates, by permission group.

A client's Role Templates (``role_access``) give each role one access per group: ``none``, ``read``
or ``write`` (read and write). ENGINEER, ANALYST and SIM_ADMIN are set there. ADMIN and SUPPORT are
set by TIDE: ADMIN has full access to every group, SUPPORT none (it opens Diagnostics for its
client, as super admins do everywhere). A new client starts from the defaults (``role_access_defaults``),
which super admins change in Settings → Management → Tenants & users → Role defaults.

The pages and API paths each group guards are in AuthMiddleware's maps (app/main.py); a check in a
template or route names the group (``user.can_write("rules")``).
"""
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

NONE, READ, WRITE = "none", "read", "write"
ACCESS = (NONE, READ, WRITE)
ACCESS_LABELS = {NONE: "None", READ: "Read", WRITE: "Read & write"}


class Group(NamedTuple):
    key: str
    name: str
    covers: str                  # the pages it opens, as the Role Templates grid says it
    write: str                   # what Read & write adds ("" when there is nothing to change: None or Read only)
    pages: Tuple[str, ...]       # the page resources it replaced in 7.1.5 (migration 118, older exports)

    @property
    def writes(self) -> bool:
        return bool(self.write)


GROUPS: Tuple[Group, ...] = (
    Group("overview", "Overview", "Home, Dashboard", "edit the client's dashboards",
          ("page:home", "page:dashboard")),
    Group("coverage", "Systems & coverage", "Systems, Baselines, Detection Backlog, CVE Overview",
          "change systems and baselines, and map rules to their techniques",
          ("page:systems", "page:baselines", "page:detection_backlog", "page:cve_overview")),
    Group("rules", "Detection rules", "Rule Health, Rule Monitoring, the rule window",
          "change rules in TIDE and the SIEM; move, duplicate and merge them",
          ("page:rules", "page:promotion")),
    Group("tuning", "Rule Tuning", "Rule Tuning",
          "record outcomes, mark rules tuned, raise GitLab issues and mute Rule Monitoring's findings",
          ("page:rule_tuning",)),
    Group("libraries", "Libraries & hunting", "Sigma Rules, Elastic Rules, Hunting",
          "deploy rules and save hunts",
          ("page:sigma", "page:elastic", "page:hunting")),
    Group("threats", "Threats & MITRE", "Threat Landscape, Heatmap, MITRE ATT&CK",
          "sync threat actors",
          ("page:threats", "page:heatmap", "page:mitre", "page:mitre_tactic", "page:mitre_technique",
           "page:mitre_groups", "page:mitre_software", "page:mitre_campaigns", "page:mitre_mitigations")),
    Group("simulations", "Simulations", "Simulations", "start, run and end them",
          ("page:simulations",)),
    Group("docs", "Documentation", "Documentation, Changelog", "", ("page:documentation",)),
)
GROUP_BY_KEY: Dict[str, Group] = {g.key: g for g in GROUPS}

# The roles each client's Role Templates set, in the grid's order, and those TIDE sets.
EDITABLE_ROLES = ("ENGINEER", "ANALYST", "SIM_ADMIN")
GRID_ROLES = ("ADMIN", "ENGINEER", "ANALYST", "SIM_ADMIN", "SUPPORT")
LOCKED = {
    "ADMIN": "Full access on this client, whatever its Role Templates say.",
    "SUPPORT": "Diagnostics for this client only. Super admins grant it.",
}

# What TIDE sets, shown under the groups so the grid shows everything a role can do.
FIXED_ROWS = (
    ("Management & client settings", "Settings → Management and the client's page", {"ADMIN": "Full access"}),
    ("Diagnostics", "Settings → Diagnostics, for this client", {"SUPPORT": "Read & write"}),
)

# A new install's defaults for new clients (decided 2026-11-26, #133): ENGINEER writes rules, libraries,
# Move and baselines; ANALYST reads and tunes; SIM_ADMIN reads and runs simulations.
DEFAULTS: Dict[str, Dict[str, str]] = {
    "ENGINEER": {"overview": WRITE, "coverage": WRITE, "rules": WRITE, "tuning": WRITE, "libraries": WRITE,
                 "threats": WRITE, "simulations": NONE, "docs": READ},
    "ANALYST": {"overview": READ, "coverage": READ, "rules": READ, "tuning": WRITE, "libraries": READ,
                "threats": READ, "simulations": NONE, "docs": READ},
    "SIM_ADMIN": {"overview": READ, "coverage": READ, "rules": READ, "tuning": READ, "libraries": READ,
                  "threats": READ, "simulations": WRITE, "docs": READ},
}

_RANK = {NONE: 0, READ: 1, WRITE: 2}
_GROUP_OF_PAGE = {page: g.key for g in GROUPS for page in g.pages}


def role_label(name: str) -> str:
    """A role's name as the grid and Users show it ("SIM_ADMIN" -> "SIM ADMIN")."""
    return name.replace("_", " ")


def level(can_read: bool, can_write: bool) -> str:
    """A pair of Read / Write boxes as one access. Write without Read opened nothing, so it is none."""
    return WRITE if can_read and can_write else READ if can_read else NONE


def flags(access: str) -> Dict[str, bool]:
    return {"can_read": access in (READ, WRITE), "can_write": access == WRITE}


def clean(group: str, access: str) -> Optional[str]:
    """``access`` for ``group`` if it may have it (a group with nothing to change has no Write), else None."""
    g = GROUP_BY_KEY.get(group)
    if not g or access not in ACCESS or (access == WRITE and not g.writes):
        return None
    return access


def strongest(accesses: Iterable[str]) -> str:
    """What several roles held together give: the most any of them has."""
    return max(accesses, key=_RANK.get, default=NONE)


def from_pages(rows: Iterable[Tuple[str, bool, bool]]) -> Dict[str, Tuple[str, bool, str]]:
    """One role's per-page rows on one client (resource, can_read, can_write), from before 7.1.5, as
    {group: (access, differed, pages)}: each group the lowest access its pages had. A page with no row
    is left out (a gap in what older releases seeded, not a choice); a group with none isn't returned.
    ``differed``: its pages didn't all have the same access; ``pages`` says what each had."""
    seen: Dict[str, List[Tuple[str, str]]] = {}
    for resource, can_read, can_write in rows:
        key = _GROUP_OF_PAGE.get(resource)
        if key:
            seen.setdefault(key, []).append((resource, level(bool(can_read), bool(can_write))))
    out = {}
    for key, pages in seen.items():
        accesses = {a for _, a in pages}
        lowest = min(accesses, key=_RANK.get)
        if not GROUP_BY_KEY[key].writes and lowest == WRITE:
            lowest = READ
        out[key] = (lowest, len(accesses) > 1,
                    ", ".join(f"{p.split(':', 1)[1].replace('_', ' ')}: {ACCESS_LABELS[a]}" for p, a in sorted(pages)))
    return out
