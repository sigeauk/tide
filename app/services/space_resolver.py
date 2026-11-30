"""Centralised Kibana space resolution for TIDE (4.1.7 Phase B).

Both the Elastic sync orchestrator (``app.services.sync.run_elastic_sync``)
and the Management API (``app.api.management._list_kibana_spaces``) need to
answer the same question — *what spaces does this SIEM legitimately have?* —
but were doing it through different code paths with subtly different
fallbacks. The result was a class of bug where a freshly-added standalone
SIEM showed 10+ spaces in Test Connection but an empty dropdown on the
link-to-tenant form, because nothing in the sync path was populating the
persistent ``siem_kibana_spaces`` cache (Migration 41) that the dropdown
falls back to.

This module is the single source of truth for the resolution ladder:

    1. ``client_siem_map`` (operator-declared, authoritative for sync attribution)
    2. ``siem_kibana_spaces`` persistent cache (last successful Test Connection)
    3. Live ``GET /api/spaces/space`` against Kibana (and persist on success)

Side-effect free except for ``save_siem_spaces`` on a successful live call,
which is the whole point — the next caller (UI dropdown, sync, diagnostics)
gets to see what we just discovered without a dedicated refresh click.
"""

from __future__ import annotations

import logging
import re
from typing import Dict, Optional, Tuple, Set

import requests as _requests
import urllib3 as _urllib3

from app.services.tls import siem_verify

_urllib3.disable_warnings(_urllib3.exceptions.InsecureRequestWarning)

from app.log import siem_label

logger = logging.getLogger(__name__)


# Reason codes returned alongside the resolved spaces. Stable strings so log
# greps and the diag_sync verdict block can branch on them without parsing
# free-form English.
REASON_CLIENT_MAP = "client_map"           # spaces came from client_siem_map
REASON_PERSISTED = "persisted_cache"       # spaces came from siem_kibana_spaces
REASON_LIVE = "live_discovery"             # spaces fetched live from Kibana
REASON_NO_CREDS = "no_credentials"         # SIEM record missing url or token
REASON_LIVE_FAILED = "live_failed"         # Kibana returned non-200 / network error
REASON_NO_SPACES = "no_spaces_found"       # Kibana returned an empty space list


def _live_lookup(kibana_url: str, api_token: str,
                 timeout: float = 10.0) -> Optional[Set[str]]:
    """Issue a single ``GET /api/spaces/space`` and return the set of space
    ids, or ``None`` if Kibana refused / was unreachable. Caller decides
    whether to fall back further.
    """
    data = _spaces_json(kibana_url, api_token, timeout)
    if data is None:
        return None
    return {
        s.get("id") for s in data
        if isinstance(s, dict) and s.get("id")
    }


_HEX = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")


def _hex6(value) -> Optional[str]:
    """A colour as Kibana keeps it (``#abc`` or ``#aabbcc``) as ``#aabbcc``, the one form a colour
    box takes; ``None`` for anything else."""
    if not isinstance(value, str) or not _HEX.match(value.strip()):
        return None
    h = value.strip().lower()
    return "#" + "".join(c * 2 for c in h[1:]) if len(h) == 4 else h


# A space without a colour of its own is drawn by Kibana in one it picks from the space's name: the
# first character (a blank name counts as "a") picks one of ten from Elastic's chart palette, which
# is its theme's (the spaces plugin's getSpaceColor). Kibana 8's is read from 8.19.11 itself;
# Kibana 9's (its Borealis theme) from Elastic's own source.
_KIBANA_8_PALETTE = ("#54b399", "#6092c0", "#d36086", "#9170b8", "#ca8eae",
                     "#d6bf57", "#b9a888", "#da8b45", "#aa6556", "#e7664c")
_KIBANA_9_PALETTE = ("#00bda0", "#93f0d9", "#61a2ff", "#bfdbff", "#ee72a6",
                     "#ffc7db", "#f6726a", "#ffc9c2", "#eaae01", "#fcd883")


def kibana_drawn_color(name: Optional[str], version: Optional[str] = None) -> str:
    """The colour Kibana draws a space named ``name`` in when it has no colour of its own, on that
    Kibana ``version`` ("9.1.0"; Kibana 8's when it isn't known)."""
    try:
        major = int(str(version or "").split(".")[0])
    except ValueError:
        major = 8
    palette = _KIBANA_9_PALETTE if major >= 9 else _KIBANA_8_PALETTE
    return palette[(ord(name[0]) if name else 97) % len(palette)]


def kibana_space_colors(db, siem_id: str, *, kibana_url: Optional[str] = None,
                        api_token: Optional[str] = None, version: Optional[str] = None) -> Optional[Dict[str, str]]:
    """The colour each space on this SIEM has in Kibana (#132): space id -> ``#rrggbb``, its own or,
    without one, the one Kibana draws it in (``kibana_drawn_color``, for ``version``, asked of
    Kibana when not given and needed). ``None`` when TIDE couldn't ask: a Wazuh manager, no
    address or key, or Kibana didn't answer. One ``GET /api/spaces/space`` on that SIEM's own
    Kibana, so a space is only ever matched on its own SIEM (CLAUDE.md §6)."""
    if kibana_url is None or api_token is None:
        try:
            row = db.get_siem_inventory_item(siem_id) or {}
        except Exception as exc:  # noqa: BLE001
            logger.warning("space_resolver(%s): inventory lookup failed: %r", siem_label(siem_id), exc)
            return None
        if row.get("siem_type") == "wazuh":
            return None
        kibana_url = kibana_url or row.get("kibana_url")
        api_token = api_token or row.get("api_token_enc")
    data = _spaces_json(kibana_url, api_token)
    if data is None:
        return None
    spaces = [s for s in data if isinstance(s, dict) and s.get("id")]
    if version is None and any(not _hex6(s.get("color")) for s in spaces):
        from app import elastic_helper
        version = elastic_helper.kibana_version(kibana_url, api_token)
    return {s["id"]: _hex6(s.get("color")) or kibana_drawn_color(s.get("name"), version) for s in spaces}


def refresh_kibana_colors(db, client_id: str, siem_id: str, *, kibana_url: Optional[str] = None,
                          api_token: Optional[str] = None, version: Optional[str] = None) -> int:
    """A sync's step (#132): this client's destinations on this SIEM that take their colour from
    Kibana get their spaces' colours again (``version``: the Kibana version the sync just read).
    Asks Kibana only when one of them does; Kibana not answering leaves the colours as they are.
    Returns how many changed."""
    if not any(d.get("id") == siem_id and d.get("color_from_kibana") for d in db.get_client_siems(client_id) or []):
        return 0
    colors = kibana_space_colors(db, siem_id, kibana_url=kibana_url, api_token=api_token, version=version)
    return db.set_kibana_colors(client_id, siem_id, colors) if colors is not None else 0


def _spaces_json(kibana_url: str, api_token: str, timeout: float = 10.0) -> Optional[list]:
    """``GET /api/spaces/space`` on one Kibana: its spaces as it gives them, or ``None`` if it
    refused or couldn't be reached."""
    url = (kibana_url or "").rstrip("/")
    if not url or not api_token:
        return None
    try:
        r = _requests.get(
            f"{url}/api/spaces/space",
            headers={
                "kbn-xsrf": "true",
                "Authorization": f"ApiKey {api_token}",
                "Content-Type": "application/json",
            },
            verify=siem_verify(url),
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001 — network/SSL/anything
        logger.warning(
            "space_resolver: live lookup raised %s: %s", type(exc).__name__, exc
        )
        return None
    if r.status_code != 200:
        logger.warning(
            "space_resolver: GET /api/spaces/space returned HTTP %s (body=%r)",
            r.status_code, r.text[:200],
        )
        return None
    try:
        data = r.json()
    except Exception as exc:  # noqa: BLE001
        logger.warning("space_resolver: response was not JSON: %s", exc)
        return None
    return data if isinstance(data, list) else None


def resolve_spaces(
    db,
    siem_id: str,
    *,
    kibana_url: Optional[str] = None,
    api_token: Optional[str] = None,
    allow_live: bool = True,
) -> Tuple[Set[str], str]:
    """Resolve the set of Kibana spaces for a SIEM via the legacy ladder.

    Backward-compat wrapper retained for existing call sites that still need
    the old semantics (client mapping first, then discoverable spaces).

    On a successful live discovery, the result is persisted via
    ``db.save_siem_spaces`` so the next reader (UI dropdown, sync, diag_sync)
    sees the discovery without a separate refresh.
    """
    # ── 1. client_siem_map (operator-declared) ─────────────────────────────
    try:
        mapped = set(db.get_siem_spaces(siem_id) or [])
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "space_resolver(%s): get_siem_spaces failed: %r", siem_label(siem_id), exc
        )
        mapped = set()
    if mapped:
        return mapped, REASON_CLIENT_MAP

    return resolve_discoverable_spaces(
        db,
        siem_id,
        kibana_url=kibana_url,
        api_token=api_token,
        allow_live=allow_live,
    )


def resolve_discoverable_spaces(
    db,
    siem_id: str,
    *,
    kibana_url: Optional[str] = None,
    api_token: Optional[str] = None,
    allow_live: bool = True,
) -> Tuple[Set[str], str]:
    """Resolve spaces this SIEM can actually serve (cache/live), excluding
    client_siem_map.

    Use this for operator validation ("does this space exist on the SIEM?")
    and picker population. It intentionally does *not* treat current
    client mappings as authoritative capability discovery, because mappings
    are usually incomplete while onboarding new tenants.
    """

    # ── 1. siem_kibana_spaces persistent cache (Migration 41) ──────────────
    try:
        persisted = set(db.get_siem_spaces_cached(siem_id) or [])
    except Exception as exc:  # noqa: BLE001
        logger.debug(
            "space_resolver(%s): get_siem_spaces_cached failed: %r",
            siem_label(siem_id), exc,
        )
        persisted = set()

    # ── 2. Live Kibana discovery (and persist) ─────────────────────────────
    if allow_live:
        # Pull credentials from the SIEM record if the caller didn't provide
        # them. Sync supplies these directly to avoid a second DB hit.
        if kibana_url is None or api_token is None:
            try:
                row = db.get_siem_inventory_item(siem_id) or {}
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "space_resolver(%s): inventory lookup failed: %r",
                    siem_label(siem_id), exc,
                )
                row = {}
            if row.get("siem_type") == "wazuh":
                # A Wazuh destination's space is an agent group on the manager, or * for all agents.
                from app.services import wazuh
                groups = wazuh.agent_groups(row)
                return _settle(db, siem_id, set(groups) if groups is not None else None, persisted,
                               has_creds=bool(wazuh.settings(row)["manager_url"]))
            kibana_url = kibana_url or row.get("kibana_url")
            api_token = api_token or row.get("api_token_enc")

        if not kibana_url or not api_token:
            return _settle(db, siem_id, None, persisted, has_creds=False)
        return _settle(db, siem_id, _live_lookup(kibana_url, api_token), persisted)

    if persisted:
        return persisted, REASON_PERSISTED
    return set(), REASON_NO_CREDS


def _settle(db, siem_id: str, live: Optional[Set[str]], persisted: Set[str],
            has_creds: bool = True) -> Tuple[Set[str], str]:
    """A live lookup's answer (None: it failed or couldn't run), saved when it found spaces. Without
    one, the persisted list stands in."""
    if live is None:
        if persisted:
            return persisted, REASON_PERSISTED
        return set(), (REASON_LIVE_FAILED if has_creds else REASON_NO_CREDS)
    if not live:
        return set(), REASON_NO_SPACES
    # Best-effort persist so the next caller benefits.
    try:
        db.save_siem_spaces(siem_id, sorted(live))
    except Exception as exc:  # noqa: BLE001
        logger.debug(
            "space_resolver(%s): save_siem_spaces failed: %r",
            siem_label(siem_id), exc,
        )
    return live, REASON_LIVE


def resolve_mapped_spaces(db, siem_id: str) -> Tuple[Set[str], str]:
    """Return spaces declared in client_siem_map for this SIEM.

    This is for attribution logic where operator mapping is the source of
    truth; do not use it for capability validation.
    """
    try:
        mapped = set(db.get_siem_spaces(siem_id) or [])
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "space_resolver(%s): get_siem_spaces failed: %r", siem_label(siem_id), exc
        )
        mapped = set()
    if mapped:
        return mapped, REASON_CLIENT_MAP
    return set(), REASON_NO_SPACES
