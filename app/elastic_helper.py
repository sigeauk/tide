import requests
import os
import pandas as pd
import urllib3
import re
import json
import time as _time
import threading as _threading
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Tuple, Optional, Dict, Any, List
from dotenv import load_dotenv
try:
    # Works when caller put /app/app on sys.path (legacy sync entrypoint
    # in app/services/sync.py does this before `import elastic_helper`).
    from log import log_debug, log_error, log_info, rule_label
except ModuleNotFoundError:
    # Works when caller imported via the package path
    # (`from app.elastic_helper import ...`) — e.g. test_rule, promotion,
    # management. Without this fallback, a uvicorn hot-reload that
    # re-executes this module before sync.py has run leaves test_rule
    # raising `ModuleNotFoundError: No module named 'log'` → HTTP 500.
    from app.log import log_debug, log_error, log_info, rule_label

from app.services import errors
from app.services.tls import Session as TlsSession, describe_error as describe_tls_error, siem_verify
from app.models.rules import RULE_TYPES, rule_type_name
from app.scoring import FOUND, MISSING, NOT_NEEDED

import logging

_logger = logging.getLogger(__name__)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv()

# --- Module-level sync diagnostics ---
# Populated by ``fetch_detection_rules`` on every call. Keyed by an opaque
# token returned alongside the DataFrame via the ``last_sync_diagnostics``
# dict (keyed by ``id(returned_dataframe)`` since DataFrames are not
# hashable). The sync orchestrator reads this to decide whether the
# subtractive-delete pass is safe for each (siem_id, space) pair.
#
# Shape: ``{ <call_token>: { <space>: {"total": int, "fetched": int (rows, page repeats too),
#                                       "returned": int (distinct rules),
#                                       "complete": bool,
#                                       "rule_ids": set[str],
#                                       "duplicates": [{"rule_id", "rules": [...]}]} } }``
last_sync_diagnostics: dict = {}
_diag_lock = _threading.Lock()


# --- TEST CONNECTION ---

# Connecting to Kibana is quick or it isn't happening; answering can take a while on a busy
# Kibana with a large space (listing detection rules also reads their execution summaries), so
# the two are timed separately. Sync allows 60s per page; its reachability check and Test
# Connection allow READ_TIMEOUT for a one-rule answer.
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 30


class KibanaError(errors.FailureError, RuntimeError):
    """Kibana refused a request, with its error code (S401, S403, …): a RuntimeError, as its callers expect."""


def _request_failure(exc: Exception, read_timeout) -> errors.Failure:
    """Why a request to Kibana raised, with its code: S503 when the host isn't there (refused, timed
    out, a name that doesn't resolve), S504 when it is but is slow, S495 for its certificate."""
    return errors.connection_failure("S", "Kibana", exc, read_timeout)


def ping_detection_space(kibana_url: str, api_key: str, space: str,
                         connect_timeout: int = 5, read_timeout: int = READ_TIMEOUT):
    """Can this space's detection rules be read right now? Returns ``(ok, reason)``, the reason an
    errors.Failure (its code in ``reason.code``).

    Asks for one rule from the same endpoint sync reads, so a wrong API key, a missing space and
    an unreachable host all fail here, before the pull, with a reason a person can act on. A
    slow answer is not an unreachable host: only a failed connection is."""
    url = f"{kibana_url.rstrip('/')}/s/{space}/api/detection_engine/rules/_find?per_page=1&page=1"
    headers = {"kbn-xsrf": "true", "Authorization": f"ApiKey {api_key}"}
    try:
        resp = requests.get(url, headers=headers, verify=siem_verify(url), timeout=(connect_timeout, read_timeout))
    except Exception as exc:
        return False, _request_failure(exc, read_timeout)
    if resp.status_code == 200:
        return True, ""
    reasons = {401: "Authentication failed", 403: "Access denied", 404: f"Space '{space}' not found"}
    return False, errors.Failure(errors.answer_code("S", resp.status_code),
                                 reasons.get(resp.status_code, f"Kibana answered HTTP {resp.status_code}"))


def test_elastic_connection_full(
    kibana_url: str,
    api_key: str,
    timeout: int = CONNECT_TIMEOUT,
    read_timeout: int = READ_TIMEOUT,
    linked_spaces=None,
    verify=None,
):
    """Three-tier connectivity / privilege test against a single Kibana.

    ``verify`` overrides the SIEM's saved TLS setting (the form tests what is ticked, unsaved).
    Each check is independent and recorded so the operator sees exactly
    which capability is missing rather than a single pass/fail. Returns::

        {
            "ok": bool,                          # all three checks passed
            "spaces": [...],                     # populated by check 2 on success
            "checks": [
                {
                    "name": "kibana_status" | "spaces" | "detection_rules",
                    "endpoint": "/api/...",
                    "ok": bool,
                    "status_code": int | None,    # None on network error
                    "detail": str,                # short human message
                    "body_excerpt": str | None,   # first 200 chars of response on fail
                    "elapsed_ms": int,            # how long the check took
                },
                ...
            ],
        }

    ``timeout`` is for connecting, ``read_timeout`` for Kibana to answer. The detection-rules
    check reads the spaces TIDE syncs (``linked_spaces``) first, then others up to five in all,
    in parallel, each with its own time; only the linked spaces decide the result when known.
    No retries, no fallbacks — each read is one HTTP request so the result panel reflects what
    the next sync request would see. Token and URL are NOT logged anywhere.
    """
    base = (kibana_url or "").rstrip("/")
    headers = {
        "kbn-xsrf": "true",
        "Authorization": f"ApiKey {api_key or ''}",
        "Content-Type": "application/json",
    }
    result: dict = {"ok": False, "spaces": [], "checks": []}

    def _record(name, endpoint, ok, status_code, detail, body_excerpt=None, elapsed_ms=None):
        result["checks"].append({
            "name": name,
            "endpoint": endpoint,
            "ok": bool(ok),
            "status_code": status_code,
            "detail": str(detail),
            "code": getattr(detail, "code", None) and str(detail.code),   # a failure's (errors.Failure)
            "body_excerpt": body_excerpt,
            "elapsed_ms": elapsed_ms,
        })

    def _do(method, path):
        """(response, error, elapsed ms)."""
        url = f"{base}{path}"
        started = _time.monotonic()
        try:
            r = requests.request(
                method, url, headers=headers, verify=siem_verify(url) if verify is None else verify,
                timeout=(timeout, read_timeout),
            )
            return r, None, int((_time.monotonic() - started) * 1000)
        except Exception as e:
            return None, _request_failure(e, read_timeout), int((_time.monotonic() - started) * 1000)

    # ── Check 1: Kibana reachable + token format valid ────────────────
    r, err, ms = _do("GET", "/api/status")
    if err:
        _record("kibana_status", "/api/status", False, None, err, elapsed_ms=ms)
        return result
    if r.status_code == 200:
        try:
            data = r.json()
            version = data.get("version", {}).get("number", "unknown")
            status = data.get("status", {}).get("overall", {}).get("level", "unknown")
            _record(
                "kibana_status", "/api/status", True, 200,
                f"Kibana {version} ({status})", elapsed_ms=ms,
            )
        except Exception:
            _record(
                "kibana_status", "/api/status", True, 200,
                "Reachable (non-JSON status response)", elapsed_ms=ms,
            )
    else:
        body = (r.text or "")[:200]
        if r.status_code in (401, 403):
            detail = (
                f"HTTP {r.status_code} — token rejected by Kibana. "
                f"Common causes: token revoked, wrong tenant, or pasted with "
                f"'ApiKey ' prefix."
            )
        else:
            detail = f"HTTP {r.status_code}"
        _record("kibana_status", "/api/status", False, r.status_code,
                errors.Failure(errors.answer_code("S", r.status_code), detail), body, elapsed_ms=ms)
        return result

    # ── Check 2: spaces privilege ─────────────────────────────────────
    r, err, ms = _do("GET", "/api/spaces/space")
    if err:
        _record("spaces", "/api/spaces/space", False, None, err, elapsed_ms=ms)
    elif r.status_code == 200:
        try:
            spaces = [s.get("id") for s in r.json() if isinstance(s, dict) and s.get("id")]
        except Exception:
            spaces = []
        result["spaces"] = spaces
        _record(
            "spaces", "/api/spaces/space", True, 200,
            f"Found {len(spaces)} space(s): {', '.join(spaces[:6])}"
            + ("…" if len(spaces) > 6 else ""), elapsed_ms=ms,
        )
    else:
        body = (r.text or "")[:200]
        detail = f"HTTP {r.status_code} — token lacks 'kibana_spaces_all' / 'spaces:read'"
        _record("spaces", "/api/spaces/space", False, r.status_code,
                errors.Failure(errors.answer_code("S", r.status_code), detail), body, elapsed_ms=ms)

    # ── Check 3: detection-engine read privilege, the linked spaces first ─────
    linked = [s for s in dict.fromkeys(linked_spaces or []) if s]
    others = [s for s in (result["spaces"] or ([] if linked else ["default"])) if s not in linked]
    spaces_to_check = linked + others[:max(0, 5 - len(linked))]

    def _check_space(sp):
        """(space, ok, text, a failure's code) for one space, with how long it took."""
        r, err, ms = _do("GET", f"/s/{sp}/api/detection_engine/rules/_find?per_page=1&page=1")
        took = f"{ms / 1000:.1f}s"
        if err:
            return sp, False, f"{sp}: {err.why} ({err.code}, {took})", err.code
        if r.status_code == 200:
            try:
                total = r.json().get("total", "?")
            except Exception:
                total = "?"
            return sp, True, f"{sp} ({total} rules, {took})", None
        body_hint = ""
        try:
            jb = r.json()
            if isinstance(jb, dict):
                body_hint = jb.get("message") or jb.get("error") or ""
        except Exception:
            pass
        code = errors.answer_code("S", r.status_code)
        return (sp, False, f"{sp}: HTTP {r.status_code}" + (f" — {body_hint[:80]}" if body_hint else "")
                + f" ({code}, {took})", code)

    started = _time.monotonic()
    with ThreadPoolExecutor(max_workers=max(1, len(spaces_to_check))) as pool:
        answers = list(pool.map(_check_space, spaces_to_check))
    ms = int((_time.monotonic() - started) * 1000)

    def _label(sp, text):
        return text if not linked or sp in linked else f"{text} [not linked]"
    passed = [_label(sp, t) for sp, ok, t, _c in answers if ok]
    failed = [_label(sp, t) for sp, ok, t, _c in answers if not ok]
    # With the linked spaces known, they decide: a slow or closed space TIDE never syncs is
    # reported, but does not fail the test.
    deciding = [(ok, c) for sp, ok, _t, c in answers if sp in linked or not linked]
    ok = all(o for o, _c in deciding) if linked else any(o for o, _c in deciding)
    detail = ("OK on: " + ", ".join(passed) if passed else "") + \
             (("; " if passed else "") + "failed on: " + "; ".join(failed) if failed else "")
    _record(
        "detection_rules", "/s/<space>/api/detection_engine/rules/_find",
        ok, 200 if ok else None, detail or "No spaces to check",
        "; ".join(failed)[:200] if failed and not ok else None, elapsed_ms=ms,
    )
    if not ok:      # the code of the first space that decided it
        result["checks"][-1]["code"] = next((str(c) for o, c in deciding if not o and c), None)

    # ── Check 4: Cases read, for rule tuning's outcomes. Reported, never failing the test: a key
    # without it still syncs, and Rule Monitoring says Cases couldn't be read on the destination.
    def _check_cases(sp):
        r, err, _ms = _do("GET", f"/s/{sp}/api/cases/configure?owner=securitySolution")
        if err:
            return sp, False, f"{sp}: {err}"
        return sp, r.status_code == 200, sp if r.status_code == 200 else f"{sp}: HTTP {r.status_code}"

    case_spaces = linked or spaces_to_check
    started = _time.monotonic()
    with ThreadPoolExecutor(max_workers=max(1, len(case_spaces))) as pool:
        cases = list(pool.map(_check_cases, case_spaces))
    readable = [t for _sp, ok, t in cases if ok]
    refused = [t for _sp, ok, t in cases if not ok]
    _record("cases", "/s/<space>/api/cases/configure", not refused, 200 if not refused else None,
            ("Cases read on: " + ", ".join(readable) if readable else "")
            + (("; " if readable else "") + "cases can't be read on: " + "; ".join(refused)
               + ". Rule tuning can't take outcomes from cases there: give the key Cases read under Security "
                 "(feature_securitySolutionCasesV3.read)" if refused else ""),
            elapsed_ms=int((_time.monotonic() - started) * 1000))
    result["checks"][-1]["optional"] = True

    # ── Check 5: exception lists read, for Rule Monitoring's exceptions (#75) and the GitLab backup (#116).
    # Reported, never failing the test: a key without it still syncs rules, and a sync says which lists it
    # couldn't read.
    def _check_lists(sp):
        r, err, _ms = _do("GET", f"/s/{sp}/api/exception_lists/_find?per_page=1&namespace_type=single,agnostic")
        if err:
            return sp, False, f"{sp}: {err.why} ({err.code})", err.code
        if r.status_code == 200:
            return sp, True, sp, None
        code = errors.answer_code("S", r.status_code)
        return sp, False, f"{sp}: HTTP {r.status_code} ({code})", code

    started = _time.monotonic()
    with ThreadPoolExecutor(max_workers=max(1, len(case_spaces))) as pool:
        lists = list(pool.map(_check_lists, case_spaces))
    readable = [t for _sp, ok, t, _c in lists if ok]
    refused = [t for _sp, ok, t, _c in lists if not ok]
    _record("exception_lists", "/s/<space>/api/exception_lists/_find", not refused, 200 if not refused else None,
            ("Exception lists read on: " + ", ".join(readable) if readable else "")
            + (("; " if readable else "") + "exception lists can't be read on: " + "; ".join(refused)
               + ". Rule Monitoring can't see the rules' exceptions there: give the key feature_siemV2.all "
                 "(Setting up clients → The Elastic API key)" if refused else ""),
            elapsed_ms=int((_time.monotonic() - started) * 1000))
    result["checks"][-1]["optional"] = True
    result["checks"][-1]["code"] = next((str(c) for _sp, ok, _t, c in lists if not ok and c), None)

    result["ok"] = all(c["ok"] for c in result["checks"] if not c.get("optional"))
    return result


# --- CONFIG ---
IGNORED_INDICES = {
    "_id", "_index", "_score", "_version", "_source", "alert", "event", 
    "host", "source", "destination", "user", "process", "file", "metadata"
}

# ES|QL grammar tokens — Elastic 8.19 reference:
#   https://www.elastic.co/guide/en/elasticsearch/reference/8.19/esql-commands.html
# This is a *grammar/function* registry, NOT a field exclusion list. It holds
# source/processing commands plus the names of built-in scalar/aggregate
# functions so the field extractor can distinguish identifiers used as field
# references from identifiers used as language tokens. Update on Kibana minor
# upgrades only.
ESQL_COMMANDS = {
    # Source commands
    "from", "row", "show",
    # Processing commands
    "where", "keep", "sort", "limit", "eval", "dissect", "grok",
    "rename", "stats", "mv_expand", "drop", "enrich", "lookup",
}

ESQL_FUNCTIONS = {
    # Aggregations
    "count", "count_distinct", "avg", "max", "min", "sum", "median",
    "median_absolute_deviation", "percentile", "values", "top", "st_centroid_agg",
    # Multi-value
    "mv_avg", "mv_concat", "mv_count", "mv_dedupe", "mv_first", "mv_last",
    "mv_max", "mv_median", "mv_min", "mv_slice", "mv_sort", "mv_sum", "mv_zip",
    # String
    "concat", "length", "substring", "split", "starts_with", "ends_with",
    "like", "rlike", "to_lower", "to_upper", "trim", "ltrim", "rtrim",
    "replace", "left", "right", "locate", "repeat", "reverse",
    # Date/time
    "now", "date_diff", "date_extract", "date_format", "date_parse", "date_trunc",
    "bucket", "auto_bucket",
    # Conditional / null
    "case", "coalesce", "greatest", "least", "is_null", "is_not_null",
    # Type conversion
    "to_string", "to_int", "to_integer", "to_long", "to_double", "to_datetime",
    "to_ip", "to_boolean", "to_version", "to_cartesianpoint", "to_cartesianshape",
    "to_geopoint", "to_geoshape", "to_unsigned_long",
    # Math
    "abs", "acos", "asin", "atan", "atan2", "ceil", "cos", "cosh", "e", "exp",
    "floor", "log", "log10", "pi", "pow", "round", "signum", "sin", "sinh",
    "sqrt", "tan", "tanh", "tau",
    # IP / spatial
    "cidr_match", "ip_prefix",
    "st_contains", "st_disjoint", "st_intersects", "st_within",
    "st_x", "st_y", "st_distance",
}

ESQL_RESERVED = {
    "and", "or", "not", "true", "false", "null", "in", "as", "by", "with", "on",
    "asc", "desc", "nulls", "first", "last", "is",
}

# ES|QL time-span literals (``30 minutes``) and ``::type`` casts are grammar, not field names.
_ESQL_TIME_LITERAL_RE = re.compile(
    r"\b\d+\s*(?:milliseconds?|seconds?|minutes?|hours?|days?|weeks?|months?|quarters?|years?)\b", re.IGNORECASE)
_ESQL_CAST_RE = re.compile(r"::\s*[A-Za-z_]\w*")

# Backwards-compat alias (kept for any external importers).
ESQL_KEYWORDS = ESQL_COMMANDS | ESQL_FUNCTIONS | ESQL_RESERVED

MOVING_TAGS = {"test", "staging", "production"}

# Identifier shape used everywhere a field/alias name is expected.
_IDENT_RE = re.compile(r"[A-Za-z_@][A-Za-z0-9_@.\-]*")

# ==========================================
# --- 1. PARSERS ---
# ==========================================

def _string_end(text: str, i: int, triple: bool = True) -> int:
    """Index just past the string literal that opens at ``text[i]`` (a quote character).

    Understands ES|QL / EQL raw strings (triple-quoted, no escapes, may contain
    quotes and pipes) and ordinary quoted strings with backslash escapes. An
    unterminated string runs to the end of the text. Shared by the string
    masker, the comment stripper and the ES|QL pipe splitter so they can never
    disagree about where a string ends.
    """
    n = len(text)
    q = text[i]
    if triple and q == '"' and text.startswith('"""', i):
        j = text.find('"""', i + 3)
        return n if j == -1 else j + 3
    j = i + 1
    while j < n:
        c = text[j]
        if c == '\\' and j + 1 < n:
            j += 2
            continue
        if c == q:
            return j + 1
        j += 1
    return n


def _strip_string_literals(text: str, quotes=('"', "'"), triple: bool = True) -> str:
    """Replace quoted literals with whitespace so the regex pass below cannot
    mistake string contents for field identifiers. Length is preserved.

    ``quotes`` are the characters that open/close a string in the language:
    KQL and Lucene only use ``"`` (an apostrophe in an unquoted value such as
    ``O'Brien`` is just a character) and have no raw-string syntax
    (``triple=False``); ES|QL/EQL callers keep the defaults."""
    if not text:
        return text
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in quotes:
            end = _string_end(text, i, triple and ch == '"')
            out.append(' ' * (end - i))
            i = end
        else:
            out.append(ch)
            i += 1
    return ''.join(out)


def _split_esql_pipes(query: str):
    """Split an ES|QL query on top-level ``|`` characters, ignoring any pipes
    inside quoted string literals (including triple-quoted raw strings). Returns the
    list of stage strings (stripped, empties dropped)."""
    if not query:
        return []
    stages = []
    buf = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch in ('"', "'"):
            end = _string_end(query, i)
            buf.append(query[i:end])
            i = end
            continue
        if ch == '|':
            stages.append(''.join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        stages.append(''.join(buf).strip())
    return [s for s in stages if s]


def _candidate_idents(text: str):
    """Yield identifier-shaped tokens from ``text`` excluding those that are
    pure numbers, ES|QL grammar/function names, or boolean/null literals."""
    if not text:
        return []
    cleaned = _ESQL_CAST_RE.sub(' ', _ESQL_TIME_LITERAL_RE.sub(' ', _strip_string_literals(text)))
    out = []
    # A reserved word used as ONE SEGMENT of a dotted name is backtick-quoted in place:
    # ``source.`as`.organization.name`` is the field ``source.as.organization.name``.
    cleaned = re.sub(r"(?<=\.)`(\w+)`|`(\w+)`(?=\.)", lambda m: m.group(1) or m.group(2), cleaned)
    # Backtick-quoted names are how ES|QL spells fields containing special characters
    # (``kubernetes.audit.annotations.authorization_k8s_io/decision``): one field, not several tokens.
    for m in re.finditer(r'`([^`]+)`', cleaned):
        quoted = m.group(1).strip()
        if quoted and not quoted.startswith('_'):
            out.append(quoted)
    cleaned = re.sub(r'`[^`]*`', ' ', cleaned)
    for m in _IDENT_RE.finditer(cleaned):
        tok = m.group(0).rstrip('.-')      # a trailing '.' is sentence/statement punctuation, never part of a field name
        if not tok:
            continue
        # ``source.*`` / ``*_suffix`` are wildcard PATTERNS (KEEP/DROP), not fields.
        if cleaned[m.end():m.end() + 1] == '*' or (m.start() > 0 and cleaned[m.start() - 1] == '*'):
            continue
        # A name directly followed by '(' is a function call (KQL(), match(), space(), mv_contains() ...),
        # whether or not it is in the known-function list.
        if re.match(r'\s*\(', cleaned[m.end():]):
            continue
        low = tok.lower()
        if low in ESQL_RESERVED or low in ESQL_COMMANDS or low in ESQL_FUNCTIONS:
            continue
        # Elasticsearch reserves leading-underscore names for metadata
        # fields (_id, _index, _version, _score, _source, _seq_no,
        # _primary_term, _routing, _ignored). They never appear in user
        # mappings, so they must not enter the validator set — whether
        # they were declared via ``FROM <idx> METADATA …`` or referenced
        # bare in another query language.
        if tok.startswith('_'):
            continue
        out.append(tok)
    return out


def _extract_dissect_grok_aliases(pattern: str):
    """Extract emitted alias names from a Dissect/Grok pattern string.

    Dissect uses ``%{name}`` / ``%{name->}`` / ``%{+name}`` / ``%{?name}``.
    Grok uses ``%{SYNTAX:name}`` / ``%{SYNTAX:name:type}``. The ``?`` prefix
    in Dissect denotes a skip-key (not emitted) so we drop those.
    """
    if not pattern:
        return set()
    aliases = set()
    for m in re.finditer(r'%\{([^}]+)\}', pattern):
        body = m.group(1).strip()
        # Grok form SYNTAX:name[:type]
        if ':' in body:
            parts = body.split(':')
            if len(parts) >= 2 and parts[1]:
                name = parts[1].strip()
                if name and not name.startswith('?'):
                    aliases.add(name.lstrip('+'))
            continue
        # Dissect form: name, name->, +name, ?name
        name = body.strip()
        if name.startswith('?'):
            continue
        name = name.lstrip('+').rstrip('->').strip()
        if name:
            aliases.add(name)
    return aliases


def strip_query_comments(query):
    """Strip ``//`` line comments and ``/* */`` block comments from a query string.

    Analysts sometimes annotate KQL/EQL/ES|QL rule queries with comments.
    Left unstripped, the comment text gets tokenized by the field extractors
    below and mistaken for field references, corrupting the mapping score.
    Comment markers found inside quoted strings are left untouched.
    """
    if not query:
        return query
    out = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch in ('"', "'"):
            end = _string_end(query, i)          # comment markers inside strings are data
            out.append(query[i:end])
            i = end
            continue
        if ch == '/' and i + 1 < n and query[i + 1] == '/':
            while i < n and query[i] not in ('\n', '\r'):
                i += 1
            continue
        if ch == '/' and i + 1 < n and query[i + 1] == '*':
            end = query.find('*/', i + 2)
            i = end + 2 if end != -1 else n
            continue
        out.append(ch)
        i += 1
    return ''.join(out)


# A field reference: optional leading ``@`` (``@timestamp``), then an identifier that may contain
# dots and hyphens. Digit-leading tokens (``4688``, ``2020-01-01T00``) can never be fields.
_FIELD_NAME = r'@?[A-Za-z_][\w.\-]*'
# KQL / Lucene field names may also contain '/' (``kubernetes.audit.annotations.authorization_k8s_io/decision``).
_KQL_FIELD_NAME = r'@?[A-Za-z_][\w.\-/]*'
_KQL_KEYWORDS = {"and", "or", "not", "true", "false", "in", "by", "from", "where", "to"}


def _mask_query_literals(query: str, quotes=('"',)) -> str:
    """Blank string literals and Lucene ``/regex/`` values.

    Everything between quotes is data, not field names: ``"C:\\Windows\\*"``,
    ``"http://host:8080"`` and ``"12:30:00"`` all contain ``word:`` sequences that a
    field regex would happily report as fields (``C``, ``http``, ``12``...). Each
    phantom field is a guaranteed mapping miss on every index, dragging the
    mapping score down. This is structural (what is inside quotes), not a
    hardcoded exclusion list of field names.
    """
    masked = _strip_string_literals(query, quotes=quotes, triple=False)
    # Lucene regex value: field:/.../  (body may contain ':' and other operators)
    return re.sub(r'(?<=:)\s*/(?:\\.|[^/\\\n])*/', lambda m: ' ' * len(m.group(0)), masked)


def extract_kuery_lucene(query):
    """Field names referenced by a KQL or Lucene query (string contents excluded)."""
    if not query: return set()
    query = strip_query_comments(query)
    masked = _mask_query_literals(query, quotes=('"',))
    fields_colon = re.findall(r'(?<![\w.@])(' + _KQL_FIELD_NAME + r')\s*:(?!:)', masked)
    fields_compare = re.findall(r'(?<![\w.@])(' + _KQL_FIELD_NAME + r')\s*(?:==|!=|<=|>=|<|>)', masked)
    fields = set(fields_colon + fields_compare)
    # Lucene existence syntax: ``_exists_:field`` — the argument is the field, ``_exists_`` is grammar.
    fields.update(re.findall(r'\b_(?:exists|missing)_\s*:\s*(' + _KQL_FIELD_NAME + r')', masked))
    fields = {f for f in fields if f.lower() not in ("_exists_", "_missing_")}
    return {f for f in fields if f.lower() not in _KQL_KEYWORDS and not f[0].isdigit()}


# ── A KQL or Lucene query's and/or/not structure (#128) ──────────────────────────────────────

_CLAUSE_START = re.compile(r'(' + _KQL_FIELD_NAME + r')\s*(==|!=|<=|>=|<|>|:(?!:))\s*')
_BOOL_WORD = re.compile(r'(?i)(and|or|not)(?=[\s(]|$)')
_CLOSERS = {'(': ')', '[': ']', '{': '}'}


def _skip_value(q: str, i: int) -> int:
    """The end of the value that starts at ``q[i]``: a quoted string, a Lucene /regex/, a group in
    brackets (balanced, quotes respected), or a run up to whitespace or a closing bracket."""
    if i >= len(q):
        return i
    ch = q[i]
    if ch == '"':
        return _string_end(q, i, False)
    if ch == '/':
        m = re.match(r'/(?:\\.|[^/\\\n])*/', q[i:])
        return i + (m.end() if m else 1)
    if ch in _CLOSERS:
        depth, j = 0, i
        while j < len(q):
            c = q[j]
            if c == '"':
                j = _string_end(q, j, False)
                continue
            if c == '\\':
                j += 2
                continue
            if c in _CLOSERS:
                depth += 1
            elif c in _CLOSERS.values():
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
        return j
    j = i
    while j < len(q) and not q[j].isspace() and q[j] not in '()':
        j += 2 if q[j] == '\\' else 1
    return j


def _kql_lucene_tokens(query: str):
    """``[(kind, value)]``: ``(``, ``)``, ``AND``, ``OR``, ``NOT``, ``REQ`` (Lucene's ``+``), and
    ``atom`` (a clause, its field or None for a bare term). None when the query can't be read."""
    q, i, out = strip_query_comments(query or ''), 0, []
    while i < len(q):
        ch = q[i]
        if ch.isspace():
            i += 1
        elif ch in '()':
            out.append((ch, None))
            i += 1
        elif q.startswith('&&', i) or q.startswith('||', i):
            out.append(('AND' if ch == '&' else 'OR', None))
            i += 2
        elif ch == '!' and not q.startswith('!=', i):
            out.append(('NOT', None))
            i += 1
        elif ch == '-' and i + 1 < len(q) and not q[i + 1].isspace():
            out.append(('NOT', None))           # Lucene's prohibit operator
            i += 1
        elif ch == '+':
            out.append(('REQ', None))           # Lucene's required operator
            i += 1
        elif _BOOL_WORD.match(q, i) and (i == 0 or not (q[i - 1].isalnum() or q[i - 1] in '._@')):
            m = _BOOL_WORD.match(q, i)
            out.append((m.group(1).upper(), None))
            i = m.end()
        else:
            m = _CLAUSE_START.match(q, i)
            if m and (i == 0 or not (q[i - 1].isalnum() or q[i - 1] in '._@')):
                field, end = m.group(1), _skip_value(q, m.end())
                if field.lower() in ('_exists_', '_missing_'):
                    field = q[m.end():end].strip() or None
                out.append(('atom', field))
                i = end
            else:
                end = _skip_value(q, i)
                if end <= i:
                    return None
                out.append(('atom', None))
                i = end
    return out


def _lucene_mixes_or(tokens) -> bool:
    """Whether a bracket level of a Lucene query has OR beside AND, NOT or ``+``. Lucene gives
    those no precedence: each marks its clauses required, optional or excluded, so ``a OR b AND c``
    requires ``c`` and ``a OR NOT b`` requires ``a``, unlike the tree, which reads them as KQL does.
    A level with OR alone, or without OR, means the same either way."""
    levels = [set()]
    for kind, _value in tokens:
        if kind == '(':
            levels.append(set())
        elif kind == ')':
            if len(levels) == 1:
                return True                     # unbalanced: the tree refuses it anyway
            done = levels.pop()
            if 'OR' in done and done & {'AND', 'NOT', 'REQ'}:
                return True
        elif kind in ('AND', 'OR', 'NOT', 'REQ'):
            levels[-1].add(kind)
    return any('OR' in level and level & {'AND', 'NOT', 'REQ'} for level in levels)


def _kql_lucene_tree(query: str, lucene: bool = False):
    """The query as ``("or"|"and", [nodes])``, ``("not", node)`` or ``("atom", field)``; clauses side
    by side with no operator count as AND. None when it can't be read whole, or (``lucene``) when a
    bracket level mixes OR with AND, NOT or ``+``, which Lucene reads otherwise (``_lucene_mixes_or``)."""
    tokens = _kql_lucene_tokens(query)
    if not tokens or (lucene and _lucene_mixes_or(tokens)):
        return None
    pos = 0

    def peek():
        return tokens[pos][0] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def or_expr():
        parts = [and_expr()]
        while peek() == 'OR':
            take()
            parts.append(and_expr())
        return parts[0] if len(parts) == 1 else ('or', parts)

    def and_expr():
        parts = [unary()]
        while peek() not in (None, 'OR', ')'):
            if peek() == 'AND':
                take()
            parts.append(unary())
        return parts[0] if len(parts) == 1 else ('and', parts)

    def unary():
        if peek() == 'NOT':
            take()
            return ('not', unary())
        if peek() == 'REQ':                     # a required clause, as any other
            take()
            return unary()
        kind, value = take() if peek() is not None else (None, None)
        if kind == 'atom':
            return ('atom', value)
        if kind == '(':
            inner = or_expr()
            if peek() != ')':
                raise ValueError('unbalanced')
            take()
            return inner
        raise ValueError(f'unexpected {kind}')

    try:
        tree = or_expr()
    except (ValueError, IndexError, TypeError):
        return None
    return tree if pos == len(tokens) else None


def query_alternative_fields(query: str, missing, language: str = "kuery") -> set:
    """Of the ``missing`` fields (no index the rule searches maps them), those a KQL or Lucene query
    can match without: its OR alternatives, such as Sigma's ``OriginalFileName`` beside ``Image``.
    Each clause on a missing field never matches, so a missing field is an alternative when the query
    can still match with all of them false. One under NOT is never an alternative (the rule's
    exclusion no longer excludes), and nothing is when the query can't be read whole, or is Lucene
    mixing OR with other operators unbracketed."""
    missing = {str(f) for f in missing or ()}
    tree = _kql_lucene_tree(query, lucene=normalize_rule_language(language) == "lucene") if missing else None
    if tree is None:
        return set()
    seen, negated = set(), set()

    def walk(node, under_not):
        kind = node[0]
        if kind == 'atom':
            if node[1]:
                seen.add(node[1])
                if under_not:
                    negated.add(node[1])
        elif kind == 'not':
            walk(node[1], True)
        else:
            for child in node[1]:
                walk(child, under_not)

    def can_be(node, want: bool) -> bool:
        kind = node[0]
        if kind == 'atom':
            return (node[1] not in missing) if want else True
        if kind == 'not':
            return can_be(node[1], not want)
        children = node[1]
        if (kind == 'and') == want:             # AND true, or OR false: every part
            return all(can_be(c, want) for c in children)
        return any(can_be(c, want) for c in children)

    walk(tree, False)
    if not (missing & seen) or (missing & extract_kuery_lucene(query)) - seen or not can_be(tree, True):
        return set()
    return (missing & seen) - negated


def extract_filter_fields(filters):
    """Extract field names from a Kibana detection-rule ``filters`` array.

    UI-built rules (no top-level ``query`` string, only Kibana filter pills)
    carry their selection criteria in ``rule.filters`` — an array of objects
    shaped roughly like::

        {"meta": {"key": "host.name", "type": "phrase", ...},
         "query": {"match_phrase": {"host.name": "foo"}}}

    The mapping validator needs those field names exactly the same way it
    needs fields parsed out of a KQL/Lucene/EQL/ES|QL string, otherwise
    filter-only rules silently score 0% mapping coverage and can fail the
    field-mapping pass entirely (the rule named ``'host rules '`` is the
    canonical repro). This helper walks both ``meta.key`` and the
    Elasticsearch DSL ``query`` body (recursing through ``bool.{must,
    should,must_not,filter}``) and returns the union of referenced field
    names. Per CLAUDE.md it adds no hardcoded field exclusion lists —
    grammar/operator keys (``bool``, ``minimum_should_match`` …) are
    skipped, everything else discovered dynamically is treated as a field.
    """
    if not filters or not isinstance(filters, (list, tuple)):
        return set()

    # DSL container keys that are NOT field names. Anything not in this set
    # at a leaf-clause level is treated as a field name.
    _dsl_containers = {
        "bool", "must", "should", "must_not", "filter",
        "minimum_should_match", "boost", "_name",
    }
    # Leaf clauses whose immediate child key IS the field name.
    _field_keyed_clauses = {
        "match", "match_phrase", "match_phrase_prefix", "term", "terms",
        "terms_set", "range", "wildcard", "prefix", "regexp", "fuzzy",
        "span_term", "exists",
    }

    out: set = set()

    def _walk_query(node):
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if kl == "exists" and isinstance(v, dict) and v.get("field"):
                    out.add(str(v["field"]))
                    continue
                if kl in _field_keyed_clauses and isinstance(v, dict):
                    for field_name in v.keys():
                        if field_name and not str(field_name).startswith("_"):
                            out.add(str(field_name))
                    continue
                if kl in _dsl_containers or kl == "query":
                    _walk_query(v)
                    continue
                # Unknown structural key — recurse defensively so we don't
                # miss nested clauses inside vendor extensions.
                if isinstance(v, (dict, list)):
                    _walk_query(v)
        elif isinstance(node, list):
            for item in node:
                _walk_query(item)

    for f in filters:
        if not isinstance(f, dict):
            continue
        meta = f.get("meta") or {}
        if isinstance(meta, dict):
            key = meta.get("key")
            if key:
                out.add(str(key))
            # Some filter exports stash the field under ``params.field``.
            params = meta.get("params")
            if isinstance(params, dict):
                pfield = params.get("field")
                if pfield:
                    out.add(str(pfield))
        q = f.get("query")
        if q is not None:
            _walk_query(q)

    # Filter out anything that is clearly not an index field name
    # (empty strings, leading underscores like ``_source``).
    return {name for name in out if name and not name.startswith("_")}


def normalize_rule_language(language):
    """Normalize Elastic rule language aliases used across sync/preview paths.

    Kibana Detection Engine query rules use ``language: kuery`` in the rules
    API, but some upstream/export paths may still present ``kql``. Treat both
    as the same query language so mapping extraction and scoring remain stable.
    """
    lang = str(language or "kuery").strip().lower()
    if lang == "kql":
        return "kuery"
    return lang


def extract_esql(query):
    """Index-resolvable field names in an ES|QL query (see ``_esql_names``)."""
    return _esql_names(query)[0]


def _esql_names(query):
    """``(fields, emitted)`` of an ES|QL query: the fields it reads from its indexes, and the names it
    makes itself, which are columns of its alerts but in no index mapping.

    Walks the pipe stages in order, maintaining two sets:
      * ``emitted`` — names introduced inside the query (EVAL aliases, STATS
        outputs, RENAME targets, DISSECT/GROK capture names, ENRICH WITH
        aliases, ROW assignments). These are *ephemeral* — they do not exist
        in any index mapping and must be filtered out before the mapping
        validator scores the rule.
      * ``referenced`` — names read from the document stream (WHERE/SORT/KEEP
        operands, RHS of EVAL/STATS, RENAME source, ENRICH match field).

    ``fields`` is ``referenced − emitted − grammar/function tokens``.

    See CLAUDE.md (no hardcoded field exclusion lists). The filter set is
    grammar tokens only; field names are still discovered dynamically.
    """
    if not query:
        return set(), set()

    query = strip_query_comments(query)

    emitted: set = set()
    referenced: set = set()

    for raw_stage in _split_esql_pipes(query):
        stage = raw_stage.strip()
        if not stage:
            continue
        # Identify the leading command keyword (case-insensitive).
        m = re.match(r'\s*([A-Za-z_]+)\b\s*(.*)', stage, re.DOTALL)
        if not m:
            continue
        cmd = m.group(1).lower()
        body = m.group(2)

        if cmd == 'from':
            # Index pattern stage — handled by get_esql_index. The optional
            # ``METADATA _id, _version, _index, …`` suffix declares ES
            # metadata fields as available in the query stream. Record them
            # as emitted so any downstream WHERE/KEEP/SORT reference is not
            # treated as a missing index field.
            mmeta = re.search(r'\bMETADATA\b\s*(.+)$', body, re.IGNORECASE | re.DOTALL)
            if mmeta:
                for part in _split_top_level_commas(mmeta.group(1)):
                    name = part.strip().rstrip(',').strip()
                    if name:
                        emitted.add(name)
            continue
        if cmd == 'show':
            continue
        if cmd == 'limit':
            continue

        if cmd in ('where', 'sort'):
            referenced.update(_candidate_idents(body))
            continue

        if cmd in ('keep', 'drop', 'mv_expand'):
            # KEEP/DROP take a comma-separated field list; aliases in KEEP
            # have the form ``new = old`` — emit new, reference old.
            for part in body.split(','):
                part = part.strip()
                if not part:
                    continue
                if '=' in part:
                    lhs, rhs = part.split('=', 1)
                    lhs = lhs.strip()
                    if lhs:
                        emitted.add(lhs)
                    referenced.update(_candidate_idents(rhs))
                else:
                    referenced.update(_candidate_idents(part))
            continue

        if cmd in ('eval', 'row'):
            # ``EVAL alias = expr [, alias2 = expr2 ...]``.
            # Split on top-level commas (no parens; safe-enough for ES|QL EVAL
            # which doesn't allow nested commas outside function args — we
            # tokenise each chunk anyway so any over-split is harmless).
            for chunk in _split_top_level_commas(body):
                if '=' in chunk:
                    lhs, rhs = chunk.split('=', 1)
                    alias = lhs.strip()
                    if alias:
                        emitted.add(alias)
                    # RHS field references — but tokens that match a
                    # previously-emitted alias must NOT propagate as
                    # referenced (they are not in the index mapping).
                    for tok in _candidate_idents(rhs):
                        if tok not in emitted:
                            referenced.add(tok)
                else:
                    # ROW with bare literal — nothing to emit/reference.
                    continue
            continue

        if cmd == 'stats':
            # ``STATS [alias =] agg(field) [, ...] [BY group_field [, ...]]``.
            by_split = re.split(r'\bBY\b', body, maxsplit=1, flags=re.IGNORECASE)
            agg_part = by_split[0]
            by_part = by_split[1] if len(by_split) > 1 else ''
            for chunk in _split_top_level_commas(agg_part):
                if '=' in chunk:
                    lhs, rhs = chunk.split('=', 1)
                    alias = lhs.strip()
                    if alias:
                        emitted.add(alias)
                    for tok in _candidate_idents(rhs):
                        if tok not in emitted:
                            referenced.add(tok)
                else:
                    for tok in _candidate_idents(chunk):
                        if tok not in emitted:
                            referenced.add(tok)
            for chunk in _split_top_level_commas(by_part):
                if '=' in chunk:
                    lhs, rhs = chunk.split('=', 1)
                    alias = lhs.strip()
                    if alias:
                        emitted.add(alias)
                    for tok in _candidate_idents(rhs):
                        if tok not in emitted:
                            referenced.add(tok)
                else:
                    for tok in _candidate_idents(chunk):
                        if tok not in emitted:
                            referenced.add(tok)
            continue

        if cmd == 'rename':
            # ``RENAME old AS new [, ...]``.
            for chunk in _split_top_level_commas(body):
                pair = re.split(r'\bAS\b', chunk, maxsplit=1, flags=re.IGNORECASE)
                if len(pair) == 2:
                    src = pair[0].strip()
                    dst = pair[1].strip()
                    if src and src not in emitted:
                        referenced.add(src)
                    if dst:
                        emitted.add(dst)
            continue

        if cmd == 'dissect':
            # ``DISSECT input_field "pattern" [APPEND_SEPARATOR=...]``.
            # First identifier = source field; quoted string = pattern.
            src_match = _IDENT_RE.search(body)
            if src_match:
                src = src_match.group(0)
                if src not in emitted:
                    referenced.add(src)
            pat_match = re.search(r'"([^"]*)"', body)
            if pat_match:
                emitted.update(_extract_dissect_grok_aliases(pat_match.group(1)))
            continue

        if cmd == 'grok':
            src_match = _IDENT_RE.search(body)
            if src_match:
                src = src_match.group(0)
                if src not in emitted:
                    referenced.add(src)
            pat_match = re.search(r'"([^"]*)"', body)
            if pat_match:
                emitted.update(_extract_dissect_grok_aliases(pat_match.group(1)))
            continue

        if cmd == 'enrich':
            # ``ENRICH policy [ON match_field] [WITH new = enrich_field, ...]``.
            on_split = re.split(r'\bON\b', body, maxsplit=1, flags=re.IGNORECASE)
            with_split = re.split(r'\bWITH\b', body, maxsplit=1, flags=re.IGNORECASE)
            if len(on_split) == 2:
                # Skip the policy name (first ident in the segment after ON).
                tail = on_split[1]
                # Stop at WITH if present.
                tail = re.split(r'\bWITH\b', tail, maxsplit=1, flags=re.IGNORECASE)[0]
                m = _IDENT_RE.search(tail)
                if m:
                    src = m.group(0)
                    if src not in emitted:
                        referenced.add(src)
            if len(with_split) == 2:
                for chunk in _split_top_level_commas(with_split[1]):
                    if '=' in chunk:
                        lhs, _rhs = chunk.split('=', 1)
                        alias = lhs.strip()
                        if alias:
                            emitted.add(alias)
                    else:
                        # Bare ``WITH enrich_field`` — Elastic emits it under
                        # its own name, which we still cannot validate against
                        # the source index, so treat it as emitted.
                        m = _IDENT_RE.search(chunk)
                        if m:
                            emitted.add(m.group(0))
            continue

        # Unknown command (future Kibana version) — be permissive: collect
        # candidate idents but do NOT emit anything, so we err on the side of
        # validating rather than silently dropping fields.
        referenced.update(_candidate_idents(body))

    # Final scrub: anything emitted is always removed from the validator set.
    fields = {f for f in referenced if f and f not in emitted and not f[0].isdigit()}
    return fields, emitted


def _split_top_level_commas(text: str):
    """Split ``text`` on commas that are not nested inside ``(...)`` or string
    literals. Returns a list of stripped chunks (empty chunks dropped)."""
    out = []
    buf = []
    depth = 0
    in_str = None
    for ch in text or '':
        if in_str:
            buf.append(ch)
            if ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
            buf.append(ch)
            continue
        if ch == '(':
            depth += 1
            buf.append(ch)
        elif ch == ')':
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == ',' and depth == 0:
            chunk = ''.join(buf).strip()
            if chunk:
                out.append(chunk)
            buf = []
        else:
            buf.append(ch)
    chunk = ''.join(buf).strip()
    if chunk:
        out.append(chunk)
    return out


# EQL functions whose arguments can be field references (grammar, not field names).
_EQL_FUNCTIONS = (
    "add", "arrayContains", "arrayCount", "arraySearch", "between", "cidrMatch", "concat", "divide",
    "endsWith", "indexOf", "length", "match", "modulo", "multiply", "number", "startsWith", "string",
    "stringContains", "substring", "subtract", "toString", "wildcard",
)
_EQL_KEYWORDS = {
    "and", "or", "not", "true", "false", "null", "in", "like", "regex", "by", "where", "sequence",
    "sample", "join", "until", "with", "runs", "maxspan", "of", "child", "descendant", "any",
    "process", "file", "network", "registry", "dns", "library", "driver", "image",
}


def _balanced_args(text: str, open_idx: int) -> str:
    """Text inside the parenthesis that opens at ``open_idx`` (up to its matching close)."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == '(':
            depth += 1
        elif text[i] == ')':
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
    return text[open_idx + 1:]


def extract_eql(query):
    """Returns ``(fields, event_categories)`` for an EQL query (string contents excluded)."""
    if not query: return set(), []
    query = strip_query_comments(query)
    masked = _strip_string_literals(query)          # EQL strings: double or single quotes
    event_cats = re.findall(r'\b([a-zA-Z0-9_\-]+)\s+where\b', masked, re.IGNORECASE)
    ident = r'\??(' + _FIELD_NAME + r')'          # ``?field`` marks an optional field
    fields = set(re.findall(r'(?<![\w.@])' + ident + r'\s*(?:==|!=|<=|>=|<|>|:|(?:in|like|regex)~?(?![\w.]))', masked))
    # sequence / join / sample keys:  ``sequence by host.id, user.name [ ... ]``
    for m in re.finditer(r'\bby\s+(' + ident + r'(?:\s*,\s*' + ident + r')*)', masked):
        fields.update(re.findall(_FIELD_NAME, m.group(1).replace('?', '')))
    # field arguments of EQL functions:  wildcard(process.executable, "..."), length(process.args) ...
    for m in re.finditer(r'(?<![\w.])(?:' + '|'.join(_EQL_FUNCTIONS) + r')~?\s*\(', masked, re.IGNORECASE):
        inner = _balanced_args(masked, m.end() - 1)
        for tok in re.finditer(r'(?<![\w.@])\??(' + _FIELD_NAME + r')(\s*~?\s*\()?', inner):
            if not tok.group(2):                    # a name followed by '(' is a nested function, not a field
                fields.add(tok.group(1))
    clean_fields = {f for f in fields if f.lower() not in _EQL_KEYWORDS and not f[0].isdigit()}
    return clean_fields, event_cats


def eql_optional_fields(query) -> set:
    """The fields an EQL query marks optional (``?field``) and never names without the mark. Where no
    index maps one, Elasticsearch searches it as null instead of refusing the query, so its absence
    isn't a fault of the rule (strings excluded)."""
    if not query:
        return set()
    masked = _strip_string_literals(strip_query_comments(query))
    marked = set(re.findall(r'(?<![\w.@?])\?(' + _FIELD_NAME + r')', masked))
    plain = set(re.findall(r'(?<![\w.@?])(' + _FIELD_NAME + r')', masked))
    return marked - plain


def get_esql_index(query):
    if not query: return []
    query = strip_query_comments(query)
    match = re.search(r'(?:^|\|\s*)\s*FROM\s+(.*?)(?=\s*\||$|\n)', query, re.IGNORECASE)
    if not match: return []
    raw_indices_str = match.group(1).strip()
    parts = re.split(r'[,\s]+', raw_indices_str)
    indices = []
    for part in parts:
        clean_part = re.sub(r'["\']', '', part).strip()
        if not clean_part: continue
        if clean_part.lower() in ESQL_KEYWORDS: break
        if any(char in clean_part for char in ['=', '>', '<', '(', ')']): break
        if clean_part.lower() not in IGNORED_INDICES:
            indices.append(clean_part)
    return indices


# TIDE's note on its copy of a rule that searches a data view: ``{"id", "name"}``. Sync puts the
# data view's index patterns in the data view's place (``_process_rules``), so this is how TIDE knows.
DATA_VIEW_NOTE = "tide_data_view"
# TIDE's note on its copy of a rule with no index patterns and no data view (#129): the index patterns
# Kibana searches for it instead, its space's default security indexes, which its fields are checked in.
DEFAULT_INDEX_NOTE = "tide_default_index"
# Kibana's own securitySolution:defaultIndex, for a space that doesn't set it (its Security app's
# DEFAULT_INDEX_PATTERN): what a rule with no index patterns and no data view searches there.
KIBANA_DEFAULT_INDEX = ("apm-*-transaction*", "auditbeat-*", "endgame-*", "filebeat-*", "logs-*", "packetbeat-*",
                        "traces-apm*", "winlogbeat-*", "-*elastic-cloud-logs-*")


def needs_default_index(rule: dict) -> bool:
    """Whether Kibana searches its space's default security indexes for this rule: it names no index
    patterns (no ``index`` at all: an empty list searches every index instead) and no data view, and
    isn't an ES|QL or machine learning rule."""
    return (rule.get("index") is None and not rule.get("data_view_id") and not rule.get("dataViewId")
            and normalize_rule_language(rule.get("language", "kuery")) != "esql" and rule.get("type") != "machine_learning")


def fetch_default_index(session, base_url: str, space: str, timeout: float = 30) -> Optional[list]:
    """A space's default security indexes (its securitySolution:defaultIndex advanced setting, Kibana's
    own when it doesn't set one), without exclusions; None when Kibana can't be asked."""
    try:
        res = session.get(f"{_space_api_prefix(base_url, space)}/api/kibana/settings", timeout=timeout)
        if res.status_code != 200:
            return None
        value = ((res.json().get("settings") or {}).get("securitySolution:defaultIndex") or {}).get("userValue")
    except Exception:
        return None
    patterns = value if isinstance(value, list) and value else KIBANA_DEFAULT_INDEX
    return [str(p).strip() for p in patterns if str(p).strip() and not str(p).strip().startswith("-")]


def space_default_index(kibana_url: str, api_key: str, space: str, timeout: float = 5) -> Optional[list]:
    """``fetch_default_index`` for one destination, asked briefly (a form waits on it); None when
    Kibana doesn't answer."""
    if not (kibana_url and api_key):
        return None
    try:
        return fetch_default_index(_make_session(api_key, kibana_url), kibana_url.rstrip("/"), space, timeout)
    except Exception:
        return None


def esql_data_view(query: str) -> dict:
    """The ad hoc data view Discover makes for an ES|QL query, as it keeps it in a saved search: on the
    query's FROM sources (joined by commas), with @timestamp as its time field, and the id Discover gives
    it (the SHA-256 of "esql-" and that pattern). Discover reads it on opening the search: without it,
    "Cannot read properties of undefined (reading 'id')"."""
    import hashlib
    m = re.match(r"(?is)\s*FROM\s+([^|]+?)(\s+METADATA[^|]*)?\s*(\||$)", query)
    pattern = ",".join(s.strip() for s in m.group(1).split(",")) if m else ""
    return {"id": hashlib.sha256(f"esql-{pattern}".encode()).hexdigest(), "title": pattern, "name": pattern,
            "timeFieldName": "@timestamp", "type": "esql", "sourceFilters": [], "fieldFormats": {},
            "runtimeFieldMap": {}, "allowNoIndex": False, "allowHidden": False}


def get_data_view_indices(session, base_url, space, rule):
    """Resolve index patterns from Kibana data view metadata for rules that do not carry `index`."""
    data_view = get_data_view(session, base_url, space, rule)
    return data_view["indices"] if data_view else []


def get_data_view(session, base_url, space, rule):
    """The rule's data view as Kibana holds it in ``space``: ``{"id", "name", "indices"}`` (its name,
    else its index patterns as one text), or None when the rule has none or it couldn't be read."""
    data_view_id = rule.get("data_view_id") or rule.get("dataViewId")
    if isinstance(data_view_id, list):
        data_view_id = data_view_id[0] if data_view_id else None
    if not data_view_id:
        return None

    # Always use /s/{space}/api/... -- see _space_api_prefix and
    # fetch_detection_rules for the full rationale (4.1.14 fix). Do NOT
    # special-case the literal 'default' here.
    endpoint = f"{base_url}/s/{space}/api/data_views/data_view/{data_view_id}"

    try:
        res = session.get(endpoint, timeout=10)
        if res.status_code != 200:
            log_debug(f"Data view lookup failed for rule '{rule.get('name', '-')}' ({data_view_id}) in space '{space}': {res.status_code}")
            return None

        data = res.json() if res.text else {}
        dv = data.get("data_view", {}) if isinstance(data, dict) else {}
        title = dv.get("title") or ""
        indices = [p.strip() for p in str(title).split(',') if p and p.strip()]
        if not indices:
            return None
        log_debug(f"Resolved data view indices for rule '{rule.get('name', '-')}' in space '{space}': {indices}")
        return {"id": str(data_view_id), "name": str(dv.get("name") or title), "indices": indices}
    except Exception as e:
        log_debug(f"Data view lookup exception for rule '{rule.get('name', '-')}' ({data_view_id}): {e}")
        return None

# ==========================================
# --- 2. INDEX MAPPINGS ---
# ==========================================

def flatten_properties(props, prefix=""):
    """Recursively flattens the Elasticsearch mapping properties."""
    fields = {}
    for k, v in props.items():
        field_name = f"{prefix}.{k}" if prefix else k
        if "properties" in v:
            fields.update(flatten_properties(v["properties"], field_name))
        else:
            fields[field_name] = v.get("type", "unknown")
    return fields


def _root(url) -> str:
    """A SIEM address as the paths are added to it: without the "/" it may have been saved with, which
    would double the slash, and Kibana and Elasticsearch serve nothing at a path that starts "//"."""
    return str(url or "").strip().rstrip("/")


def _no_such_index(res) -> bool:
    """Whether a 404 is Elasticsearch saying the index isn't there, rather than an address that serves
    nothing (Kibana's bare "Not Found"), which is an error, never an index pattern that matches nothing."""
    try:
        err = (res.json() or {}).get("error")
    except ValueError:
        return False
    return isinstance(err, dict) and err.get("type") == "index_not_found_exception"


def _es_get(session, base_url, es_direct_url, path, timeout=60):
    """GET an Elasticsearch path directly, or through the Kibana console proxy."""
    if es_direct_url:
        return session.get(f"{_root(es_direct_url)}{path}", verify=siem_verify(es_direct_url), timeout=timeout)
    return session.post(f"{_root(base_url)}/api/console/proxy", params={"path": path, "method": "GET"},
                        timeout=timeout)


def _es_post(session, base_url, es_direct_url, path, body, timeout=60):
    """POST ``body`` to an Elasticsearch path directly, or through the Kibana console proxy."""
    if es_direct_url:
        return session.post(f"{_root(es_direct_url)}{path}", json=body, verify=siem_verify(es_direct_url),
                            timeout=timeout)
    return session.post(f"{_root(base_url)}/api/console/proxy", params={"path": path, "method": "POST"},
                        json=body, timeout=timeout)


def fetch_field_caps(session, base_url, pattern, es_direct_url=None):
    """Ask the SIEM what an index pattern maps, in ONE call covering every matching index.

    Returns ``("ok", fields)``, ``("no_indices", {})`` when the pattern matches nothing,
    or ``("error", message)`` when the SIEM could not answer. ``fields`` maps a field name
    to ``[type, aggregatable, searchable, type_conflict]``. Used by the field catalogue
    (``app.services.mapping_catalogue``), which decides when to call it.
    """
    from urllib.parse import quote
    path = f"/{quote(pattern, safe='*,-:.')}/_field_caps"
    query = "?fields=*&ignore_unavailable=true&allow_no_indices=true"
    res = None
    # ``filters`` (skip metadata / object parents) needs Elasticsearch 7.13+; retry without it on a 400.
    for extra in ("&filters=-metadata,-parent", ""):
        res = _es_get(session, base_url, es_direct_url, path + query + extra)
        if res.status_code != 400:
            break
    if res.status_code == 404 and _no_such_index(res):
        return "no_indices", {}
    if res.status_code != 200:
        return "error", f"HTTP {res.status_code}"
    data = res.json() or {}
    if not data.get("indices"):
        return "no_indices", {}
    fields = {}
    for name, by_type in (data.get("fields") or {}).items():
        types = {t: i for t, i in (by_type or {}).items() if t != "unmapped" and not (i or {}).get("metadata_field")}
        if not types:
            continue
        primary = "keyword" if "keyword" in types else sorted(types)[0]
        infos = list(types.values())
        fields[name] = [
            primary,
            int(all(i.get("aggregatable") for i in infos)),
            int(all(i.get("searchable") for i in infos)),
            int(len(types) > 1),
        ]
    return "ok", fields


def make_field_caps_fetcher(session, base_url, es_direct_url=None):
    """A ``pattern -> (status, fields)`` callable for ``MappingCatalogue.ensure``."""
    return lambda pattern: fetch_field_caps(session, base_url, pattern, es_direct_url)


NEWEST_BATCH = 25       # searches per _msearch request: a request that times out loses no more than these
SEARCH_TIMEOUT = "30s"  # Elasticsearch stops each search after this and answers it timed out (best effort);
                        # the request's own 120 s read timeout stays as the backstop
TIMED_OUT = f"Elasticsearch stopped the search after {SEARCH_TIMEOUT} (timed out)"


def _msearch(session, base_url, es_direct_url, searches, answer):
    """Run ``searches`` (``(index pattern, body)``) as ``_msearch`` requests of ``NEWEST_BATCH``, through
    Kibana's console proxy or straight to Elasticsearch, and give each search's answer through
    ``answer`` (an answer dict -> its result), in order. An index pattern matching no index is
    allowed; a request that fails is ``("error", why)`` for each of its searches. Each search carries
    ``SEARCH_TIMEOUT``, so on a busy cluster a slow search answers timed out (``timed_out``, which each
    ``answer`` judges) rather than holding up the rest of its request until the read times out."""
    out = []
    for at in range(0, len(searches), NEWEST_BATCH):
        part = searches[at:at + NEWEST_BATCH]
        lines = []
        for pattern, body in part:
            lines.append(json.dumps({"index": pattern, "ignore_unavailable": True, "allow_no_indices": True}))
            lines.append(json.dumps({"timeout": SEARCH_TIMEOUT, **body}))
        data = ("\n".join(lines) + "\n").encode()
        headers = {"Content-Type": "application/x-ndjson"}
        try:
            if es_direct_url:
                res = session.post(f"{_root(es_direct_url)}/_msearch", data=data, headers=headers,
                                   verify=siem_verify(es_direct_url), timeout=120)
            else:
                res = session.post(f"{_root(base_url)}/api/console/proxy",
                                   params={"path": "/_msearch", "method": "POST"},
                                   data=data, headers=headers, timeout=120)
        except Exception as exc:   # noqa: BLE001 - reported per search; the sync goes on
            out += [("error", f"{type(exc).__name__}: {exc}")] * len(part)
            continue
        if res.status_code != 200:
            out += [("error", f"HTTP {res.status_code}")] * len(part)
            continue
        answers = (res.json() or {}).get("responses") or []
        out += [_answered(answers[i] if i < len(answers) else None) or answer(answers[i]) for i in range(len(part))]
    return out


def _answered(answer) -> Optional[tuple]:
    """An _msearch answer that is an error, or from an index pattern matching no index, as
    ``(status, value)``; None for one with results."""
    if not isinstance(answer, dict):
        return "error", "no answer"
    if answer.get("error"):
        err = answer["error"]
        return "error", str(err.get("reason") or err.get("type") or err)[:300] if isinstance(err, dict) else str(err)[:300]
    if not ((answer.get("_shards") or {}).get("total") or 0):
        return "no_indices", None
    return None


def fetch_index_exists(session, base_url, patterns, es_direct_url=None):
    """Whether each of ``patterns`` matches an index now, in order: True, False, or None when the SIEM
    couldn't say (an error for that pattern, or for the whole request). One ``_msearch`` of searches that
    read nothing, so a sync asks once about all the patterns it knows to match no index, not for each
    one's field caps. Used by the field catalogue (``MappingCatalogue.ensure``'s ``exists``)."""
    found = _msearch(session, base_url, es_direct_url,
                     [(pattern, {"size": 0, "track_total_hits": False, "terminate_after": 1}) for pattern in patterns],
                     lambda _answer: ("ok", None))
    return [None if status == "error" else status != "no_indices" for status, _value in found]


def make_index_exists_fetcher(session, base_url, es_direct_url=None):
    """A ``patterns -> [True | False | None]`` callable for ``MappingCatalogue.ensure``."""
    return lambda patterns: fetch_index_exists(session, base_url, patterns, es_direct_url)


def _newest_answer(answer: dict):
    """One _msearch answer (``fetch_newest_events``) with results, as (status, value). One that timed out
    may have missed the newest event: an error, so the pattern keeps its last answer and is asked again."""
    if answer.get("timed_out"):
        return "error", TIMED_OUT
    hits = (answer.get("hits") or {}).get("hits") or []
    value = (hits[0].get("sort") or [None])[0] if hits else None
    if value is None:
        return "no_events", None
    try:
        return "ok", datetime.fromtimestamp(float(value) / 1000, tz=timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError, OverflowError, OSError):
        return "error", f"not a date: {str(value)[:40]}"


RESOLVE_WORKERS = 10     # index patterns resolved at once (_resolve/index reads the cluster's list: cheap)


def _resolve_targets(session, base_url, es_direct_url, patterns) -> Dict[str, Optional[List[str]]]:
    """What a search on each index pattern searches, as Elasticsearch expands it for a search
    (``_resolve/index``): ``{pattern: [data stream, alias or index]}``, a data stream or alias in place
    of its own indexes, [] when it matches nothing. None for a pattern it can't say (a remote cluster's,
    date math, or a request that failed): that one is searched itself, as before."""
    from urllib.parse import quote

    def one(pattern):
        if any(c in pattern for c in ":<,"):
            return pattern, None
        try:
            res = _es_get(session, base_url, es_direct_url,
                          f"/_resolve/index/{quote(pattern, safe='*-.')}?ignore_unavailable=true&allow_no_indices=true")
            if res.status_code == 404 and _no_such_index(res):
                return pattern, []
            if res.status_code != 200:
                return pattern, None
            data = res.json() or {}
        except Exception:   # noqa: BLE001 - the pattern is searched itself
            return pattern, None
        streams, aliases = data.get("data_streams") or [], data.get("aliases") or []
        covered = {i for d in streams for i in d.get("backing_indices") or []} | {i for a in aliases for i in a.get("indices") or []}
        indices = [i["name"] for i in data.get("indices") or []
                   if i.get("name") not in covered and "closed" not in (i.get("attributes") or [])]
        return pattern, sorted({*(d["name"] for d in streams), *(a["name"] for a in aliases), *indices})

    patterns = list(dict.fromkeys(patterns))
    if not patterns:
        return {}
    with ThreadPoolExecutor(max_workers=min(RESOLVE_WORKERS, len(patterns))) as pool:
        return dict(pool.map(one, patterns))


def _newest_search(field: str) -> dict:
    return {"size": 1, "_source": False, "track_total_hits": False, "query": {"range": {field: {"lte": "now+5m"}}},
            "sort": [{field: {"order": "desc", "unmapped_type": "date", "numeric_type": "date"}}]}


def _newest_of(answers: list) -> tuple:
    """A pattern's newest event from those of what it covers, as a search on the pattern finds it: the
    newest of them; else an error, if one failed; else no events, where it has indexes; else no index."""
    found = [value for status, value in answers if status == "ok"]
    if found:
        return "ok", max(found)
    failed = next((a for a in answers if a[0] == "error"), None)
    if failed:
        return failed
    return ("no_events", None) if any(status == "no_events" for status, _v in answers) else ("no_indices", None)


def fetch_newest_events(session, base_url, items, es_direct_url=None):
    """The newest event of each ``(index pattern, timestamp field)`` in ``items``, in order:
    ``("ok", naive UTC datetime)``, ``("no_events", None)`` when the pattern's indexes hold no event with
    that field, ``("no_indices", None)`` when it matches no index, or ``("error", message)``. Each
    search sorts by the field and returns one hit, which Elasticsearch answers from the field's index
    without reading the events. An event dated more than five minutes ahead is left out, so one from a
    device with a wrong clock doesn't hide a source that has stopped. Used by Rule Monitoring's
    newest-event check (``app.services.data_freshness``).

    Asked once for each data stream, alias or index the patterns cover (``_per_target``), not once per
    pattern: patterns that overlap (logs-*, logs-endpoint.*, logs-windows.*) made Elasticsearch search
    the same shards again for each, and on a busy cluster every shard asked costs. A pattern's answer is
    the newest of what it covers (``_newest_of``), as a search on it would find."""
    return _per_target(session, base_url, es_direct_url, items, _newest_search, _newest_answer, _newest_of)


def _per_target(session, base_url, es_direct_url, items, search, answer, combine) -> list:
    """Ask about ``items`` (tuples starting with an index pattern) once for each data stream, alias or
    index the patterns cover (``_resolve_targets``), whichever patterns cover it, and answer each item
    from those of what its pattern covers (``combine``). A pattern Elasticsearch can't resolve is
    searched itself, as it always was. ``search(*rest)`` is the search body for an item's other values,
    ``answer`` reads one search's answer; ``_msearch``, one per ``NEWEST_BATCH`` searches."""
    items = [tuple(i) for i in items]
    if not items:
        return []
    covers = _resolve_targets(session, base_url, es_direct_url, [i[0] for i in items])
    asked = list(dict.fromkeys(  # in the patterns' order, so one searched itself is asked as it always was
        target for i in items
        for target in ([i] if covers.get(i[0]) is None else [(t, *i[1:]) for t in covers[i[0]]])))
    answers = dict(zip(asked, _msearch(session, base_url, es_direct_url, [(t[0], search(*t[1:])) for t in asked],
                                       answer)))
    return [answers[i] if covers.get(i[0]) is None else combine([answers[(t, *i[1:])] for t in covers[i[0]]])
            for i in items]


def make_newest_events_fetcher(session, base_url, es_direct_url=None):
    """An ``items -> answers`` callable for ``DataFreshness.ensure``."""
    return lambda items: fetch_newest_events(session, base_url, items, es_direct_url)


FIELD_DATA_DAYS = 7     # how far back an event with a value in a field counts (Rule Monitoring, #72)


def _field_data_search(ts: str, field: str) -> dict:
    return {"size": 0, "terminate_after": 1, "track_total_hits": True,
            "query": {"bool": {"filter": [{"range": {ts: {"gte": f"now-{FIELD_DATA_DAYS}d", "lte": "now+5m"}}},
                                          {"exists": {"field": field}}]}}}


def _field_data_answer(answer: dict) -> tuple:
    """Has data once any event was found, timed out or not; none found in a search that timed out is an
    error, not empty."""
    if int(((answer.get("hits") or {}).get("total") or {}).get("value") or 0):
        return "has_data", None
    return ("error", TIMED_OUT) if answer.get("timed_out") else ("empty", None)


def _field_data_of(answers: list) -> tuple:
    """A pattern's answer from those of what it covers, as a search on the pattern finds it: has data
    if any of them has; else an error, if one failed; else empty, where it has indexes; else no index."""
    if any(status == "has_data" for status, _v in answers):
        return "has_data", None
    failed = next((a for a in answers if a[0] == "error"), None)
    if failed:
        return failed
    return ("empty", None) if any(status == "empty" for status, _v in answers) else ("no_indices", None)


def fetch_field_data(session, base_url, items, es_direct_url=None):
    """Whether any event of the last ``FIELD_DATA_DAYS`` has a value in each ``(index pattern, timestamp
    field, field)`` of ``items``, in order: ``("has_data", None)``, ``("empty", None)``, ``("no_indices",
    None)`` or ``("error", message)``. Each search stops at the first such event on each shard, and one
    for a field no event has a value in is answered from the field's index alone, so it stays cheap on
    large data. Asked once for each data stream, alias or index the patterns cover, as the newest events
    are (``_per_target``): overlapping patterns searched the same shards again for every field. Used by
    Rule Monitoring's fields-with-no-data check (``data_freshness.FieldData``)."""
    return _per_target(session, base_url, es_direct_url, items, _field_data_search, _field_data_answer, _field_data_of)


def make_field_data_fetcher(session, base_url, es_direct_url=None):
    """An ``items -> answers`` callable for ``FieldData.ensure``."""
    return lambda items: fetch_field_data(session, base_url, items, es_direct_url)


INGEST_SAMPLE = 1000    # events per shard the ingest delay is measured on (Rule Monitoring, #73)
_DELAY_SCRIPT = ("if (doc.containsKey('event.ingested') && doc.containsKey('@timestamp') && doc['event.ingested'].size() > 0 "
                 "&& doc['@timestamp'].size() > 0) { emit(doc['event.ingested'].value.toInstant().toEpochMilli() "
                 "- doc['@timestamp'].value.toInstant().toEpochMilli()); }")


def _delay_answer(answer: dict):
    if answer.get("timed_out"):            # measured on part of the sample only
        return "error", TIMED_OUT
    sample = (answer.get("aggregations") or {}).get("sample") or {}
    count = int((sample.get("n") or {}).get("value") or 0)
    p95 = ((sample.get("delay") or {}).get("values") or {}).get("95.0")
    return ("ok", (int(p95), count)) if count and p95 is not None else ("no_sample", None)


def fetch_ingest_delay(session, base_url, patterns, es_direct_url=None):
    """How late events reach each of ``patterns``, in order: ``("ok", (p95 ms, events measured))``, the
    95th percentile of event.ingested minus @timestamp over events that arrived in the last hour;
    ``("no_sample", None)`` when none did with both fields, ``("no_indices", None)`` or ``("error",
    message)``. Measured on at most ``INGEST_SAMPLE`` events per shard, so it stays cheap on large data.
    Used by Rule Monitoring's ingest delay check (``data_freshness.IngestDelay``)."""
    return _msearch(session, base_url, es_direct_url, [(pattern, {
        "size": 0, "track_total_hits": False,
        "query": {"bool": {"filter": [{"range": {"event.ingested": {"gte": "now-1h"}}}, {"exists": {"field": "@timestamp"}}]}},
        "runtime_mappings": {"tide_ingest_delay_ms": {"type": "long", "script": {"source": _DELAY_SCRIPT}}},
        "aggs": {"sample": {"sampler": {"shard_size": INGEST_SAMPLE}, "aggs": {
            "delay": {"percentiles": {"field": "tide_ingest_delay_ms", "percents": [95]}},
            "n": {"value_count": {"field": "tide_ingest_delay_ms"}}}}}}) for pattern in patterns],
        _delay_answer)


def make_ingest_delay_fetcher(session, base_url, es_direct_url=None):
    """A ``patterns -> answers`` callable for ``IngestDelay.ensure``."""
    return lambda patterns: fetch_ingest_delay(session, base_url, patterns, es_direct_url)


ALERT_DAYS = 90         # how far back each rule's alerts are counted (Rule Monitoring, #68)
ALERT_PAGES = 500       # composite pages of 1,000 (rule, day, status) buckets read at most per space


def fetch_alert_counts(kibana_url, api_key, space, days=ALERT_DAYS, session=None):
    """How many alerts each rule in ``space`` raised each day (UTC) of the last ``days``, by workflow
    status, through Kibana's alert search: ``{"ok": True, "rows": [(rule uuid, rule_id, date, status,
    alerts)]}``, or ``{"ok": False, "status": HTTP status or None, "error": why}``. A composite
    aggregation, read 1,000 buckets at a time, so a space with thousands of alerting rules doesn't hit
    Elasticsearch's limit on buckets. ``kibana.alert.rule.uuid`` tells apart two rules sharing a rule id."""
    composite = {"size": 1000, "sources": [
        {"uuid": {"terms": {"field": "kibana.alert.rule.uuid"}}},
        {"rule_id": {"terms": {"field": "kibana.alert.rule.rule_id", "missing_bucket": True}}},
        {"day": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day", "format": "yyyy-MM-dd"}}},
        {"status": {"terms": {"field": "kibana.alert.workflow_status", "missing_bucket": True}}}]}
    body = {"size": 0, "track_total_hits": False, "query": {"range": {"@timestamp": {"gte": f"now-{int(days)}d/d"}}},
            "aggs": {"counts": {"composite": composite}}}
    session = session or _new_session(api_key, kibana_url)
    url = f"{kibana_url.rstrip('/')}/s/{space}/api/detection_engine/signals/search"
    rows = []
    for _page in range(ALERT_PAGES):
        try:
            res = session.post(url, json=body, timeout=120)
        except Exception as exc:   # noqa: BLE001 - reported on the destination; the sync goes on
            return {"ok": False, "status": None, "error": f"{type(exc).__name__}: {exc}"}
        if res.status_code != 200:
            return {"ok": False, "status": res.status_code, "error": f"HTTP {res.status_code}: {res.text[:200]}"}
        agg = ((res.json() or {}).get("aggregations") or {}).get("counts") or {}
        for b in agg.get("buckets") or []:
            k = b.get("key") or {}
            rows.append((str(k.get("uuid") or ""), str(k.get("rule_id") or ""), str(k.get("day") or ""),
                         str(k.get("status") or "open"), int(b.get("doc_count") or 0)))
        if not agg.get("after_key") or len(agg.get("buckets") or []) < composite["size"]:
            return {"ok": True, "rows": rows}
        composite["after"] = agg["after_key"]
    return {"ok": True, "rows": rows, "truncated": True}


# Each alert's one outcome key, ``kind:value|case`` (rule tuning, R28): its closing reason when that is one
# the client maps (9.6), else its first outcome tag, else ``c:`` (its case decides); ``o:`` for an alert not
# closed. ``case`` is the latest closed of its cases (params.closed: case id → closed, epoch ms), or empty.
# Values are compared as rule_outcomes.norm compares them: lower case, letters and digits only.
_OUTCOME_SCRIPT = """
String n(def s) { StringBuilder b = new StringBuilder(); for (char ch : s.toString().toLowerCase().toCharArray()) {
  if (Character.isLetterOrDigit(ch)) { b.append(ch); } } return b.toString(); }
String c = ''; long best = -1L;
if (doc.containsKey('kibana.alert.case_ids')) { for (def id : doc['kibana.alert.case_ids']) {
  if (params.closed.containsKey(id)) { long t = ((Number) params.closed.get(id)).longValue(); if (t > best) { best = t; c = id; } } } }
def st = doc['kibana.alert.workflow_status'];
if (st.size() == 0 || st.value != 'closed') { emit('o:|' + c); return; }
if (doc.containsKey('kibana.alert.workflow_reason') && doc['kibana.alert.workflow_reason'].size() > 0
    && params.reasons.contains(n(doc['kibana.alert.workflow_reason'].value))) {
  emit('r:' + doc['kibana.alert.workflow_reason'].value + '|' + c); return; }
if (doc.containsKey('kibana.alert.workflow_tags')) { for (def t : doc['kibana.alert.workflow_tags']) {
  if (params.tags.contains(n(t))) { emit('t:' + t + '|' + c); return; } } }
emit('c:|' + c);
"""
OUTCOME_VALUES = 200    # tag and reason values listed for the client's mappings


def fetch_alert_outcomes(kibana_url, api_key, space, params, days=ALERT_DAYS, session=None):
    """What each rule's alerts in ``space`` turned out to be, per day (UTC) of the last ``days`` (rule tuning,
    R26), through Kibana's alert search: ``{"ok": True, "rows": [(rule uuid, date, outcome key, alerts)],
    "tags": {tag: closed alerts}, "reasons": {reason: closed alerts}}``, or ``{"ok": False, "status",
    "error"}``. It reads closed alerts and those in a case; a script gives each alert one key
    (``_OUTCOME_SCRIPT``, with ``params`` from ``rule_outcomes.script_params``), so an alert with several tags
    or cases counts once. A composite aggregation read 1,000 buckets at a time, as the counts are; the
    values found come with the first page."""
    composite = {"size": 1000, "sources": [
        {"uuid": {"terms": {"field": "kibana.alert.rule.uuid"}}},
        {"day": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day", "format": "yyyy-MM-dd"}}},
        {"outcome": {"terms": {"field": "tide_outcome"}}}]}
    closed = {"term": {"kibana.alert.workflow_status": "closed"}}
    body = {"size": 0, "track_total_hits": False,
            "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": f"now-{int(days)}d/d"}}}],
                               "should": [closed, {"exists": {"field": "kibana.alert.case_ids"}}],
                               "minimum_should_match": 1}},
            "runtime_mappings": {"tide_outcome": {"type": "keyword", "script": {"source": _OUTCOME_SCRIPT, "params": params}}},
            "aggs": {"outcomes": {"composite": composite},
                     "found": {"filter": closed, "aggs": {
                         "tags": {"terms": {"field": "kibana.alert.workflow_tags", "size": OUTCOME_VALUES}},
                         "reasons": {"terms": {"field": "kibana.alert.workflow_reason", "size": OUTCOME_VALUES}}}}}}
    session = session or _new_session(api_key, kibana_url)
    url = f"{kibana_url.rstrip('/')}/s/{space}/api/detection_engine/signals/search"
    out = {"ok": True, "rows": [], "tags": {}, "reasons": {}}
    for page in range(ALERT_PAGES):
        try:
            res = session.post(url, json=body, timeout=120)
        except Exception as exc:   # noqa: BLE001 - reported on the destination; the sync goes on
            return {"ok": False, "status": None, "error": f"{type(exc).__name__}: {exc}"}
        if res.status_code != 200:
            return {"ok": False, "status": res.status_code, "error": f"HTTP {res.status_code}: {res.text[:200]}"}
        aggs = (res.json() or {}).get("aggregations") or {}
        if page == 0:
            found = aggs.get("found") or {}
            for part in ("tags", "reasons"):
                out[part] = {str(b["key"]): int(b.get("doc_count") or 0) for b in (found.get(part) or {}).get("buckets") or []}
            body["aggs"].pop("found", None)
        agg = aggs.get("outcomes") or {}
        for b in agg.get("buckets") or []:
            k = b.get("key") or {}
            out["rows"].append((str(k.get("uuid") or ""), str(k.get("day") or ""), str(k.get("outcome") or ""),
                                int(b.get("doc_count") or 0)))
        if not agg.get("after_key") or len(agg.get("buckets") or []) < composite["size"]:
            return out
        composite["after"] = agg["after_key"]
    return {**out, "truncated": True}


CASE_PAGES = 100        # pages of 100 closed cases read at most per space


def fetch_closed_cases(kibana_url, api_key, space, days=ALERT_DAYS, session=None):
    """The Security cases of ``space`` closed in the last ``days`` (rule tuning, R27): ``{"ok": True,
    "cases": {id: {closed_at, tags, category, fields: {custom field key: value}}}, "fields": {key: label}}``
    or ``{"ok": False, "status", "error"}``. Only what an outcome could be read from is kept: never a
    title, description, comment or name. Needs Cases read on the key (403 without it)."""
    session = session or _new_session(api_key, kibana_url)
    prefix = _space_api_prefix(kibana_url.rstrip("/"), space)
    since = datetime.now(timezone.utc) - timedelta(days=int(days))
    cases, page = {}, 1
    while page <= CASE_PAGES:
        try:
            res = session.get(f"{prefix}/api/cases/_find", params={
                "owner": "securitySolution", "status": "closed", "sortField": "updatedAt", "sortOrder": "desc",
                "perPage": 100, "page": page}, timeout=60)
        except Exception as exc:   # noqa: BLE001 - reported on the destination; the sync goes on
            return {"ok": False, "status": None, "error": f"{type(exc).__name__}: {exc}"}
        if res.status_code != 200:
            try:
                why = (res.json() or {}).get("message") or res.text[:200]
            except ValueError:
                why = res.text[:200]
            return {"ok": False, "status": res.status_code, "error": f"HTTP {res.status_code}: {why}"}
        data = res.json() or {}
        found = data.get("cases") or []
        older = False
        for c in found:
            updated = c.get("updated_at") or c.get("closed_at") or ""
            try:
                if updated and datetime.fromisoformat(str(updated).replace("Z", "+00:00")) < since:
                    older = True
                    continue
            except ValueError:
                pass
            if c.get("id"):
                cases[str(c["id"])] = {"closed_at": c.get("closed_at"), "tags": [str(t) for t in c.get("tags") or []],
                                       "category": c.get("category") or None,
                                       "fields": {str(f.get("key")): f.get("value") for f in c.get("customFields") or []
                                                  if f.get("key")}}
        if older or not found or page * 100 >= int(data.get("total") or 0):
            break
        page += 1
    labels = {}
    try:
        conf = session.get(f"{prefix}/api/cases/configure", params={"owner": "securitySolution"}, timeout=30)
        if conf.status_code == 200:
            for c in conf.json() or []:
                for f in c.get("customFields") or []:
                    if f.get("key"):
                        labels[str(f["key"])] = str(f.get("label") or f["key"])
    except Exception:              # noqa: BLE001 - only the fields' labels are missing
        _logger.debug("Could not read the case custom fields of %s", space, exc_info=True)
    return {"ok": True, "cases": cases, "fields": labels}


EXCEPTION_READS = 8     # exception lists read at once


def fetch_exception_items(kibana_url, api_key, space, lists, session=None, failures=None):
    """Every item of each exception list in ``lists`` (``(list_id, namespace_type)``) the rules of
    ``space`` use (Rule Monitoring, #75): ``{(list_id, namespace_type): [item], or None when Kibana
    didn't give them all}``. One paged read per list, ``EXCEPTION_READS`` at once; a list that fails
    doesn't stop the others. ``failures``, a dict, is given why for each list that failed
    (``{key: errors.Failure}``, #116)."""
    session = session or _new_session(api_key, kibana_url)
    base = kibana_url.rstrip("/")

    def read(key):
        try:
            return _exception_list_entries(key[0], space, session, base, key[1])
        except Exception as exc:   # noqa: BLE001 - its last items stand; the sync goes on
            log_error(f"Could not read exception list {key[0]} in {space}: {type(exc).__name__}: {exc}")
            return None, errors.connection_failure("S", "Kibana", exc)

    keys = sorted(lists)
    if not keys:
        return {}
    with ThreadPoolExecutor(max_workers=min(EXCEPTION_READS, len(keys))) as pool:
        answers = dict(zip(keys, pool.map(read, keys)))
    if failures is not None:
        failures.update({key: why for key, (_items, why) in answers.items() if why is not None})
    return {key: items for key, (items, _why) in answers.items()}


def fetch_exception_lists(kibana_url, api_key, space, session=None):
    """The exception lists of ``space``, its own and those shared by every space, each without its
    items (name, description, type): ``{(list_id, namespace_type): list}``, or None when Kibana didn't
    give them all. One paged read for the space (the GitLab backup writes them, #90)."""
    session = session or _new_session(api_key, kibana_url)
    prefix = _space_api_prefix(kibana_url.rstrip("/"), space)
    out, page, per_page = {}, 1, 100
    while True:
        try:
            response = session.get(f"{prefix}/api/exception_lists/_find", params={
                "namespace_type": "single,agnostic", "per_page": per_page, "page": page})
        except Exception as exc:   # noqa: BLE001 - the last details stand; the sync goes on
            log_error(f"Could not list the exception lists in {space}: {type(exc).__name__}: {exc}")
            return None
        if response.status_code != 200:
            log_error(f"Could not list the exception lists in {space}: HTTP {response.status_code}")
            return None
        data = response.json() or {}
        for found in data.get("data") or []:
            if found.get("list_id"):
                out[(str(found["list_id"]), str(found.get("namespace_type") or "single"))] = found
        if not data.get("data") or page * per_page >= int(data.get("total") or 0):
            return out
        page += 1


# ==========================================
# --- 3. SCORING & FETCH ---
# ==========================================

def calculate_score(rule_data, weights=None):
    """Score one rule. The model and its version live in ``app.scoring``; ``weights`` are the client's points per check."""
    from app.scoring import score_rule
    return score_rule(rule_data, weights)


def _new_session(api_key, url):
    """Requests session for the SIEM at ``url`` (its TLS setting applies), sized for the parallel
    lookups below."""
    # NOTE (4.1.14 Fix 15): Do NOT add `Connection: close` here. Combined with a large thread pool it
    # caused TCP port exhaustion against the default urllib3 pool of 10, surfacing as
    # `urllib3.connectionpool is full` and SSL `Max retries exceeded` redirect storms. The
    # HTTPAdapter below sizes the pool to absorb the parallelism instead.
    session = TlsSession()
    adapter = requests.adapters.HTTPAdapter(pool_connections=25, pool_maxsize=25, max_retries=3)
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    session.headers.update({
        "kbn-xsrf": "true",
        "Authorization": f"ApiKey {api_key}",
        "Content-Type": "application/json",
    })
    session.verify = siem_verify(url)
    return session


class _Ahead:
    """A check's fetcher whose question is asked ahead: ``reads`` starts ``fetch`` on what ``check.ensure``
    will ask for ``wanted`` (``check.asks``), and when ``ensure`` asks exactly that, it gets that answer.
    Anything else it asks is fetched then, as is everything when the check can't say what it will ask.
    ``ms``: how long the read asked ahead took."""

    def __init__(self, reads, fetch, check, wanted):
        self._fetch = fetch
        asks = getattr(check, "asks", None)
        self._items = list(asks(wanted)) if callable(asks) else None
        self._read = reads.submit(fetch, self._items) if self._items else None

    def __call__(self, asked):
        if self._read is not None and list(asked) == self._items:
            return self._read.result()
        return self._fetch(asked)

    @property
    def ms(self) -> float:
        return self._read.ms if self._read is not None else 0.0


def _ahead(reads, fetch, check, wanted) -> _Ahead:
    return _Ahead(reads, fetch, check, wanted)


def _process_rules(session, base_url, all_rules, check_mappings=True, catalogue=None,
                   elasticsearch_url=None, force_catalogue=False, search_time_history=None, weights=None,
                   freshness=None, field_data=None, ingest_delay=None, reads=None, later=None):
    """Turn raw Kibana rule payloads into scored rows.

    Field checks read the SIEM's field catalogue; the SIEM is only asked about index
    patterns the catalogue does not know yet, that are older than its refresh window, or
    when ``force_catalogue`` is set. ``search_time_history`` maps ``(rule_id, space)`` to
    ``[(executed_at, ms), ...]`` (this SIEM's recent runs) for the search-time median.
    ``freshness`` (``app.services.data_freshness.DataFreshness``), when given, is asked for the
    newest event of every index pattern the rules search, by each timestamp field they use;
    ``field_data`` (``FieldData``) whether recent events have a value in each field enabled rules
    match on that their index patterns map (refreshed as ``force_catalogue`` says, else daily);
    ``ingest_delay`` (``IngestDelay``) how late events reach each pattern enabled rules search by @timestamp.
    None of the three changes a rule's score. ``later``, a list: they are not asked now, but put on
    it as one callable (taking the sync's side-by-side ``reads``), for the sync's second stage, the
    checks, so the rules are saved first; without it they are asked before this returns.
    """
    from app.services import sync_runs
    from app.services.mapping_catalogue import MappingCatalogue
    if check_mappings and catalogue is None:
        catalogue = MappingCatalogue(None, "")
    search_time_history = search_time_history or {}

    # --- Batch data view resolution: resolve all data-view rules in parallel ---
    dv_tasks = []
    for i, r in enumerate(all_rules):
        has_explicit_index = r.get('index') and len(r.get('index', [])) > 0
        if not has_explicit_index and (r.get('data_view_id') or r.get('dataViewId')):
            dv_tasks.append((i, r.get('space_id', 'default'), r))

    dv_results = {}
    _t_step = _time.perf_counter()
    if dv_tasks:
        workers = min(10, len(dv_tasks))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(get_data_view, session, base_url, space, rule): idx
                for idx, space, rule in dv_tasks
            }
            for fut in as_completed(futures):
                rule_idx = futures[fut]
                try:
                    dv_results[rule_idx] = fut.result()
                except Exception:
                    dv_results[rule_idx] = None
        log_info(f"[perf] Resolved {len(dv_tasks)} data view lookups in parallel")
        views = {str(r.get('data_view_id') or r.get('dataViewId')) for _i, _s, r in dv_tasks}
        sync_runs.timed("Data views", (_time.perf_counter() - _t_step) * 1000,
                        f"{len(dv_tasks)} rule(s), {len(views)} data view(s)")

    # A rule with no index patterns and no data view searches its space's default security indexes
    # (#129): read once per space that has one, and its fields are checked there.
    default_index: Dict[str, list] = {}
    if check_mappings and session is not None:
        default_spaces = sorted({str(r.get('space_id') or 'default') for r in all_rules if needs_default_index(r)})
        if default_spaces:
            with sync_runs.step("Space default indexes", f"{len(default_spaces)} space(s)"):
                for space in default_spaces:
                    found = fetch_default_index(session, base_url, space)
                    if found:
                        default_index[space] = found

    _t_own = _time.perf_counter()      # TIDE's own work on the rules (fields, checks, scores), timed apart from the calls
    rule_meta_list = []
    wanted_patterns = set()
    wanted_newest: Dict[str, set] = {}     # index pattern -> the timestamp fields rules search it by
    wanted_delay: set = set()              # index patterns enabled rules search by @timestamp
    for i, r in enumerate(all_rules):
        query = r.get('query', '')
        language = normalize_rule_language(r.get('language', 'kuery'))
        # Last execution: its search duration feeds the search-time median.
        sample = None
        try:
            last_exec = (r.get('execution_summary', {}) or {}).get('last_execution', {}) or {}
            ms = int((last_exec.get('metrics', {}) or {}).get('total_search_duration_ms', 0) or 0)
            if ms > 0 and last_exec.get('date'):
                sample = {"rule_id": r.get('id') or r.get('rule_id'), "space": r.get('space_id', 'default'),
                          "executed_at": str(last_exec['date']), "search_ms": ms}
        except Exception:
            sample = None
        indices = r.get('index', []) or []
        data_view = None if indices else dv_results.get(i)   # resolved in parallel above
        if data_view:
            indices = data_view["indices"]
        if language == "esql":
            esql_indices = get_esql_index(query)
            if esql_indices:
                indices = esql_indices
        defaults = default_index.get(str(r.get('space_id') or 'default')) if needs_default_index(r) else None
        r.pop(DEFAULT_INDEX_NOTE, None)
        if not indices and not data_view and defaults:
            indices = defaults
            r[DEFAULT_INDEX_NOTE] = list(defaults)

        clean_indices = [str(i).strip() for i in indices if i and str(i).strip().lower() not in IGNORED_INDICES]
        threat_indices, threat_fields = [], set()

        # Convert data-view-backed rules to concrete index patterns at pull
        # time. ``data_view_id`` is a Kibana-space-scoped object — copying
        # a rule that still carries one into another space (promotion)
        # references a data view that doesn't exist there, and the rule
        # fails to run. Persisting resolved ``index`` onto the raw payload
        # here means every downstream consumer (mapping, promotion,
        # preview) sees a portable index list instead of a dangling
        # data_view_id. TIDE keeps a note of the data view (``DATA_VIEW_NOTE``): Kibana searches
        # it, not the patterns, so the Edit form shows it and a save is checked against it.
        if data_view and clean_indices:
            r['index'] = clean_indices
            r[DATA_VIEW_NOTE] = {"id": data_view["id"], "name": data_view["name"]}
            r.pop('data_view_id', None)
            r.pop('dataViewId', None)

        # Kibana searches by the rule's timestamp override, falling back to @timestamp for events without it.
        override = str(r.get('timestamp_override') or '').strip()
        by_timestamp = not override or override in ('-', '@timestamp')
        for p in clean_indices:
            if not p.startswith(('_', '-')):
                wanted_newest.setdefault(p, {'@timestamp'}).update([] if by_timestamp else [override])
                if by_timestamp and r.get('enabled'):        # how late its events arrive matters to it
                    wanted_delay.add(p)

        fields, created, optional = set(), set(), set()
        if check_mappings:
            if language in ["kuery", "lucene"]:
                fields = extract_kuery_lucene(query)
            elif language == "esql":
                fields, created = _esql_names(query)
            elif language == "eql":
                fields, optional = extract_eql(query)[0], eql_optional_fields(query)

            # UI-built rules can have an empty ``query`` and put every
            # selection criterion into ``filters`` (the rule named
            # ``'host rules '`` is the canonical repro — see CHANGELOG
            # 4.1.18). Always union filter-derived fields into the
            # mapping set, regardless of query language, so those rules
            # are validated the same way as standard query rules.
            filter_fields = extract_filter_fields(r.get("filters"))
            if filter_fields:
                fields = fields | filter_fields
            # An indicator match rule matches on its threat mapping: each entry's field in the rule's
            # own indexes, and its indicator field (``value``) in the indicator indexes. Its query is
            # often only "field.*:*", which names no field at all.
            if r.get('type') == 'threat_match':
                entries = [e for m in r.get('threat_mapping') or [] if isinstance(m, dict)
                           for e in m.get('entries') or [] if isinstance(e, dict)]
                fields = fields | {str(e['field']) for e in entries if e.get('field')}
                threat_fields = {str(e['value']) for e in entries if e.get('value')}
                threat_indices = [str(i).strip() for i in r.get('threat_index') or []
                                  if i and str(i).strip().lower() not in IGNORED_INDICES]
            wanted_patterns.update(
                p for p in clean_indices + threat_indices if not p.startswith(('_', '-')) and p.lower() not in IGNORED_INDICES
            )

        rule_meta_list.append({"raw": r, "fields": fields, "created": created, "optional": optional,
                               "indices": clean_indices, "sample": sample,
                               "threat_indices": threat_indices, "threat_fields": threat_fields})

    own_ms = (_time.perf_counter() - _t_own) * 1000
    if check_mappings and wanted_patterns:
        t0 = _time.perf_counter()
        stats = catalogue.ensure(wanted_patterns, make_field_caps_fetcher(session, base_url, elasticsearch_url),
                                 force=force_catalogue,
                                 exists=make_index_exists_fetcher(session, base_url, elasticsearch_url))
        absent = stats.get("absent", 0)     # known to match no index, and asked about in one request
        log_info(f"[perf] Field catalogue: {stats['cached']} cached, {stats['refreshed']} fetched, "
                 f"{absent} still without an index, {stats['failed']} failed of {stats['patterns']} index patterns")
        sync_runs.timed("Field catalogue", (_time.perf_counter() - t0) * 1000,
                        f"{stats['refreshed']} asked, {stats['cached']} kept, "
                        + (f"{absent} still match no index, " if absent else "")
                        + f"{stats['failed']} failed of {stats['patterns']} index patterns")

    _t_own = _time.perf_counter()
    processed_rules = []
    wanted_fields: Dict[tuple, set] = {}    # (index pattern, timestamp field) -> fields enabled rules match on there
    for meta in rule_meta_list:
        r = meta["raw"]
        rule_language = normalize_rule_language(r.get('language', 'kuery'))
        space_id = r.get('space_id', 'default')

        # Fields the rule groups, suppresses or highlights on live outside its query but still have to exist.
        suppression = r.get('alert_suppression', {})
        aggregate_fields = list(suppression.get('group_by', []) or []) if isinstance(suppression, dict) else []
        threshold = r.get('threshold')
        if isinstance(threshold, dict):
            tf = threshold.get('field')
            aggregate_fields += [tf] if isinstance(tf, str) else list(tf or [])
        new_terms = r.get('new_terms_fields')
        if isinstance(new_terms, list):
            aggregate_fields += new_terms
        aggregate_fields = [str(f) for f in aggregate_fields if f]

        # Extract investigation/highlighted fields (alert suppression is NOT a highlight).
        investigation_fields_obj = r.get('investigation_fields', {})
        investigation_fields = (investigation_fields_obj.get('field_names', []) or []
                                if isinstance(investigation_fields_obj, dict) else [])
        highlighted_str = ",".join(investigation_fields) if investigation_fields else "-"

        results, field_facts, aux_facts = [], None, {}
        if check_mappings:
            field_facts, results = catalogue.check(meta["indices"], meta["fields"])
            # A field no index maps that the rule doesn't need: an optional EQL field (``?field``),
            # searched as null, or a KQL or Lucene OR alternative the query matches without (#128).
            # Its lines show N/A, saying which: it is neither missing nor marked down. Mapped, it is
            # checked as any other field.
            missing = {f for f in meta["fields"] if (field_facts.get(f) or {}).get("state") == MISSING}
            needed = set(extract_filter_fields(r.get("filters"))) | set(aggregate_fields) | set(meta["threat_fields"])
            not_needed = {f: "optional" for f in meta["optional"] if (field_facts.get(f) or {}).get("state") != FOUND}
            if rule_language in ("kuery", "lucene") and missing:
                not_needed.update({f: "alternative" for f in
                                   query_alternative_fields(r.get('query', ''), missing, rule_language) - needed})
            if not_needed:
                results = [(row[0], row[1], NOT_NEEDED, not_needed[row[1]]) if row[1] in not_needed else row
                           for row in results]
                field_facts = {f: v for f, v in field_facts.items() if f not in not_needed}
            if meta["threat_fields"]:
                threat_facts, threat_rows = catalogue.check(meta["threat_indices"], meta["threat_fields"])
                results = list(results) + list(threat_rows)
                field_facts = {**threat_facts, **field_facts}
            # A column an ES|QL query makes itself (a STATS count, an EVAL) is on its alerts, so it can be
            # highlighted or grouped on though no index has it: it is not looked up, so never missing.
            aux = (set(aggregate_fields) | {str(f) for f in investigation_fields}) - meta["created"]
            if r.get('timestamp_override') == 'event.ingested':
                aux.add('event.ingested')
            aux_facts, _ = catalogue.check(meta["indices"], aux - set(meta["fields"]))
            aux_facts.update({f: v for f, v in field_facts.items() if f in aux})
            # Fields an enabled rule matches on that its own index patterns map: do recent events fill them?
            if field_data is not None and r.get('enabled'):
                override = str(r.get('timestamp_override') or '').strip()
                ts = override if override and override not in ('-', '@timestamp') else '@timestamp'
                for idx, field, has, *_x in results:
                    if has == "Yes" and idx in meta["indices"]:
                        wanted_fields.setdefault((idx, ts), set()).add(field)

        # Search-time median: this run plus the recent runs TIDE has already recorded.
        key = ((r.get('id') or r.get('rule_id')), space_id)
        runs = dict(search_time_history.get(key, []))
        if meta["sample"]:
            runs.setdefault(meta["sample"]["executed_at"], meta["sample"]["search_ms"])
        search_times = [ms for _, ms in sorted(runs.items(), reverse=True)]

        threats = r.get('threat', [])
        mitre_ids = []
        tactics = []
        techniques = []
        if isinstance(threats, list):
            for t in threats:
                if not isinstance(t, dict):
                    continue
                if 'tactic' in t:
                    tactics.append(t['tactic'].get('name', ''))
                # A technique and its sub-techniques (T1059 › T1059.001), as Kibana nests them; each
                # counted once, though the rule lists it under several tactics.
                for tech in t.get('technique') or []:
                    for item in [tech, *((tech or {}).get('subtechnique') or [])]:
                        if not isinstance(item, dict):
                            continue
                        if item.get('id') and item['id'] not in mitre_ids:
                            mitre_ids.append(item['id'])
                        label = f"{item.get('id')} {item.get('name')}"
                        if label not in techniques:
                            techniques.append(label)

        rule_data = {
            "rule_id": r.get('rule_id'),
            "name": r.get('name'),
            "enabled": r.get('enabled'),
            "author_str": str(r.get('author', [])),
            "severity": r.get('severity'),
            "risk_score": r.get('risk_score'),
            "timestamp_override": r.get('timestamp_override', "-"),
            "note_exists": "Yes" if r.get('note') else "-",
            "note": r.get('note', ''),
            "tactics": ",".join(tactics),
            "techniques": ",".join(techniques),
            "highlighted_str": highlighted_str,
            "highlight_fields": list(investigation_fields),
            "aggregate_fields": aggregate_fields,
            "search_time": search_times[0] if search_times else 0,
            "search_times_ms": search_times,
            "search_sample": meta["sample"],
            "language": rule_language,
            "indices": meta["indices"],
            "fields": list(meta["fields"]),
            "results": results,
            "field_facts": field_facts,
            "aux_facts": aux_facts,
            "query": r.get('query', ''),
            "mitre_ids": list(set(mitre_ids)),
            "raw_data": r,
            "space_id": space_id,
        }
        calculate_score(rule_data, weights)
        rule_data.pop("field_facts", None)
        rule_data.pop("aux_facts", None)
        processed_rules.append(rule_data)
    sync_runs.timed("Rule fields and scores", own_ms + (_time.perf_counter() - _t_own) * 1000,
                    f"{len(processed_rules)} rules, worked out by TIDE")

    def data_checks(reads=None):
        """The newest events, the ingest delay and the fields with data (Rule Monitoring), asked of
        Elasticsearch and kept. The first two need nothing from each other, so both are asked for at once
        (side_by_side) and kept in the order they always were; one read at a time, each is asked for
        only when its turn comes."""
        from app.services import side_by_side
        reads = reads or side_by_side.ONE_AT_A_TIME
        newest_fetch = delay_fetch = None
        if freshness is not None and wanted_newest:
            newest_fetch = _ahead(reads, make_newest_events_fetcher(session, base_url, elasticsearch_url), freshness,
                                  wanted_newest)
        if ingest_delay is not None and wanted_delay:
            delay_fetch = _ahead(reads, make_ingest_delay_fetcher(session, base_url, elasticsearch_url), ingest_delay,
                                 wanted_delay)
        if freshness is not None and wanted_newest:
            t0 = _time.perf_counter()
            stats = freshness.ensure(wanted_newest, newest_fetch)
            took = max((_time.perf_counter() - t0) * 1000, newest_fetch.ms)      # the read's own time, when asked ahead
            log_info(f"[perf] Newest events: {stats['cached']} cached, {stats['checked']} of {stats['searches']} searches "
                     f"answered, {stats['failed']} failed, in {took:.0f}ms")
            sync_runs.timed("Newest events", took,
                            f"{stats['checked']} of {stats['searches']} searches answered, {stats['cached']} kept, "
                            f"{stats['failed']} failed")
        if ingest_delay is not None and wanted_delay:
            t0 = _time.perf_counter()
            stats = ingest_delay.ensure(wanted_delay, delay_fetch)
            took = max((_time.perf_counter() - t0) * 1000, delay_fetch.ms)
            log_info(f"[perf] Ingest delay: {stats['checked']} of {stats['searches']} index patterns measured, "
                     f"{stats['failed']} failed, in {took:.0f}ms")
            sync_runs.timed("Ingest delay", took,
                            f"{stats['checked']} of {stats['searches']} index patterns measured, {stats['failed']} failed")
        if field_data is not None and wanted_fields:
            t0 = _time.perf_counter()
            stats = field_data.ensure(wanted_fields, make_field_data_fetcher(session, base_url, elasticsearch_url),
                                      force=force_catalogue)
            log_info(f"[perf] Fields with data: {stats['cached']} cached, {stats['checked']} of {stats['searches']} searches "
                     f"answered, {stats['failed']} failed, in {(_time.perf_counter() - t0) * 1000:.0f}ms")
            sync_runs.timed("Fields with data", (_time.perf_counter() - t0) * 1000,
                            f"{stats['checked']} of {stats['searches']} searches answered, {stats['cached']} kept, "
                            f"{stats['failed']} failed")

    if later is None:
        data_checks(reads)
    else:
        later.append(data_checks)
    return processed_rules


_SAVED_OBJECT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def fetch_single_rule(kibana_url, api_key, space, rule_id, catalogue=None, elasticsearch_url=None,
                      force_catalogue=True, search_time_history=None, weights=None, freshness=None, field_data=None,
                      ingest_delay=None):
    """Fetch and score ONE rule from its SIEM, without listing the space; with ``freshness``, also
    check the newest event of each of its index patterns.

    Returns a one-row DataFrame, or ``None`` when Kibana says the rule does not exist.
    Raises on any network or HTTP failure so an outage is never mistaken for a deleted rule.
    """
    base_url = kibana_url.rstrip('/')
    session = _new_session(api_key, kibana_url)
    endpoint = f"{base_url}/s/{space}/api/detection_engine/rules"
    rule = None
    # Kibana's saved-object id is always a UUID, and Kibana refuses (400) anything else as an id.
    # A rule_id of your own ("acme-k8s-001") is therefore looked up only as a rule_id. Asking for
    # it as an id first made this call fail, so a rule just moved or copied never reached TIDE and
    # could not be linked.
    params = ("id", "rule_id") if _SAVED_OBJECT_ID.match(str(rule_id)) else ("rule_id",)
    for param in params:
        res = session.get(endpoint, params={param: rule_id}, timeout=60)
        if res.status_code == 200:
            rule = res.json()
            break
        if res.status_code == 404 or (param == "id" and res.status_code == 400):
            continue
        raise KibanaError(errors.Failure(errors.answer_code("S", res.status_code),
                                         f"Kibana returned HTTP {res.status_code} for space '{space}'"))
    if not isinstance(rule, dict) or not rule:
        return None
    rule['space_id'] = rule.get('space_id') or space
    rows = _process_rules(session, base_url, [rule], True, catalogue, elasticsearch_url,
                          force_catalogue, search_time_history, weights, freshness, field_data, ingest_delay)
    return pd.DataFrame(rows)


def _object_key(rule: dict) -> str:
    """A fetched rule's Kibana saved-object id: unique per rule, unlike ``rule_id``, which Kibana
    lets two rules share (a custom copy under Elastic's id, and Elastic's prebuilt install)."""
    return str(rule.get("id") or rule.get("rule_id") or "")


def _preferred(rules: list) -> dict:
    """Of rules sharing one rule_id, the one TIDE keeps, the same at every sync: Elastic's prebuilt
    install, else the oldest."""
    from app.services.rule_origins import is_prebuilt
    return min(rules, key=lambda r: (not is_prebuilt(r), str(r.get("created_at") or ""), _object_key(r)))


def fetch_detection_rules(kibana_url, api_key, spaces, check_mappings=True, catalogue=None,
                          elasticsearch_url=None, force_catalogue=False, search_time_history=None,
                          weights=None, siem_label="", freshness=None, field_data=None,
                          ingest_delay=None, reads=None, later=None):
    """Fetch detection rules from a single SIEM's Kibana instance.

    All connection parameters are mandatory and resolved per-tenant from
    ``siem_inventory`` / ``client_siem_map``.

    Args:
        kibana_url: Base Kibana URL for this SIEM (from ``siem_inventory.kibana_url``).
        api_key: Kibana API key (from ``siem_inventory.api_token_enc``).
        spaces: List of Kibana spaces to fetch rules from for this SIEM.
        check_mappings: When True, check the rules' fields against the SIEM's field catalogue.
        catalogue: ``MappingCatalogue`` for this SIEM (default: an in-memory one).
        elasticsearch_url: Optional direct Elasticsearch URL (from
            ``siem_inventory.elasticsearch_url``) used to bypass the Kibana
            console proxy when fetching index mappings.
        force_catalogue: Refresh every index pattern in the catalogue, not just new or stale ones.
        search_time_history: ``{(rule_id, space): [(executed_at, ms), ...]}`` recent runs for the
            search-time median.
        weights: the client's points per scoring check (defaults when omitted).
        siem_label: the SIEM's name, for log messages.
        freshness: ``DataFreshness`` for this SIEM: check the newest event of each index pattern
            the rules search (Rule Monitoring). Not checked when omitted.
        field_data: ``FieldData`` for this SIEM: check recent events fill the fields enabled rules
            match on (Rule Monitoring). Not checked when omitted.
        ingest_delay: ``IngestDelay`` for this SIEM: measure how late events reach the index patterns
            enabled rules search by @timestamp (Rule Monitoring). Not measured when omitted.
        reads: ``side_by_side.Reads``: the pages of rules, the newest events and the ingest delay are
            asked for through it, so several at once when it allows. One after another when omitted.
        later: a list: the newest events, ingest delay and fields with data are put on it to ask
            once the rules are saved (the sync's checks stage; ``_process_rules``), not asked now.
    """
    if not kibana_url or not api_key:
        log_error("fetch_detection_rules: kibana_url and api_key are required")
        return pd.DataFrame()

    base_url = kibana_url.rstrip('/')
    session = _new_session(api_key, kibana_url)

    spaces = [s.strip() for s in (spaces or []) if s and s.strip()]
    if not spaces:
        spaces = ['default']

    all_rules = []

    # Per-call diagnostics: { space: {"total", "fetched", "returned", "complete", "rule_ids",
    # "duplicates"} } (see last_sync_diagnostics). Stashed on the module so the
    # sync orchestrator can decide whether the subtractive-delete pass is safe
    # to run. See app/services/sync.py for the consumer.
    diagnostics: dict = {}

    PAGE_SIZE = 100           # Lowered from 1000 (Kibana documented max) to
                              # keep per-page response construction well under
                              # the 60s timeout on slow / large-rule-set
                              # Kibanas. More pages, but each page completes
                              # before the proxy / Kibana stalls.
    # Unsorted, Kibana lists rules in the order Elasticsearch last wrote their saved objects, and
    # every run of a rule rewrites its object: a rule that runs while the pages are read moves to
    # the end, so it comes back twice and the rule after it is skipped (9-59 of ~2,000 per pass with
    # ~950 rules enabled). A rule's creation time never changes, so sorting by it keeps each rule
    # on one page.
    PAGE_ORDER = {"sort_field": "created_at", "sort_order": "asc"}
    MAX_PAGE_RETRIES = 3
    BACKOFF_S = (0.5, 1.0, 2.0)

    from app.services import side_by_side, sync_runs
    reads = reads or side_by_side.ONE_AT_A_TIME

    def find_endpoint(space):
        # Always use /s/{space}/api/... for every space, including
        # 'default'. Vanilla Kibana accepts both /api/... and
        # /s/default/api/... at the application layer, but reverse
        # proxies / nginx ingresses fronting Kibana commonly route on
        # the /s/<space>/ prefix and 404 the bare /api/... form.
        # `test_elastic_connection_full` (the working test-button
        # path) always uses /s/<space>/...; aligning sync onto the
        # same shape eliminates the test-vs-sync divergence that
        # caused 4.1.13's `0/0 rules` regression for default-only
        # SIEMs. Do NOT special-case the literal string 'default'
        # here -- CLAUDE.md §8.3 anti-pattern.
        return f"{base_url}/s/{space}/api/detection_engine/rules/_find"

    def read_page(space, page):
        """One page of a space's rules: ``(response, its JSON, why it failed, the endpoint that failed, whether
        a failure broke the paging)``. It only asks Kibana and reads the answer, so pages can be read side by
        side (side_by_side); what the pages hold is put together below, in page order, by the caller."""
        endpoint = find_endpoint(space)
        if page == 1:
            # Permanent visible proof of the URL being hit per
            # (siem, space). One line per space per sync; matches
            # the dry-run output from `diag_sync` section 9.
            log_debug(
                f"[sync url] GET {endpoint} (space={space!r})"
            )
        failure_reason = failure_endpoint = ""
        page_fetch_failed = False

        # Per-page retry with exponential backoff for transient 5xx /
        # network errors. Fatal errors (4xx other than 429) break out
        # immediately so the per-space drift counter sees the gap.
        attempt = 0
        res = None
        last_err = None
        while attempt < MAX_PAGE_RETRIES:
            try:
                res = session.get(
                    endpoint,
                    params={"page": page, "per_page": PAGE_SIZE, **PAGE_ORDER},
                    timeout=60,
                )
                if res.status_code == 200:
                    break
                if res.status_code in (429,) or 500 <= res.status_code < 600:
                    last_err = f"HTTP {res.status_code}"
                    attempt += 1
                    if attempt < MAX_PAGE_RETRIES:
                        _time.sleep(BACKOFF_S[attempt - 1])
                        continue
                # Non-retryable
                body_snip = ""
                try:
                    body_snip = (res.text or "")[:200].replace("\n", " ")
                except Exception:
                    body_snip = ""
                failure_reason = (
                    f"HTTP {res.status_code} (non-retryable)"
                    + (f" body=\"{body_snip}\"" if body_snip else "")
                )
                failure_endpoint = endpoint
                log_error(
                    f"Failed to fetch from space '{space}' page {page}: "
                    f"{failure_reason} url={endpoint}"
                )
                page_fetch_failed = True
                break
            except (requests.exceptions.ConnectionError,
                    requests.exceptions.Timeout) as e:
                # Capture the exact exception class + full message so
                # the operator can tell `ReadTimeout` from
                # `ConnectTimeout` from `RemoteDisconnected` from
                # `ProtocolError` etc. Truncating to 120 chars (the
                # pre-4.1.14 behaviour) hid all of that under a
                # generic "network error" banner.
                import traceback as _tb
                last_err = f"{type(e).__name__}: {str(e)}"
                log_debug(
                    f"[sync exc] space={space!r} page={page} "
                    f"attempt={attempt + 1}/{MAX_PAGE_RETRIES} "
                    f"endpoint={endpoint}\n{_tb.format_exc()}"
                )
                attempt += 1
                if attempt < MAX_PAGE_RETRIES:
                    _time.sleep(BACKOFF_S[attempt - 1])
                    continue
                log_error(
                    f"Network error fetching space '{space}' page {page} "
                    f"after {MAX_PAGE_RETRIES} attempts: {last_err} url={endpoint}"
                )
                failure_reason = f"network: {last_err}"
                failure_endpoint = endpoint
                res = None
                page_fetch_failed = True
                break
        data = res.json() if res is not None and res.status_code == 200 else None
        return res, data, failure_reason, failure_endpoint, page_fetch_failed

    def pages_after(space, first):
        """The pages after a space's first that Kibana's total says it has, each started ahead: ``{page: read}``.
        None when the first page didn't come back, or came back empty."""
        _res, data, *_failure = first
        if not data or not (data.get('data') or []):
            return {}
        try:
            total = int(data.get('total', 0))
        except (TypeError, ValueError):
            total = 0
        return {page: reads.submit(read_page, space, page) for page in range(2, -(-total // PAGE_SIZE) + 1)}

    try:
        # Each space's first page is asked for at once; with more than one read at a time, so are the other
        # pages of every space, as soon as its first page says how many there are. One at a time, a page is
        # asked for only when the loop below comes to it, in the order it always was.
        firsts = {space: reads.submit(read_page, space, 1) for space in spaces}
        ahead: dict = {}
        if reads.parallel > 1:
            for space in spaces:
                try:
                    ahead[space] = pages_after(space, firsts[space].result())
                except Exception:   # noqa: BLE001 - raised again below, where that page is read
                    ahead[space] = {}

        # Loop through each Kibana space
        for space in spaces:
            spent = 0.0        # what its pages took to read, whether or not they were read side by side
            endpoint = find_endpoint(space)
            page = 1
            space_rules: list = []
            seen_objects: set = set()  # distinct rules (saved-object ids) so far, across all pages
            advertised_total: int = -1  # -1 = unknown until first response
            hit_empty_page = False     # Kibana itself said "no more" — the only definitive end
            page_fetch_failed = False  # True only if an HTTP/network error
                                       # actually broke pagination. Distinct
                                       # from "Kibana said total=N but only N-k
                                       # rules came back across successful
                                       # pages" — the latter is a benign
                                       # count drift (rules deleted between
                                       # pages, RBAC filtering, stale total)
                                       # and must not block reconciliation.
            failure_reason: str = ""   # populated when page_fetch_failed/-1
            failure_endpoint: str = ""

            while True:
                # The page's read: started ahead when it could be (its space's first page, and the pages
                # Kibana's total promised), else made now.
                if page == 1:
                    got = firsts[space]
                    answer = got.result()
                    if space not in ahead:
                        ahead[space] = pages_after(space, answer)
                else:
                    got = ahead[space].pop(page, None) or reads.submit(read_page, space, page)
                    answer = got.result()
                spent += got.ms
                res, data, reason, failed_at, failed = answer
                if failed:
                    page_fetch_failed, failure_reason, failure_endpoint = True, reason, failed_at

                if res is None or res.status_code != 200:
                    # Page failed — bail out of this space; diagnostics will
                    # show fetched < total and the orchestrator will skip the
                    # subtractive-delete pass for this (siem, space).
                    break

                rules = data.get('data', []) or []
                if advertised_total < 0:
                    try:
                        advertised_total = int(data.get('total', len(rules)))
                    except (TypeError, ValueError):
                        advertised_total = len(rules)

                # Add space identifier to each rule if not already present
                for rule in rules:
                    if 'space_id' not in rule or not rule['space_id']:
                        rule['space_id'] = space

                space_rules.extend(rules)
                seen_objects.update(k for k in map(_object_key, rules) if k)

                if not rules:
                    # Kibana itself says there is nothing more — the only fully trustworthy end
                    # of results, regardless of what ``total`` claimed.
                    hit_empty_page = True
                    break
                # Stop once the DISTINCT rule count reaches the advertised total, not the raw row
                # count. Sorted paging (PAGE_ORDER) keeps each rule on one page; this still guards
                # against a rule seen twice (two rules created in the same millisecond swapping
                # across a page boundary): the raw row count would reach ``total`` one page early,
                # before a skipped rule was fetched, and TIDE would deprecate a rule that is still
                # in Kibana. Continuing until the DISTINCT count catches up gives it a chance.
                # Rules are counted by saved-object id: two rules sharing a rule_id are two rules.
                if advertised_total >= 0 and len(seen_objects) >= advertised_total:
                    break
                # Safety cap so a ``total`` that never converges (a Kibana bug, or rules being
                # created faster than pages are fetched) cannot loop forever: allow some slack
                # beyond what the advertised total should need, then give up and mark incomplete.
                if page > (advertised_total // PAGE_SIZE + 1) + 5:
                    break
                page += 1

            fetched = len(space_rules)
            objects = len(seen_objects)
            sync_runs.timed(f"Reading rules: {space}", spent,
                            f"{objects} rules in {page} page(s) of {PAGE_SIZE}")

            from app.services.rule_origins import is_prebuilt
            # ``space_rules`` can still hold the same rule twice (it appeared on two pages — see
            # the loop above): keep it once. Two rules can also share one rule_id (Kibana allows
            # a custom copy under Elastic's id next to Elastic's prebuilt install). TIDE keys
            # rules by rule_id, so it keeps one of them (_preferred) and reports the pair.
            by_object = {}
            for r in space_rules:
                by_object.setdefault(_object_key(r), r)
            by_rule_id: dict = {}
            for r in by_object.values():
                by_rule_id.setdefault(r.get('rule_id') or _object_key(r), []).append(r)
            space_rules = [_preferred(rs) for rs in by_rule_id.values()]
            distinct_ids = set(by_rule_id)
            duplicates = [
                {"rule_id": rid, "rules": [
                    {"id": r.get("id"), "name": r.get("name"), "created_at": r.get("created_at"),
                     "prebuilt": is_prebuilt(r), "kept": r is _preferred(rs)}
                    for r in rs]}
                for rid, rs in by_rule_id.items() if len(rs) > 1
            ]
            where = f"SIEM '{siem_label}' space '{space}'" if siem_label else f"space '{space}'"
            if duplicates:
                _logger.warning(
                    f"{where}: Kibana holds {len(duplicates)} rule id(s) on more than one rule "
                    f"({', '.join(rule_label(d['rules'][0]['name'], d['rule_id']) for d in duplicates[:5])}"
                    f"{'…' if len(duplicates) > 5 else ''}); "
                    f"TIDE keeps one rule for each. See Diagnostics."
                )

            # A fetch is "complete" — safe for the subtractive-delete pass below to trust — only
            # when every page returned 200 AND the distinct rules (by saved-object id, so two
            # sharing a rule_id both count) reached what Kibana itself advertised on page 1.
            # Ending on an empty page short of that total looks identical
            # whether Kibana's total was simply stale, or a page-boundary duplicate masked a rule
            # that was skipped — those cannot be told apart from the response alone, so both are
            # treated as incomplete. The cost of that is a genuinely-deleted rule takes one more
            # sync to be marked deprecated; the alternative is wrongly deprecating a rule that is
            # still live in Kibana, which is what this fix is for (500 rules over 5 pages of 100 is
            # enough for a duplicate on one page to push a real rule past where pagination stops).
            if page_fetch_failed or advertised_total < 0:
                total = advertised_total if advertised_total >= 0 else fetched
                complete = False
                # If we exited the retry loop without ever recording a reason
                # (defensive — shouldn't happen) at least say so.
                reason = failure_reason or "unknown (no successful page)"
                ep = failure_endpoint or endpoint
                log_error(
                    f"Sync drift: {where} fetched {fetched}/{total} rules "
                    f"— {reason} — endpoint={ep}. Subtractive delete skipped "
                    f"for this space. Run `docker exec tide-app python -m "
                    f"app.scripts.diag_sync` for a full credential/connectivity "
                    f"breakdown."
                )
            elif objects >= advertised_total:
                total = advertised_total
                complete = True
                if fetched > objects:
                    log_info(
                        f"{where}: fetched {objects} distinct rule(s) of "
                        f"advertised total {total} ({fetched - objects} duplicate row(s) "
                        f"across page boundaries, collapsed)."
                    )
                else:
                    log_info(f"{where}: fetched {objects}/{total} rules")
            else:
                total = advertised_total
                complete = False
                stop_reason = (
                    "Kibana returned an empty page" if hit_empty_page
                    else f"gave up after {page} page(s) without converging"
                )
                log_error(
                    f"Sync drift: {where} — only {objects} distinct rule(s) "
                    f"found (advertised total {total}); every page returned HTTP 200 so this is "
                    f"not a connectivity error — {stop_reason}. Either Kibana's advertised total "
                    f"was stale, or a duplicate on one page masked a rule skipped on another; the "
                    f"two look identical from here, so subtractive delete is skipped for this "
                    f"space to avoid wrongly deprecating a rule that is still live. A rule "
                    f"genuinely deleted in Kibana will be marked deprecated on a later sync that "
                    f"does converge. Re-run sync, or validate/sync the specific rule directly if "
                    f"this space keeps triggering it."
                )

            diagnostics[space] = {
                "total": total,
                "fetched": fetched,
                "returned": objects,
                "complete": complete,
                "rule_ids": distinct_ids,
                "duplicates": duplicates,
            }
            all_rules.extend(space_rules)

        processed_rules = _process_rules(session, base_url, all_rules, check_mappings, catalogue,
                                         elasticsearch_url, force_catalogue, search_time_history, weights,
                                         freshness, field_data, ingest_delay, reads=reads, later=later)
        df = pd.DataFrame(processed_rules)
        # Stash per-space diagnostics so the orchestrator can scope its
        # subtractive-delete pass to fully-fetched (siem, space) pairs.
        with _diag_lock:
            last_sync_diagnostics[id(df)] = diagnostics
            # Also publish under a stable per-(kibana_url, spaces) key so
            # callers that don't preserve the DataFrame identity can look it
            # up. The DataFrame-id key is preferred when available.
            last_sync_diagnostics[(base_url, tuple(sorted(spaces)))] = diagnostics
        return df

    except Exception as e:
        log_error(f"Sync Failure: {e}")
        with _diag_lock:
            last_sync_diagnostics[(base_url, tuple(sorted(spaces)))] = diagnostics
        return pd.DataFrame()


# ==========================================
# --- 5. PROMOTION FUNCTIONS ---
# ==========================================

def _space_api_prefix(base_url: str, space: str) -> str:
    """Build the correct Kibana API URL prefix for a space.

    Always emits ``{base_url}/s/{space}`` for every space, including
    ``default``. See the matching comment in ``fetch_detection_rules`` for
    the full rationale (4.1.14 fix): vanilla Kibana accepts both forms but
    reverse-proxy ingresses commonly only honour the ``/s/<space>/`` prefix,
    so aligning every URL builder onto the prefixed shape matches the
    working ``test_elastic_connection_full`` path and eliminates the
    test-vs-sync divergence.

    Empty/None ``space`` is a config bug (the link-to-tenant UI rejects
    empty space); guarded so we don't silently emit ``/s//api/...`` and
    return ``base_url`` with an error log so the operator sees it.
    """
    if not space:
        log_error(
            f"_space_api_prefix called with empty space (base_url={base_url!r}). "
            "This indicates a missing client_siem_map.space entry; falling back "
            "to {base_url} but the call will likely 404."
        )
        return f"{base_url}"
    return f"{base_url}/s/{space}"


class _TimeoutAdapter(requests.adapters.HTTPAdapter):
    """Gives every request a timeout unless it names its own: a Kibana that accepts the connection
    and never answers must not hold a request open forever."""

    def send(self, request, **kwargs):
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = (CONNECT_TIMEOUT, READ_TIMEOUT)
        return super().send(request, **kwargs)


def _make_session(api_key: str, url: str) -> "requests.Session":
    """Requests session for the SIEM at ``url``, with the given API key and that SIEM's TLS
    verification setting (app.services.tls).

    Mounts a sized HTTPAdapter (same pattern as ``fetch_detection_rules`` — see 4.1.14 Fix 15) so
    the connection pool is not exhausted during multi-step promotion operations (exception-list
    copy, target verify GET, source DELETE).
    """
    session = TlsSession()
    adapter = _TimeoutAdapter(
        pool_connections=10, pool_maxsize=10, max_retries=3,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
        "Authorization": f"ApiKey {api_key}",
    })
    session.verify = siem_verify(url)
    return session


def _fetch_preview_alerts(session, base_url, space, preview_id, es_direct_url=None):
    """
    Fetch alerts from the temporary preview index after Kibana's Preview API (8.7+).
    Returns (hit_count, alerts_list, error_or_None).
    Retries briefly because Kibana writes alerts asynchronously after returning the previewId.

    ``es_direct_url`` is resolved per-tenant from ``siem_inventory.elasticsearch_url``;
    the global ``ELASTICSEARCH_URL`` env-var fallback was removed in 4.0.10.
    """
    import time as _time

    index = f".preview.alerts-security.alerts-{space}"
    search_body = {
        "query": {
            "bool": {
                "should": [
                    {"term": {"kibana.alert.rule.preview_id": preview_id}},
                    {"term": {"kibana.alert.rule.uuid": preview_id}},
                ],
                "minimum_should_match": 1,
            }
        },
        "size": 3,
        "sort": [{"@timestamp": {"order": "desc"}}],
    }
    search_params = {"track_total_hits": "true"}

    # Retry up to 3 times with a short delay — Kibana writes alerts asynchronously
    for attempt in range(3):
        try:
            if es_direct_url:
                url = f"{_root(es_direct_url)}/{index}/_search"
                resp = session.post(url, json=search_body, params=search_params, verify=siem_verify(es_direct_url), timeout=15)
            else:
                path = f"/{index}/_search?track_total_hits=true"
                proxy_url = f"{_root(base_url)}/api/console/proxy"
                resp = session.post(proxy_url, json=search_body, params={"path": path, "method": "POST"}, timeout=15)

            if resp.status_code == 200:
                result = resp.json()
                total = result.get("hits", {}).get("total", {})
                hit_count = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
                hits = result.get("hits", {}).get("hits", [])
                if hit_count > 0 or attempt == 2:
                    return hit_count, hits, None
                # No hits yet — wait briefly for Kibana to finish writing
                _time.sleep(1)
            elif resp.status_code == 404 and _no_such_index(resp):
                # Index doesn't exist yet — Kibana hasn't created it; wait and retry
                if attempt < 2:
                    _time.sleep(1)
                    continue
                return 0, [], None
            else:
                failure = errors.Failure(errors.answer_code("S", resp.status_code),
                                         f"Could not read the preview's alerts: Elasticsearch answered HTTP "
                                         f"{resp.status_code}: {resp.text[:300]}")
                _logger.error("%s", failure, extra={"code": str(failure.code)})
                return 0, [], str(failure)
        except Exception as e:
            failure = errors.connection_failure("S", "Elasticsearch", e, 15)
            _logger.error("Could not read the preview's alerts: %s", failure, extra={"code": str(failure.code)})
            return 0, [], f"Could not read the preview's alerts: {failure}"
    return 0, [], None


def preview_detection_rule(rule_data, space="default", lookback="24h",
                           kibana_url=None, api_key=None, elasticsearch_url=None, timing=None):
    """
    Test a detection rule against live Elasticsearch data using the Kibana Preview API.
    Returns (hit_count, sample_results, error) tuple.

    Pass a dict as ``timing`` to also get how long the run took: ``timing["ms"]`` is the duration Kibana
    reports for the preview execution (or, when it reports none, the wall-clock time of the request) and
    ``timing["source"]`` says which ("kibana" or "request").

    ``kibana_url``, ``api_key`` and (optionally) ``elasticsearch_url`` are
    resolved per-tenant from ``siem_inventory`` / ``client_siem_map`` by the
    caller. The legacy global ``ELASTIC_URL`` / ``ELASTIC_API_KEY`` /
    ``ELASTICSEARCH_URL`` env-var fallbacks were removed in 4.0.10.
    """
    if not kibana_url or not api_key:
        return 0, [], (
            "No SIEM connection resolved for this rule's space. Ensure the active "
            "client has a SIEM assigned in Settings covering this space."
        )
    session, base_url = _make_session(api_key, kibana_url), _root(kibana_url)

    if space.lower() == "default":
        endpoint = f"{base_url}/api/detection_engine/rules/preview"
    else:
        endpoint = f"{base_url}/s/{space}/api/detection_engine/rules/preview"
    
    # Build the preview payload based on rule language
    language = normalize_rule_language(rule_data.get("language", "kuery"))
    query = rule_data.get("query", "")
    rule_type = rule_data.get("type", "query")
    
    # Map language to the correct type field for the preview API
    type_map = {
        "kuery": "query",
        "lucene": "query",
        "eql": "eql",
        "esql": "esql",
    }
    preview_type = type_map.get(language, rule_type)
    
    # Resolve index patterns — rules using data views may have an empty index list
    indices = rule_data.get("index") or []
    if not indices and (rule_data.get("data_view_id") or rule_data.get("dataViewId")):
        indices = get_data_view_indices(session, base_url, space, rule_data)

    # Build the payload the Preview API requires (name, description, risk_score are mandatory)
    payload = {
        "type": preview_type,
        "query": query,
        "language": language,
        "index": indices,
        "name": rule_data.get("name", "TIDE Preview"),
        "description": rule_data.get("description", "Preview test from TIDE"),
        "risk_score": rule_data.get("risk_score", 21),
        "severity": rule_data.get("severity", "low"),
        "interval": "5m",
        "from": f"now-{lookback}",
        "invocationCount": 1,
        "timeframeEnd": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    }

    # Include filters if present (many rules depend on these for matching)
    filters = rule_data.get("filters")
    if filters:
        payload["filters"] = filters

    # Forward the rule's timestamp_override (and its fallback flag) so the
    # Preview API uses the same timestamp source the production rule does.
    # Without this, Elastic defaults to ``@timestamp`` and rejects rules whose
    # source index uses a non-standard timestamp field (e.g.
    # ``kibana_sample_data_flights`` exposes ``timestamp``). The rule object
    # already encodes both fields when configured in Kibana \u2014 we just have to
    # propagate them.
    if rule_data.get("timestamp_override"):
        payload["timestamp_override"] = rule_data["timestamp_override"]
        if "timestamp_override_fallback_disabled" in rule_data:
            payload["timestamp_override_fallback_disabled"] = rule_data[
                "timestamp_override_fallback_disabled"
            ]
    # For EQL, include event_category_override if present
    if language == "eql":
        if rule_data.get("event_category_override"):
            payload["event_category_override"] = rule_data["event_category_override"]
    
    # For threshold rules
    if rule_data.get("threshold"):
        payload["threshold"] = rule_data["threshold"]
        payload["type"] = "threshold"

    # For threat_match (indicator) rules
    if rule_type == "threat_match":
        payload["type"] = "threat_match"
        for field in ("threat_query", "threat_mapping", "threat_index", "threat_language"):
            if rule_data.get(field):
                payload[field] = rule_data[field]

    # For new_terms rules
    if rule_type == "new_terms":
        payload["type"] = "new_terms"
        if rule_data.get("new_terms_fields"):
            payload["new_terms_fields"] = rule_data["new_terms_fields"]
        if rule_data.get("history_window_start"):
            payload["history_window_start"] = rule_data["history_window_start"]
    
    try:
        import time as _time
        _t0 = _time.monotonic()
        response = session.post(endpoint, json=payload, timeout=30)
        _wall_ms = int((_time.monotonic() - _t0) * 1000)

        if response.status_code != 200:
            error_text = response.text[:500]
            # The SIEM's answer, so the SIEM's code (S401, S403, S404, else S502), not TIDE's own T500.
            code = errors.answer_code("S", response.status_code)
            _logger.error("Preview API error (%s): %s", response.status_code, error_text, extra={"code": str(code)})
            if response.status_code in (401, 403):
                # Diagnostic dump (4.0.13): log endpoint, request-id, response
                # headers and the auth header prefix actually sent so we can
                # confirm the on-the-wire request matches what worked in 4.0.7.
                _sent_auth = session.headers.get("Authorization", "<missing>")
                _auth_prefix = (_sent_auth[:14] + "...") if _sent_auth else "<empty>"
                _resp_headers = {
                    k: v for k, v in response.headers.items()
                    if k.lower() in (
                        "www-authenticate", "x-elastic-product",
                        "x-found-handling-cluster", "x-found-handling-instance",
                        "kbn-name", "kbn-license-sig", "x-kibana-request-id",
                    )
                }
                _logger.error(
                    "Preview API %s diagnostics: endpoint=%s space=%s auth_header_prefix=%s resp_headers=%s",
                    response.status_code, endpoint, space, _auth_prefix, _resp_headers, extra={"code": str(code)},
                )
                return 0, [], str(errors.Failure(code, (
                    f"Kibana rejected the API key for the Detection Engine preview "
                    f"endpoint (HTTP {response.status_code}). Note: Management \u2192 "
                    f"Test Connection only proves /api/status — the preview endpoint "
                    f"requires Security \u2192 Detection rules privileges on space "
                    f"'{space}'. Likely causes: API key rotated/revoked in Kibana, "
                    f"the role behind the key lost Detection-rule privileges, the "
                    f"space '{space}' was renamed/removed, or the active client's "
                    f"SIEM mapping no longer covers this space. Check tide-app logs "
                    f"for the matching 'test_rule resolved SIEM ...' line to see what "
                    f"was sent. Raw response: {error_text}"
                )))
            # The address asked goes in, so an answer from the wrong place (Kibana's "Not Found" for a path it
            # doesn't serve) shows where it went.
            return 0, [], str(errors.Failure(code, f"Could not run the preview: Kibana answered HTTP "
                                                   f"{response.status_code} at {endpoint}: {error_text}"))

        data = response.json()
        
        # The preview API returns logs with alerts
        logs = data.get("logs", [])
        alerts = []

        # Collect preview execution warnings and errors to surface to the user
        preview_warnings = []
        for entry in logs:
            for err in entry.get("errors", []):
                log_error(f"Preview execution error: {err}")
                preview_warnings.append(f"Error: {str(err)[:200]}")
            for warn in entry.get("warnings", []):
                preview_warnings.append(str(warn)[:200])

        if timing is not None:
            reported = 0
            for entry in logs:
                try:
                    reported += int(entry.get("duration") or 0)
                except (TypeError, ValueError):
                    pass
            timing["ms"] = reported if reported > 0 else max(_wall_ms, 1)
            timing["source"] = "kibana" if reported > 0 else "request"

        # Check if the preview was aborted
        if data.get("isAborted"):
            return 0, [], "Preview was aborted by Kibana (query may be too expensive or timed out)."
        
        # Extract alerts from the preview response
        if "previewId" in data:
            # Newer API (8.7+): alerts stored in a temporary index, not in the response body.
            # We must query .preview.alerts-security.alerts-<space> to get the actual results.
            preview_id = data["previewId"]
            hit_count, alerts, fetch_error = _fetch_preview_alerts(
                session, base_url, space, preview_id, es_direct_url=elasticsearch_url
            )
            if fetch_error:
                return 0, [], fetch_error
        else:
            # Direct response format (older Kibana versions)
            hit_count = len(data.get("alerts", []))
            alerts = data.get("alerts", [])[:3]
        
        # Simplify sample results for display
        sample_results = []
        for alert in alerts:
            source = alert.get("_source", alert)
            sample_results.append({
                "timestamp": source.get("@timestamp", source.get("event", {}).get("created", "-")),
                "host": source.get("host", {}).get("name", source.get("host.name", "-")) if isinstance(source.get("host"), dict) else source.get("host.name", "-"),
                "message": (source.get("message", source.get("rule", {}).get("description", "-")) or "-")[:200],
            })
        
        # Surface warnings when there are 0 hits (explains WHY there are no results)
        warning_msg = None
        if hit_count == 0 and preview_warnings:
            warning_msg = " | ".join(preview_warnings[:3])
        
        return hit_count, sample_results, warning_msg
        
    except requests.exceptions.RequestException as e:
        # Not reached, too slow, or an answer that couldn't be read: the SIEM's code (S503, S504, S502).
        failure = errors.connection_failure("S", "Kibana", e, 30)
        _logger.error("Could not run the preview: %s", failure, extra={"code": str(failure.code)})
        return 0, [], f"Could not run the preview: {failure}"
    except Exception as e:
        log_error(f"Preview rule failed: {e}")
        return 0, [], str(e)


def get_exception_list(list_id, source_space, session, base_url, namespace_type="single", missing=None):
    """The exception list ``list_id`` itself (its name, description, type: not its items) in
    ``source_space``, or None; ``missing`` instead when Kibana says the space has no such list (404).
    ``namespace_type`` is the rule's for it: "agnostic" for a list shared by every space."""
    prefix = _space_api_prefix(base_url, source_space)
    response = session.get(f"{prefix}/api/exception_lists",
                           params={"list_id": list_id, "namespace_type": namespace_type or "single"})
    if response.status_code == 200:
        return response.json()
    log_error(f"Failed to get exception list {list_id}: {response.status_code}")
    return missing if response.status_code == 404 else None


# What get_exception_list gives, as ``missing``, for a list a rule points at that Kibana doesn't have in
# the rule's space. The rule has no exceptions from it there, so a copy goes without it. A rule moved
# before 6.3.1 can point at its own list in the space it was moved from.
NO_SUCH_LIST = object()


def _missing_lists_note(missing, space) -> str:
    if not missing:
        return ""
    lists, it = ("An exception list the rule pointed at isn't", "it") if len(missing) == 1 else \
        (f"{len(missing)} exception lists the rule pointed at aren't", "them")
    return (f" {lists} in {space} in Kibana, so the rule had no exceptions from {it} there and goes without {it}. "
            f"If the rule was moved to {space}, those exceptions may still be in the space it came from.")


def get_exception_list_entries(list_id, source_space, session, base_url, namespace_type="single"):
    """Every item of the exception list ``list_id``, page by page; None when Kibana didn't give them
    all, so a copy is never made with some missing."""
    return _exception_list_entries(list_id, source_space, session, base_url, namespace_type)[0]


def _exception_list_entries(list_id, source_space, session, base_url, namespace_type="single"):
    """``get_exception_list_entries``, with why Kibana didn't give them: ``(items or None, errors.Failure
    or None)``. HTTP 404 (S404) is Kibana saying the list doesn't exist: a rule naming a deleted list,
    which Rule Monitoring reports (rule_exceptions.keep), so it isn't logged as an error."""
    prefix = _space_api_prefix(base_url, source_space)
    items, page, per_page = [], 1, 100
    while True:
        response = session.get(f"{prefix}/api/exception_lists/items/_find", params={
            "list_id": list_id, "namespace_type": namespace_type or "single", "per_page": per_page, "page": page})
        if response.status_code == 404:
            log_info(f"Kibana has no exception list {list_id} in {source_space} (HTTP 404)")
        elif response.status_code != 200:
            log_error(f"Failed to get exception entries for {list_id}: {response.status_code}")
        if response.status_code != 200:
            return None, errors.Failure(errors.answer_code("S", response.status_code),
                                        f"Kibana answered HTTP {response.status_code} for exception list {list_id}")
        data = response.json()
        items += data.get("data") or []
        if not data.get("data") or page * per_page >= int(data.get("total") or 0):
            return items, None
        page += 1


def create_exception_list_in_target(exc_object, target_space, rule_name, session, base_url):
    """Create a rule's own (rule_default) exception list in ``target_space`` from the list
    ``exc_object``, under a new list id. Returns Kibana's list, or None."""
    body = {k: exc_object[k] for k in ("description", "os_types", "tags") if exc_object.get(k) is not None}
    body.update({"list_id": str(uuid.uuid4()), "name": f"Exception for rule - {rule_name}", "type": "rule_default",
                 "namespace_type": "single"})
    body.setdefault("description", f"Exceptions for rule - {rule_name}")
    response = session.post(f"{_space_api_prefix(base_url, target_space)}/api/exception_lists", json=body)
    if response.status_code in (200, 201):
        log_info(f"Created exception list for {rule_name}")
        return response.json()
    log_error(f"Failed to create exception list for {rule_name}: {response.status_code} {response.text[:200]}")
    return None


# An exception item as a create takes it: Kibana's own fields left out, and its comments as text only
# (a stored comment carries the id, author and date Kibana gave it, which a create refuses).
_ITEM_FIELDS = ("name", "description", "type", "entries", "os_types", "tags", "expire_time")


def create_exception_entry_in_target(exc_entry, list_id, target_space, session, base_url):
    """Create a copy of the exception item ``exc_entry`` in the list ``list_id`` in ``target_space``.
    Returns Kibana's item, or None."""
    body = {k: exc_entry[k] for k in _ITEM_FIELDS if exc_entry.get(k) is not None}
    body.update({"list_id": list_id, "namespace_type": "single", "item_id": str(uuid.uuid4())})
    comments = [{"comment": c["comment"]} for c in exc_entry.get("comments") or [] if c.get("comment")]
    if comments:
        body["comments"] = comments
    response = session.post(f"{_space_api_prefix(base_url, target_space)}/api/exception_lists/items", json=body)
    if response.status_code in (200, 201):
        return response.json()
    log_error(f"Failed to create exception entry in {target_space}: {response.status_code} {response.text[:200]}")
    return None


def create_exception_list_for_rule(exc_object, rule_name, source_space, target_space,
                                   source_session=None, source_base_url=None,
                                   target_session=None, target_base_url=None):
    """Copy the exception list ``exc_object`` (get_exception_list), or several (a list of them), with
    every item, as one list of the rule's own in ``target_space``: Kibana allows a rule one, so the
    items of several are put in one, described as the rule's own list was (else as the first). Returns
    the reference for the rule's ``exceptions_list``, or None, leaving nothing behind, when any part of
    it couldn't be copied."""
    log_info(f"Creating exception list for {rule_name} in {target_space}")
    sources = exc_object if isinstance(exc_object, list) else [exc_object]
    items = []
    for source in sources:
        read = get_exception_list_entries(source.get("list_id"), source_space, session=source_session,
                                          base_url=source_base_url, namespace_type=source.get("namespace_type"))
        if read is None:
            return None
        items += read
    about = next((s for s in sources if s.get("type") == "rule_default"), sources[0])
    created = create_exception_list_in_target(about, target_space, rule_name,
                                              session=target_session, base_url=target_base_url)
    if not created:
        return None
    for item in items:
        if not create_exception_entry_in_target(item, created["list_id"], target_space,
                                                session=target_session, base_url=target_base_url):
            delete_exception_list(created["list_id"], target_space, target_session, target_base_url)
            return None
    return {"id": created["id"], "list_id": created["list_id"], "type": created["type"], "namespace_type": "single"}


def delete_exception_list(list_id, space, session, base_url):
    """Delete a rule's own exception list TIDE made (its items go with it)."""
    session.delete(f"{_space_api_prefix(base_url, space)}/api/exception_lists",
                   params={"list_id": list_id, "namespace_type": "single"})


def create_detection_rule(
    rule_data: dict,
    space: str = "default",
    kibana_url: str = None,
    api_key: str = None,
) -> Tuple[bool, str, Optional[str]]:
    """Create a new detection rule in Kibana.
    
    Args:
        rule_data: Rule object with name, query, language, enabled, etc.
        space: Target Kibana space
        kibana_url: Base Kibana URL
        api_key: Kibana API key
    
    Returns: (success, message, rule_id)
    """
    if not (kibana_url and api_key):
        return False, "Missing kibana_url or api_key", None
    
    session = _make_session(api_key, kibana_url)
    base_url = kibana_url.rstrip("/")
    
    # Remove read-only fields
    rule = rule_data.copy()
    for readonly in ["id", "rule_id", "_version", "created_at", "created_by", "updated_at", "updated_by"]:
        rule.pop(readonly, None)
    
    # Ensure required fields
    if not rule.get("name") or not rule.get("query"):
        return False, "Rule must have name and query", None
    
    prefix = _space_api_prefix(base_url, space)
    url = f"{prefix}/api/detection_engine/rules"
    
    try:
        response = session.post(url, json=rule)
        if response.status_code not in (200, 201):
            error_msg = f"HTTP {response.status_code}: {response.text[:200]}"
            log_error(f"Failed to create rule {rule_label(rule.get('name'))} in {space}: {error_msg}")
            return False, error_msg, None
        
        data = response.json()
        new_rule_id = data.get("rule_id") or data.get("id")
        log_info(f"Created rule '{rule.get('name')}' with ID {new_rule_id} in {space}")
        return True, f"Created rule '{rule.get('name')}'", new_rule_id
    except Exception as e:
        log_error(f"Create rule {rule_label(rule.get('name'))} failed: {e}")
        return False, str(e), None


# Duplicate's exception choices, as Kibana's _bulk_action takes them: (include_exceptions,
# include_expired_exceptions).
DUPLICATE_EXCEPTIONS = {"all": (True, True), "active": (True, False), "none": (False, False)}


def duplicate_rule(rule_id: str, space: str, kibana_url: str, api_key: str,
                   exceptions: str = "all") -> Tuple[bool, str, Optional[dict]]:
    """Kibana's own Duplicate of the rule held under the portable ``rule_id`` in ``space``: a copy in
    the same space under a new rule id, named "<name> [Duplicate]" and disabled, keeping its author,
    data view and actions. ``exceptions`` (``DUPLICATE_EXCEPTIONS``): "all" copies the rule's own
    exception list with every item and keeps the lists it shares; "active" leaves out expired items;
    "none" takes no lists at all, shared ones too (Kibana 8.19).

    Returns ``(ok, why not, the copy as Kibana created it)``."""
    if not (kibana_url and api_key):
        return False, "This SIEM has no Kibana URL or API key configured.", None
    session = _make_session(api_key, kibana_url)
    base_url = kibana_url.rstrip("/")
    try:
        live = _lookup_rule_by_rule_id(session, base_url, space, rule_id)
    except Exception as exc:
        return False, f"Could not read the rule from Kibana: {exc}", None
    if not live:
        return False, "Kibana no longer has this rule in this space. Sync it, then try again.", None
    include, expired = DUPLICATE_EXCEPTIONS.get(exceptions, DUPLICATE_EXCEPTIONS["all"])
    try:
        response = session.post(f"{_space_api_prefix(base_url, space)}/api/detection_engine/rules/_bulk_action",
                                 json={"action": "duplicate", "ids": [live["id"]],
                                       "duplicate": {"include_exceptions": include, "include_expired_exceptions": expired}},
                                 timeout=60)
    except Exception as exc:
        return False, f"Could not reach Kibana: {exc}", None
    try:
        attributes = (response.json() or {}).get("attributes") or {}
    except ValueError:
        attributes = {}
    made = (attributes.get("results") or {}).get("created") or []
    if response.status_code != 200 or not made:
        problems = attributes.get("errors") or []
        return False, (problems[0].get("message") if problems and problems[0].get("message") else _kibana_error(response)), None
    log_info(f"Duplicated rule {rule_label(live.get('name'), rule_id)} in {space} as {made[0].get('rule_id')} "
             f"(exceptions: {exceptions})")
    return True, "", made[0]


# ── Rules whose stored API key Kibana can't decrypt ──────────────────────────────────────────
# A rule created or imported under another xpack.encryptedSavedObjects.encryptionKey keeps an
# apiKey the target Kibana can't read, and updating it fails with "Unable to decrypt attribute
# "apiKey"". _put_rule heals it: refresh the key (alerting _update_api_key, by the rule's saved
# object id) and retry; failing that, delete the rule and create it again under the same rule_id.

_DECRYPT_FAILURE = re.compile(r"unable to decrypt attribute\W+api_?key", re.IGNORECASE)
# Read-only fields a create refuses or that belong to the rule being replaced.
_NOT_FOR_CREATE = ("id", "_version", "created_at", "created_by", "updated_at", "updated_by",
                   "execution_summary", "revision", "immutable", "rule_source")


def _is_decrypt_failure(response) -> bool:
    return response.status_code >= 400 and bool(_DECRYPT_FAILURE.search(response.text or ""))


def _creatable(rule: dict) -> dict:
    return {k: v for k, v in rule.items() if k not in _NOT_FOR_CREATE}


def _put_rule(session, base_url: str, space: str, rule: dict, on_recreated=None):
    """PUT ``rule`` (a whole rule, keyed by its ``rule_id``) to ``space``, healing a stored API key
    Kibana can't decrypt. Returns ``(response, note)``: the response of the last request, and a
    sentence for the user when the rule had to be healed (else None). ``on_recreated(old_id,
    new_id)`` is called with the Kibana saved-object ids when it was deleted and created again."""
    url = f"{_space_api_prefix(base_url, space)}/api/detection_engine/rules"
    response = session.put(url, json=rule)
    if not _is_decrypt_failure(response):
        return response, None
    rule_id = rule.get("rule_id")
    named = rule_label(rule.get("name"), rule_id)
    _logger.warning("Rule %s has invalid API key credentials on target cluster (space %s). "  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure # the rule's name and space, no key
                    "Triggering _update_api_key refresh...", named, space)
    try:
        existing = _lookup_rule_by_rule_id(session, base_url, space, rule_id)
    except Exception:
        existing = None
    saved_id = (existing or {}).get("id")

    if saved_id:
        refresh = session.post(f"{_space_api_prefix(base_url, space)}/api/alerting/rule/{saved_id}/_update_api_key")
        if refresh.status_code in (200, 204):
            retry = session.put(url, json=rule)
            if not _is_decrypt_failure(retry):
                if retry.status_code in (200, 201):
                    _logger.warning("Rule %s: API key refreshed in space %s and the update applied.", named, space)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure # the rule's name and space, no key
                    return retry, "Its API key in Kibana couldn't be read, so TIDE refreshed it first."
                return retry, None
        else:
            _logger.warning("Rule %s: _update_api_key failed in space %s: HTTP %s %s",  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure # Kibana's error text, which carries no key
                            named, space, refresh.status_code, (refresh.text or "")[:200])

    # Fallback: delete and create again. Only with a copy of the rule as it is now, to put back if
    # the create fails, and never for an Elastic prebuilt rule (a create would make it a custom one).
    if not existing:
        return response, None
    from app.services.rule_origins import is_prebuilt
    if is_prebuilt(existing):
        _logger.warning("Rule %s is an Elastic prebuilt rule; not re-creating it in space %s.", named, space)
        return response, ("Its API key in Kibana can't be read and couldn't be refreshed. It is an Elastic "
                          "prebuilt rule, so TIDE didn't re-create it: reinstall it in Kibana.")
    _logger.warning("Rule %s: refresh didn't fix the API key in space %s; deleting and re-creating it "  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure # the rule's name and space, no key
                    "under the same rule_id.", named, space)
    deleted = session.delete(url, params={"rule_id": rule_id})
    if deleted.status_code not in (200, 204, 404):
        return deleted, None
    created = session.post(url, json=_creatable(rule))
    if created.status_code in (200, 201):
        new_id = (created.json() or {}).get("id")
        _logger.warning("Rule %s re-created in space %s: Kibana id %s, was %s.", named, space, new_id, saved_id)
        if on_recreated and new_id:
            try:
                on_recreated(saved_id, new_id)
            except Exception:
                _logger.exception("Rule %s re-created, but TIDE couldn't update its own records", named)
        return created, ("Its API key in Kibana couldn't be read or refreshed, so TIDE deleted and "
                         "re-created it there (same rule ID, new Kibana ID).")
    restored = session.post(url, json=_creatable(existing))
    _logger.error("Rule %s: re-create failed in space %s (HTTP %s); putting the old rule back: HTTP %s.",
                  named, space, created.status_code, restored.status_code)
    return created, (None if restored.status_code in (200, 201) else
                     "TIDE deleted it to re-create it, the create failed and so did putting it back: "
                     "restore it from TIDE's copy.")


def update_detection_rule(
    rule_id: str,
    rule_data: dict,
    space: str = "default",
    kibana_url: str = None,
    api_key: str = None,
    on_recreated=None,
) -> Tuple[bool, str]:
    """Update an existing detection rule in Kibana.
    
    Args:
        rule_id: Kibana rule ID to update
        rule_data: Updated rule object
        space: Target Kibana space
        kibana_url: Base Kibana URL
        api_key: Kibana API key
        on_recreated: called with (old, new) Kibana saved-object ids if the rule's API key couldn't
            be read and it had to be deleted and created again (_put_rule)

    Returns: (success, message)
    """
    if not (kibana_url and api_key):
        return False, "Missing kibana_url or api_key"

    session = _make_session(api_key, kibana_url)
    base_url = kibana_url.rstrip("/")

    # Prepare update (preserve rule_id and id fields)
    rule = rule_data.copy()
    rule["rule_id"] = rule_id
    for readonly in ["id", "_version", "created_at", "created_by", "updated_by"]:
        rule.pop(readonly, None)

    try:
        response, note = _put_rule(session, base_url, space, rule, on_recreated)
        if response.status_code not in (200, 201):
            error_msg = f"HTTP {response.status_code}: {response.text[:200]}" + (f" {note}" if note else "")
            log_error(f"Failed to update rule {rule_label(rule.get('name'), rule_id)} in {space}: {error_msg}")
            return False, error_msg

        log_info(f"Updated rule {rule_label(rule.get('name'), rule_id)} in {space}")
        return True, f"Updated rule '{rule.get('name', rule_id)}'" + (f". {note}" if note else "")
    except Exception as e:
        log_error(f"Update rule {rule_label(rule.get('name'), rule_id)} failed: {e}")
        return False, str(e)


# Kept by Kibana itself; a whole-rule PUT must not send them back.
_SERVER_FIELDS = ("id", "_version", "created_at", "created_by", "updated_at", "updated_by", "revision",
                  "execution_summary", "immutable", "rule_source")


def _same(a, b) -> bool:
    """Equal as a rule field: an absent field, None, "" and [] are all "not set"."""
    return (a if a not in (None, "", [], {}) else None) == (b if b not in (None, "", [], {}) else None)


def apply_rule_changes(
    rule_id: str,
    changes: dict,
    remove: tuple = (),
    space: str = "default",
    kibana_url: str = None,
    api_key: str = None,
    cached: Optional[dict] = None,
    on_recreated=None,
) -> Tuple[str, str, Optional[dict]]:
    """Apply ``changes`` (and clear the fields in ``remove``) to the rule as Kibana holds it now,
    leaving every other field as Kibana has it: type-specific settings (threshold, new terms,
    indicator match), filters, data view, exceptions and actions are never rebuilt from TIDE's
    copy. Kibana's update replaces the whole rule, so it is read first and written back whole.

    ``cached`` is TIDE's copy the edit was made from. When a field being changed was changed in
    Kibana since that copy, nothing is written: saving would silently overwrite someone else's change.

    New index patterns on a rule that searches a data view replace the data view: Kibana searches a
    rule's data view whenever it has one and ignores its index patterns (Kibana 8.19).

    Returns ``(outcome, message, before)``: outcome is "updated", "conflict", "missing" or "error";
    ``before`` is the rule as Kibana held it (None when it couldn't be read).
    """
    if not (kibana_url and api_key):
        return "error", "This SIEM has no Kibana URL or API key configured.", None
    session = _make_session(api_key, kibana_url)
    base_url = kibana_url.rstrip("/")
    try:
        live = _lookup_rule_by_rule_id(session, base_url, space, rule_id)
    except Exception as exc:
        return "error", f"Could not read the rule from Kibana, so nothing was changed: {exc}", None
    if not live:
        return "missing", "Kibana no longer has this rule in this space, so nothing was changed.", None

    if cached is not None:
        cached = as_kibana_holds(cached)
        replaced = ("data_view_id",) if "index" in changes and cached.get("data_view_id") else ()
        conflicts = [k for k in (*changes, *remove, *replaced)
                     if not _same(live.get(k), cached.get(k)) and not _same(live.get(k), changes.get(k))]
        if conflicts:
            return "conflict", ", ".join(conflicts), live

    rule = {k: v for k, v in live.items() if k not in _SERVER_FIELDS and k not in remove}
    rule.update(changes)
    switched = ""
    if "index" in changes and (rule.get("data_view_id") or rule.get("dataViewId")):
        rule.pop("data_view_id", None)
        rule.pop("dataViewId", None)
        switched = "It now searches these index patterns instead of its data view."
    if "timestamp_override" in remove:
        rule.pop("timestamp_override_fallback_disabled", None)
    if rule.get("type") == "esql":
        for key in _NOT_FOR_ESQL:   # an ES|QL rule takes its indices, and any filtering, from its query
            rule.pop(key, None)
    rule["rule_id"] = live.get("rule_id") or rule_id
    if rule.get("type") != live.get("type"):
        from app.services.rule_origins import is_prebuilt
        if is_prebuilt(live):
            return "error", (f"It becomes another type of rule ({_TYPE_NAMES.get(live.get('type'), live.get('type'))} to "
                             f"{_TYPE_NAMES.get(rule.get('type'), rule.get('type'))}), which Kibana can't do to a rule in "
                             "place, and it is one of Elastic's prebuilt rules, which TIDE doesn't re-create. Install "
                             "Elastic's update in Kibana (Rules, Rule updates), or merge without the rule type, query "
                             "language and query."), live
        try:
            ok, note, _made = _retype_rule(session, base_url, space, rule, live, on_recreated)
        except Exception as exc:
            return "error", f"Could not reach Kibana: {exc}. Check the rule in Kibana before trying again.", live
        if ok:
            log_info(f"Re-created rule {rule_label(rule.get('name'), rule_id)} in {space} as {rule.get('type')}: "
                     f"{', '.join(sorted({*changes, *remove}))}")
        return ("updated", " ".join(filter(None, (note, switched))), live) if ok else ("error", note, live)
    try:
        response, note = _put_rule(session, base_url, space, rule, on_recreated)
    except Exception as exc:
        return "error", f"Could not reach Kibana, so nothing was changed: {exc}", live
    if response.status_code not in (200, 201):
        return "error", _kibana_error(response) + (f" {note}" if note else ""), live
    log_info(f"Updated rule {rule_label(rule.get('name'), rule_id)} in {space}: {', '.join(sorted({*changes, *remove}))}")
    return "updated", " ".join(filter(None, (note, switched))), live


def as_kibana_holds(rule: dict) -> dict:
    """TIDE's copy of a rule as Kibana holds it, to compare the two: a rule that searches a data view
    has the data view in Kibana, not the index patterns sync put in its place (``DATA_VIEW_NOTE``)."""
    note = rule.get(DATA_VIEW_NOTE)
    if not isinstance(note, dict) or not note.get("id"):
        return rule
    held = {k: v for k, v in rule.items() if k not in ("index", DATA_VIEW_NOTE)}
    held["data_view_id"] = note["id"]
    return held


# What an ES|QL rule doesn't take: its query names its indices and does any filtering.
_NOT_FOR_ESQL = ("index", "filters", "data_view_id", "saved_id")
_TYPE_NAMES = {t: rule_type_name(t, in_sentence=True) for t, _ in RULE_TYPES}   # "custom query", "EQL", ...


def _a(name: str) -> str:
    """``name`` with its article: "an EQL", "a custom query"."""
    return f"{'an' if name[:1].lower() in 'aeiou' else 'a'} {name}"


def _retype_rule(session, base_url: str, space: str, rule: dict, live: dict, on_recreated=None):
    """Write ``rule``, another type of rule than ``live`` (a custom query that becomes EQL or ES|QL,
    say), which Kibana can't change in place (a rule's type is fixed when it is created): delete it
    and create it again under the same rule_id, its own exception list copied first (Kibana may delete
    it with the rule), its enabled state, actions and shared lists kept. If Kibana refuses the new
    rule, the old one is put back. ``on_recreated(old_id, new_id, why=...)`` is called with the Kibana
    saved-object ids. Returns ``(ok, message, the new rule as Kibana created it)``."""
    url = f"{_space_api_prefix(base_url, space)}/api/detection_engine/rules"
    was, now = (_TYPE_NAMES.get(t, t) for t in (live.get("type"), rule.get("type")))
    # The rule's own lists it keeps are copied; a list it brings (a copy from another rule) is its own.
    wanted = {e.get("list_id") for e in rule.get("exceptions_list") or []}
    keeps = {**live, "exceptions_list": [e for e in live.get("exceptions_list") or [] if e.get("list_id") in wanted]}
    copied = _copy_own_lists(session, base_url, space, keeps)
    if copied is None:
        return False, "Its exception list couldn't be copied, so nothing was changed.", None
    lists, missing = copied
    swap = {old.get("list_id"): new for old, new in
            zip([e for e in keeps["exceptions_list"] if e.get("list_id") not in missing], lists)}

    def exceptions(of: dict) -> list:
        return [swap.get(e.get("list_id"), e) for e in of.get("exceptions_list") or [] if e.get("list_id") not in missing]

    deleted = session.delete(url, params={"rule_id": rule["rule_id"]})
    if deleted.status_code not in (200, 204):
        _drop_copies(session, base_url, space, keeps, lists)
        return False, _kibana_error(deleted) + " Nothing was changed.", None

    def recreated(response, why: str) -> None:
        new_id = (response.json() or {}).get("id")
        if on_recreated and new_id:
            try:
                on_recreated(live.get("id"), new_id, why=why)
            except Exception:
                _logger.exception("Rule %s re-created, but TIDE couldn't update its own records",
                                  rule_label(rule.get("name"), rule["rule_id"]))

    created = session.post(url, json={**_creatable(rule), "exceptions_list": exceptions(rule)})
    if created.status_code in (200, 201):
        why = (f"It became {_a(now)} rule, which Kibana can't do to a rule in place, so TIDE deleted it there and "
               "created it again, under the same rule ID. Its past alerts stay in Kibana.")
        recreated(created, why)
        for old_id in swap:     # Kibana keeps a deleted rule's own list: the copy replaces it
            if swap[old_id].get("list_id") != old_id:
                delete_exception_list(old_id, space, session, base_url)
        return True, why + _missing_lists_note(missing, space), created.json() or {}
    refused = _kibana_error(created)
    restored = session.post(url, json={**_creatable(live), "exceptions_list": exceptions(live)})
    if restored.status_code in (200, 201):
        recreated(restored, f"Kibana refused it as {_a(now)} rule, so TIDE put it back as the {was} rule it was, "
                            "under the same rule ID.")
        return False, f"{refused} TIDE put the rule back as it was.", None
    _logger.error("Rule %s: re-create as %s failed in space %s, and putting it back failed: HTTP %s",
                  rule_label(rule.get("name"), rule["rule_id"]), now, space, restored.status_code)
    return False, (f"{refused} TIDE had deleted the rule to create it again, and putting it back failed too "
                   f"({_kibana_error(restored)}): restore it from TIDE's copy."), None


def _kibana_error(response) -> str:
    """Kibana's own reason for refusing a request, readable: its message, not the raw body."""
    try:
        body = response.json() or {}
        message = body.get("message") or body.get("error") or ""
    except ValueError:
        message = ""
    return f"Kibana refused the change (HTTP {response.status_code}): {message or (response.text or '')[:300]}"


def restore_detection_rule(
    rule_data: dict,
    space: str = "default",
    kibana_url: str = None,
    api_key: str = None,
) -> Tuple[bool, str, Optional[str]]:
    """Recreate a rule that was deleted from Kibana, from the copy TIDE kept.

    The rule keeps its ``rule_id`` so anything that refers to it (baselines, history) still lines up.
    It is created DISABLED: it was removed on purpose (usually by a promotion) and switching it on
    could double-alert next to its production twin. If Kibana already has a rule with that
    ``rule_id`` nothing is created and that rule is reported instead.

    Returns: (success, message, kibana_saved_object_id)
    """
    import copy
    if not (kibana_url and api_key):
        return False, "Missing kibana_url or api_key", None
    rule = copy.deepcopy(rule_data or {})
    if not rule.get("name") or not (rule.get("query") is not None or rule.get("type") in ("machine_learning", "threat_match")):
        return False, "Stored rule data is incomplete (no name or query), so it cannot be recreated.", None
    rule = _creatable(rule)
    rule["enabled"] = False

    session = _make_session(api_key, kibana_url)
    prefix = _space_api_prefix(kibana_url.rstrip("/"), space)
    url = f"{prefix}/api/detection_engine/rules"
    try:
        response = session.post(url, json=rule)
        if response.status_code == 409 and rule.get("rule_id"):
            existing = session.get(url, params={"rule_id": rule["rule_id"]})
            if existing.status_code == 200:
                saved = (existing.json() or {}).get("id")
                return True, f"'{rule.get('name')}' already exists in {space}; nothing to recreate", saved
        if response.status_code not in (200, 201):
            error_msg = f"HTTP {response.status_code}: {response.text[:200]}"
            log_error(f"Failed to restore rule {rule_label(rule.get('name'))} in {space}: {error_msg}")
            return False, error_msg, None
        saved = (response.json() or {}).get("id")
        log_info(f"Restored rule '{rule.get('name')}' in {space} (disabled)")
        return True, f"Recreated '{rule.get('name')}' in {space}, disabled", saved
    except Exception as e:
        log_error(f"Restore rule {rule_label(rule.get('name'))} failed: {e}")
        return False, str(e), None


# give_rule_own_id's message when Kibana has no rule under that saved-object id: the caller marks it gone.
RULE_GONE = "Kibana no longer has this rule."


def _copy_own_lists(session, base_url: str, space: str, live: dict):
    """``live``'s exception lists for a rule made from it in the same space: its own (rule_default)
    list copied, shared lists kept, an own list Kibana doesn't have in the space left out. Returns
    ``(lists, missing list ids)``, or None when an own list couldn't be copied (the copies made are
    removed again)."""
    lists, missing = [], []
    for exc in live.get("exceptions_list") or []:
        if exc.get("type") != "rule_default":
            lists.append(exc)
            continue
        source = get_exception_list(exc.get("list_id"), space, session=session, base_url=base_url,
                                    namespace_type=exc.get("namespace_type"), missing=NO_SUCH_LIST)
        if source is NO_SUCH_LIST:
            missing.append(exc.get("list_id"))
            continue
        copied = source and create_exception_list_for_rule(
            source, live.get("name"), space, space, source_session=session, source_base_url=base_url,
            target_session=session, target_base_url=base_url)
        if not copied:
            _drop_copies(session, base_url, space, live, lists)
            return None
        lists.append(copied)
    return lists, missing


def _drop_copies(session, base_url: str, space: str, live: dict, lists) -> None:
    """Remove the exception lists ``_copy_own_lists`` copied for ``live``, when they won't be used."""
    for made in lists:
        if made not in (live.get("exceptions_list") or []):
            delete_exception_list(made.get("list_id"), space, session, base_url)


def give_rule_own_id(object_id: str, space: str, kibana_url: str, api_key: str) -> Tuple[bool, str, Optional[dict]]:
    """Give the custom rule with saved-object ``object_id`` in ``space`` a rule id of its own: create
    it again under a new rule_id, as Kibana holds it now (its enabled state, actions and exceptions
    included; its own exception list copied, shared lists kept, an own list Kibana doesn't have in the
    space left out), then delete the original. For a custom rule holding one of Elastic's prebuilt
    rule ids, which stops Kibana installing that prebuilt rule in the space or sits beside it. Kibana
    keeps the original's alerts and run history with it. Returns ``(ok, message, created rule)``: on
    success the message is what to add to TIDE's (a list left out), else empty; on failure Kibana is
    left as it was."""
    from app.services.rule_origins import is_prebuilt
    if not (kibana_url and api_key):
        return False, "This SIEM has no Kibana URL or API key configured.", None
    session = _make_session(api_key, kibana_url)
    base_url = kibana_url.rstrip("/")
    url = f"{_space_api_prefix(base_url, space)}/api/detection_engine/rules"
    try:
        try:
            live = _lookup_rule_by_object_id(session, base_url, space, object_id)
        except RuntimeError as exc:
            return False, f"Kibana did not return the rule ({exc}).", None
        if not live:
            return False, RULE_GONE, None
        if is_prebuilt(live):
            return False, "This is one of Elastic's prebuilt rules, so it keeps Elastic's rule id.", None
        body = _creatable(live)
        body["rule_id"] = str(uuid.uuid4())
        copied = _copy_own_lists(session, base_url, space, live)
        if copied is None:
            return False, "Its exception list couldn't be copied, so nothing was changed.", None
        lists, missing = copied
        body["exceptions_list"] = lists
        created = session.post(url, json=body)
        if created.status_code not in (200, 201):
            _drop_copies(session, base_url, space, live, lists)
            return False, f"Kibana refused it under a new rule id (HTTP {created.status_code}: {created.text[:200]}).", None
        deleted = session.delete(url, params={"id": object_id})
        if deleted.status_code not in (200, 204, 404):
            session.delete(url, params={"rule_id": body["rule_id"]})
            return False, (f"Kibana would not delete the original (HTTP {deleted.status_code}), so TIDE removed "
                           "the new copy again. Nothing was changed."), None
        log_info(f"Rule '{live.get('name')}' in {space} now has its own rule id {body['rule_id']} "
                 f"(was {live.get('rule_id')})" + (f"; left out exception lists not in {space}: {', '.join(missing)}"
                                                   if missing else ""))
        return True, _missing_lists_note(missing, space), created.json() or body
    except Exception as exc:
        log_error(f"Giving rule {object_id} its own rule id failed: {exc}")
        return False, f"Kibana could not be reached ({exc}).", None


def enable_detection_rule(
    rule_id: str,
    space: str = "default",
    kibana_url: str = None,
    api_key: str = None,
    on_recreated=None,
) -> Tuple[bool, str]:
    """Enable a detection rule in Kibana.
    
    Returns: (success, message)
    """
    if not (kibana_url and api_key):
        return False, "Missing kibana_url or api_key"
    
    session = _make_session(api_key, kibana_url)
    base_url = kibana_url.rstrip("/")
    prefix = _space_api_prefix(base_url, space)
    
    # First get the rule to preserve all its data
    get_url = f"{prefix}/api/detection_engine/rules?rule_id={rule_id}"
    try:
        get_resp = session.get(get_url)
        if get_resp.status_code != 200:
            return False, f"Could not fetch rule: HTTP {get_resp.status_code}"
        
        rule_data = get_resp.json()
        rule_data["enabled"] = True
        return update_detection_rule(rule_id, rule_data, space, base_url, api_key, on_recreated)
    except Exception as e:
        log_error(f"Enable rule failed: {e}")
        return False, str(e)


def disable_detection_rule(
    rule_id: str,
    space: str = "default",
    kibana_url: str = None,
    api_key: str = None,
    on_recreated=None,
) -> Tuple[bool, str]:
    """Disable a detection rule in Kibana.
    
    Returns: (success, message)
    """
    if not (kibana_url and api_key):
        return False, "Missing kibana_url or api_key"
    
    session = _make_session(api_key, kibana_url)
    base_url = kibana_url.rstrip("/")
    prefix = _space_api_prefix(base_url, space)
    
    # First get the rule to preserve all its data
    get_url = f"{prefix}/api/detection_engine/rules?rule_id={rule_id}"
    try:
        get_resp = session.get(get_url)
        if get_resp.status_code != 200:
            return False, f"Could not fetch rule: HTTP {get_resp.status_code}"
        
        rule_data = get_resp.json()
        rule_data["enabled"] = False
        return update_detection_rule(rule_id, rule_data, space, base_url, api_key, on_recreated)
    except Exception as e:
        log_error(f"Disable rule failed: {e}")
        return False, str(e)


def delete_detection_rule(
    rule_id: str,
    space: str = "default",
    kibana_url: str = None,
    api_key: str = None,
    object_id: str = "",
) -> Tuple[bool, str]:
    """Permanently delete a rule from Elastic itself (not just TIDE's cache).

    Same DELETE call ``promote_rule_to_production`` already makes on the source side of a true
    move; pulled out standalone for callers -- Merge's "delete after merging" -- that need to
    remove a rule from Elastic without also copying it anywhere first. With ``object_id`` the rule
    is named by its Kibana saved-object id instead: the only way to name one of two rules sharing
    a rule id (a custom copy beside Elastic's prebuilt rule).

    Returns: (success, message)
    """
    if not (kibana_url and api_key):
        return False, "Missing kibana_url or api_key"
    session = _make_session(api_key, kibana_url)
    base_url = kibana_url.rstrip("/")
    prefix = _space_api_prefix(base_url, space)
    try:
        resp = session.delete(f"{prefix}/api/detection_engine/rules",
                              params={"id": object_id} if object_id else {"rule_id": rule_id})
        if resp.status_code in (200, 204, 404):
            # 404 means it's already gone from Elastic -- not a failure for a delete.
            return True, "Deleted."
        return False, f"HTTP {resp.status_code}: {resp.text}"
    except Exception as e:
        log_error(f"Delete rule failed: {e}")
        return False, str(e)


def _lookup_rule_by_rule_id(session, base_url: str, space: str, rule_id: str):
    """The rule stored in ``space`` under the portable ``rule_id``, or None.

    A single targeted lookup by the field Elastic itself treats as unique per space -- never a
    paged listing, which can miss a rule that is genuinely present (see the sync pagination fix
    in 5.1.2) and is slow on a large space besides.
    """
    if not rule_id:
        return None
    try:
        resp = session.get(
            f"{_space_api_prefix(base_url, space)}/api/detection_engine/rules",
            params={"rule_id": rule_id},
        )
    except Exception as exc:
        log_error(f"Rule lookup in space '{space}' failed: {exc}")
        raise
    if resp.status_code == 200:
        return resp.json() or None
    if resp.status_code == 404:
        return None
    raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")


def _lookup_rule_by_object_id(session, base_url: str, space: str, object_id: str):
    """The rule in ``space`` whose Kibana saved-object id is ``object_id``, or None. Unlike a rule
    id, it names one rule even where two share a rule id (a custom copy beside Elastic's prebuilt
    rule). Raises when Kibana can't be reached or answers otherwise."""
    if not object_id:
        return None
    resp = session.get(f"{_space_api_prefix(base_url, space)}/api/detection_engine/rules", params={"id": object_id})
    if resp.status_code == 200:
        return resp.json() or None
    if resp.status_code == 404:
        return None
    raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")


def kibana_version(kibana_url: str, api_key: str) -> Optional[str]:
    """The SIEM's Kibana version ("8.19.11"), or None when it could not be read."""
    if not (kibana_url and api_key):
        return None
    try:
        resp = _make_session(api_key, kibana_url).get(f"{kibana_url.rstrip('/')}/api/status")
        if resp.status_code == 200:
            return ((resp.json() or {}).get("version") or {}).get("number")
    except Exception as exc:
        log_error(f"Kibana version check failed: {exc}")
    return None


def create_rule_as_given(rule: dict, space: str, kibana_url: str, api_key: str) -> Tuple[bool, str, Optional[str]]:
    """Create ``rule`` in ``space`` exactly as given, its ``rule_id`` included (unlike
    ``create_detection_rule``, which lets Kibana choose one and needs a query, so it cannot create a
    machine-learning rule). Returns ``(success, message, rule_id)``."""
    if not (kibana_url and api_key):
        return False, "Missing kibana_url or api_key", None
    base_url = kibana_url.rstrip("/")
    try:
        response = _make_session(api_key, kibana_url).post(
            f"{_space_api_prefix(base_url, space)}/api/detection_engine/rules", json=rule)
    except Exception as exc:
        log_error(f"Create rule failed: {exc}")
        return False, str(exc), None
    if response.status_code not in (200, 201):
        return False, _kibana_error(response), None
    data = response.json() or {}
    log_info(f"Created rule '{rule.get('name')}' as {data.get('rule_id')} in {space}")
    return True, f"Created rule '{rule.get('name')}'", data.get("rule_id") or rule.get("rule_id")


def find_rule_in_space(rule_id: str, space: str, kibana_url: str, api_key: str):
    """Ask Elastic -- not TIDE's cache -- whether ``space`` already holds ``rule_id``.

    Returns ``(state, rule_or_none)`` where state is ``"found"``, ``"absent"`` or ``"unknown"``.
    ``"unknown"`` means the SIEM could not be reached or answered unexpectedly; callers guarding
    against an overwrite must treat that as "do not proceed", never as "absent" -- an
    unreachable SIEM is the one case where assuming the target is empty destroys a live rule.
    """
    if not (kibana_url and api_key and rule_id):
        return "unknown", None
    try:
        found = _lookup_rule_by_rule_id(_make_session(api_key, kibana_url), kibana_url.rstrip("/"), space, rule_id)
    except Exception:
        return "unknown", None
    return ("found", found) if found else ("absent", None)


def find_rule_by_object_id(object_id: str, space: str, kibana_url: str, api_key: str):
    """As ``find_rule_in_space``, for the rule whose Kibana saved-object id is ``object_id``."""
    if not (kibana_url and api_key and object_id):
        return "unknown", None
    try:
        found = _lookup_rule_by_object_id(_make_session(api_key, kibana_url), kibana_url.rstrip("/"), space, object_id)
    except Exception:
        return "unknown", None
    return ("found", found) if found else ("absent", None)


def _connectors(session, base_url: str, space: str) -> Optional[Dict[str, dict]]:
    """The connectors one Kibana space can use, by id; None when they can't be read (an API key
    without access to connectors, an older Kibana)."""
    try:
        resp = session.get(f"{_space_api_prefix(base_url, space)}/api/actions/connectors")
    except Exception:
        return None
    if resp.status_code != 200:
        return None
    try:
        return {c.get("id"): c for c in (resp.json() or []) if c.get("id")}
    except ValueError:
        return None


def _portable_actions(actions, src_session, src_base, source_space, tgt_session, tgt_base, target_space):
    """A rule's actions as the target space can take them: ``(actions, left_behind)``.

    An action names its connector by id, and connectors belong to one Kibana space (only
    preconfigured and system ones are everywhere), so a copy to another SIEM or space would make
    Kibana refuse the whole rule. Each action keeps its connector when the target has that same id,
    moves to the target's connector of the same type and name, or is left behind (by name in
    ``left_behind``). When the target's connectors can't be read, the actions go as they are and
    any Kibana refuses are dropped on the retry (``promote_rule_to_production``)."""
    actions = list(actions or [])
    if not actions or (src_base == tgt_base and source_space == target_space):
        return actions, []
    target = _connectors(tgt_session, tgt_base, target_space)
    if target is None:
        return actions, []
    source = _connectors(src_session, src_base, source_space) or {}
    by_name = {((c.get("connector_type_id") or ""), (c.get("name") or "").strip().lower()): cid
               for cid, c in target.items()}
    kept, left = [], []
    for action in actions:
        cid = action.get("id") or ""
        if cid in target or cid.startswith("system-connector-"):
            kept.append(action)
            continue
        info = source.get(cid) or {}
        type_id = info.get("connector_type_id") or action.get("action_type_id") or ""
        match = by_name.get((type_id, (info.get("name") or "").strip().lower())) if info.get("name") else None
        if match:
            moved = dict(action, id=match)
            moved.pop("uuid", None)
            kept.append(moved)
        else:
            left.append(info.get("name") or cid)
    return kept, left


_MISSING_ACTION = re.compile(r'\[action/([^\]\s]+)\]|load action "?([\w-]+)')


def _actions_note(left, target_space) -> str:
    if not left:
        return ""
    names = ", ".join(dict.fromkeys(left))
    n = len(left)
    return (f" It went without {n} action{'s' if n != 1 else ''} ({names}): {target_space} has no connector "
            f"by that name. Add {'them' if n != 1 else 'it'} to the rule in Kibana.")


def promote_rule_to_production(rule_data, source_space="staging", target_space="production",
                               source_kibana_url=None, source_api_key=None,
                               target_kibana_url=None, target_api_key=None,
                               delete_source=True, on_target_recreated=None, overwrite_rule_id=None):
    """
    Promote a rule from source space to target space, potentially across different SIEMs.

    ``overwrite_rule_id``: Merge's linked rule, whose rule_id usually differs from this one's. Its
    content is overwritten in place, and nothing is created when the target no longer has it.

    Source/target ``kibana_url`` and ``api_key`` are resolved per-tenant from
    ``siem_inventory`` / ``client_siem_map`` by the caller. The legacy global
    ``ELASTIC_URL`` / ``ELASTIC_API_KEY`` env-var fallbacks were removed in 4.0.10
    — both sides MUST be supplied.

    ``on_target_recreated(old_id, new_id)``: called when overwriting the target's copy found its API
    key unreadable and the copy had to be deleted and created again (_put_rule).

    Returns ``(False, message)``, or ``(True, message, target_rule_id, note)``: ``note`` says which
    actions were left behind for want of their connector in the target (``_portable_actions``), and
    which exception lists for want of them in the source, for the caller to pass on; empty when none were.
    """
    if not (source_kibana_url and source_api_key):
        return False, "Promotion requires source SIEM kibana_url + api_key (none resolved)."
    if not (target_kibana_url and target_api_key):
        return False, "Promotion requires target SIEM kibana_url + api_key (none resolved)."

    src_session = _make_session(source_api_key, source_kibana_url)
    src_base = source_kibana_url.rstrip("/")
    tgt_session = _make_session(target_api_key, target_kibana_url)
    tgt_base = target_kibana_url.rstrip("/")
    
    rule = rule_data.copy()
    # A data view belongs to one Kibana space, so the copy takes its index patterns instead and runs
    # wherever it goes. Sync does the same to TIDE's copy when it can read the data view; when it
    # couldn't, it is read from the source now.
    if rule.get("data_view_id") or rule.get("dataViewId"):
        indices = rule.get("index") or get_data_view_indices(src_session, src_base, source_space, rule)
        if not indices:
            return False, (f"its data view couldn't be read from {source_space}, so TIDE can't give the copy its "
                           "index patterns, and the data view may not exist where the copy goes.")
        rule["index"] = indices
        rule.pop("data_view_id", None)
        rule.pop("dataViewId", None)
    # Kibana payloads use ``id`` as the live Elastic identity. TIDE's
    # logical/source ``rule_id`` may differ after restore or migration.
    source_elastic_id = rule.get("id")
    source_rule_id = rule.get("rule_id")
    rule_id = source_rule_id or source_elastic_id
    rule_name = rule.get("name")
    
    log_info(f"Promoting rule '{rule_name}' from {source_space}@{src_base} to {target_space}@{tgt_base}")
    
    # Remove space tags from the rule (staging, production, test)
    for tag in MOVING_TAGS:
        if tag in rule.get("tags", []):
            rule["tags"].remove(tag)
    
    # Remove fields that should not be copied
    rule.pop("id", None)
    rule.pop("execution_summary", None)
    
    # Does the target space already have this rule? A single targeted lookup by the rule's own
    # (portable) rule_id — the field Elastic itself treats as unique per space — rather than
    # paging through the whole target space to answer one yes/no question. Fetching every rule
    # in the target just to check one is both slow on a large ruleset and carries the same
    # pagination-drift risk fixed elsewhere in sync (a rule genuinely present can still be
    # missed by a paged listing); a direct lookup by id has neither problem. This also means a
    # retry after a partially completed promotion updates the existing copy instead of creating
    # a duplicate.
    tgt_prefix = _space_api_prefix(tgt_base, target_space)
    target_existing_id = None
    target_live = None      # the rule overwritten, as the target holds it
    if overwrite_rule_id:
        found = _lookup_rule_by_rule_id(tgt_session, tgt_base, target_space, overwrite_rule_id)
        if not found:
            return False, f"The rule to merge onto is no longer in {target_space}, so nothing was changed."
        target_existing_id, target_live = found.get("rule_id") or overwrite_rule_id, found
    else:
        try:
            found = _lookup_rule_by_rule_id(tgt_session, tgt_base, target_space, rule_id)
        except Exception:
            found = None
        if found:
            target_existing_id, target_live = found.get("rule_id") or found.get("id") or rule_id, found
    if target_existing_id is None and not source_rule_id:
        # A real Elastic rule always has a rule_id, so this only fires when the source payload
        # was missing one — match by exact name as a last resort. This is a single-page scan,
        # not authoritative on a target space with more rules than fit in one page; it exists
        # only to cover that edge case, not as the primary existence check above.
        find_resp = tgt_session.get(
            f"{tgt_prefix}/api/detection_engine/rules/_find",
            params={"search": rule_name, "per_page": 100},
        )
        if find_resp.status_code == 200:
            exact = next(
                (item for item in (find_resp.json().get("data", []) or [])
                 if item.get("name") == rule_name),
                None,
            )
            if exact:
                target_existing_id = exact.get("rule_id") or exact.get("id")
    
    # Exception lists: the copy gets one list of its own holding every item of the rule's lists (its own
    # and those shared in its space: Kibana allows a rule one list of its own, so two can't both be
    # copied as one each). A list shared by every space (agnostic, such as Elastic Defend's) stays as it
    # is while the copy stays on the same Kibana. One that can't be read or copied stops here, before
    # anything is created, so no exception is lost. One Kibana doesn't have in the source space is left
    # out (NO_SUCH_LIST).
    original_lists = list(rule.get("exceptions_list") or [])
    made_lists, missing_lists = [], []

    def _drop_made_lists():
        for made in made_lists:
            delete_exception_list(made["list_id"], target_space, tgt_session, tgt_base)

    if original_lists:
        new_exceptions, to_copy = [], []
        for exception in original_lists:
            if src_base == tgt_base and exception.get("namespace_type") == "agnostic":
                new_exceptions.append(exception)
                continue
            exc_obj = get_exception_list(exception.get("list_id"), source_space, session=src_session,
                                         base_url=src_base, namespace_type=exception.get("namespace_type"),
                                         missing=NO_SUCH_LIST)
            if exc_obj is NO_SUCH_LIST:
                missing_lists.append(exception.get("list_id"))
                continue
            if not exc_obj:
                return False, (f'its exception list "{exception.get("list_id")}" couldn\'t be copied to '
                               f"{target_space}, so nothing was changed.")
            to_copy.append(exc_obj)
        if to_copy:
            new_exc = create_exception_list_for_rule(
                to_copy, rule_name, source_space, target_space,
                source_session=src_session, source_base_url=src_base,
                target_session=tgt_session, target_base_url=tgt_base,
            )
            if not new_exc:
                named = ", ".join(f'"{x.get("name") or x.get("list_id")}"' for x in to_copy)
                return False, (f"its exception list{'s' if len(to_copy) > 1 else ''} {named} couldn't be copied to "
                               f"{target_space}, so nothing was changed.")
            made_lists.append(new_exc)
            new_exceptions.append(new_exc)
        rule["exceptions_list"] = new_exceptions

    # Actions whose connector the target doesn't have would make Kibana refuse the whole rule.
    rule["actions"], left_behind = _portable_actions(
        rule.get("actions"), src_session, src_base, source_space, tgt_session, tgt_base, target_space)

    # ── CREATE / UPDATE in target ──
    tgt_prefix = _space_api_prefix(tgt_base, target_space)
    url = f"{tgt_prefix}/api/detection_engine/rules"
    if target_existing_id:
        rule["rule_id"] = target_existing_id
    action = "Updated" if target_existing_id else "Created"

    retyped = None          # the rule made again, when it became another type of rule than the one overwritten
    if target_live and target_live.get("type") and rule.get("type") != target_live.get("type"):
        # Kibana can't change a rule's type in place: it is deleted and created again (_retype_rule).
        from app.services.rule_origins import is_prebuilt
        if is_prebuilt(target_live):
            _drop_made_lists()
            return False, (f"It is {_a(_TYPE_NAMES.get(rule.get('type'), rule.get('type')))} rule and the rule in "
                           f"{target_space} is one of Elastic's prebuilt rules of another type, which Kibana can't "
                           "change in place and TIDE doesn't re-create.")
        if rule.get("type") == "esql":
            for key in _NOT_FOR_ESQL:
                rule.pop(key, None)
        ok, message, made = _retype_rule(tgt_session, tgt_base, target_space, rule, target_live, on_target_recreated)
        if not ok:
            _drop_made_lists()
            return False, f"Could not update the rule in {target_space}: {message}"
        log_info(f"Promotion target: {message}")
        retyped = made or {}
    else:
        for _attempt in range(3):
            if target_existing_id:
                response, heal_note = _put_rule(tgt_session, tgt_base, target_space, rule, on_target_recreated)
                if heal_note:
                    log_info(f"Promotion target: {heal_note}")
            else:
                response = tgt_session.post(url, json=rule)
            # Kibana names a connector it doesn't have (its connectors couldn't be listed beforehand):
            # go without that action rather than fail the whole rule. A missing connector is a 404
            # ("Saved object [action/…] not found") as often as a 400.
            missing = ({a or b for a, b in _MISSING_ACTION.findall(response.text or "")}
                       if response.status_code in (400, 404) else set())
            refused = [a for a in rule.get("actions") or [] if a.get("id") in missing]
            if not refused:
                break
            rule["actions"] = [a for a in rule["actions"] if a not in refused]
            left_behind += [a.get("id") for a in refused]
    note = _actions_note(left_behind, target_space) + _missing_lists_note(missing_lists, source_space)

    if retyped is None and response.status_code not in (200, 201):
        _drop_made_lists()
        error_msg = f"Could not {action.lower()[:-1]} the rule in {target_space}: {response.status_code} - {response.text}"
        log_error(error_msg)
        return False, error_msg
    
    try:
        response_rule = retyped if retyped is not None else (response.json() or {})
    except Exception:
        response_rule = {}
    target_rule_id = response_rule.get("rule_id") or response_rule.get("id") or rule_id
    # TIDE keys a rule by its portable ``rule_id`` — the id Elastic enforces as unique per
    # space and that survives a sync, not Kibana's saved-object ``id`` (a fresh, unrelated
    # value every time a rule is created, including this copy). Returning the saved-object id
    # here used to make ``rule_migrations`` record an identity the row itself would never
    # actually be stored under once synced, breaking the Migrated pairing for that promotion.
    log_info(f"{action} rule '{rule_name}' in {target_space} as {target_rule_id}")

    # Copy-only promotion is non-destructive by contract. Kibana can take a
    # moment to expose a newly-created rule through its lookup endpoint, but
    # the successful create response is sufficient to retain the source and
    # let the next tenant sync reconcile the destination copy.
    if not delete_source:
        return True, f"Successfully {action.lower()} rule in {target_space}; source retained", target_rule_id, note
    
    # ── Verify the rule actually exists in the target before deleting from source ──
    verify_prefix = _space_api_prefix(tgt_base, target_space)
    verify_url = f"{verify_prefix}/api/detection_engine/rules?rule_id={target_rule_id}"
    verify_resp = tgt_session.get(verify_url)
    if verify_resp.status_code != 200:
        # Kibana versions differ on the single-rule GET endpoint after a
        # cross-space create. Use _find as the authoritative confirmation,
        # matching the exact rule name and accepting either returned ID key.
        find_resp = tgt_session.get(
            f"{verify_prefix}/api/detection_engine/rules/_find",
            params={"search": rule_name, "per_page": 100},
        )
        if find_resp.status_code == 200:
            candidates = find_resp.json().get("data", []) or []
            match = next(
                (item for item in candidates if item.get("name") == rule_name),
                None,
            )
            if match and (match.get("rule_id") or match.get("id")):
                target_rule_id = match.get("rule_id") or match.get("id")
                verify_resp = type("Verification", (), {"status_code": 200})()
    if verify_resp.status_code != 200:
        error_msg = (
            f"Rule appeared to be {action.lower()} in {target_space} but verification "
            f"failed ({verify_resp.status_code}). Source rule NOT deleted to prevent data loss."
        )
        log_error(error_msg)
        return False, error_msg
    
    # ── DELETE from source ──
    src_prefix = _space_api_prefix(src_base, source_space)
    source_query_key = "rule_id" if source_rule_id else "id"
    source_query_value = source_rule_id or source_elastic_id
    delete_url = f"{src_prefix}/api/detection_engine/rules?{source_query_key}={source_query_value}"
    delete_response = src_session.delete(delete_url)
    
    if delete_response.status_code not in (200, 204):
        warning_msg = f"Rule promoted but failed to delete from {source_space}: {delete_response.status_code}"
        log_error(warning_msg)
        return True, f"{action} in {target_space}, but failed to remove from {source_space}", target_rule_id, note
    
    log_info(f"Deleted rule '{rule_name}' from {source_space}")
    return True, f"Successfully {action.lower()} rule in {target_space} and removed from {source_space}", target_rule_id, note