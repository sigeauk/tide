"""Elastic's own rule validator in TIDE (#7): the checks Elastic runs on its prebuilt rules, run on the
client's custom rules.

It is Elastic's detection-rules package, installed in the image in a Python environment of its own
(``PYTHON``): it pins packages TIDE ships newer versions of. ``elastic_validator_runner.py`` runs in it,
kept running between checks while TIDE is used (the kept validator, below); this module starts it and
keeps what it found.

What it says about a rule's query (``problems``, as the runner gives them):
- an error: Elastic can't parse the query, or a value doesn't fit its field's type. Rule form Save,
  Sigma Deploy and Elastic Deploy don't write a rule with one when the client stops them (``stops``,
  its page's switch; off by default), else they name it and write the rule (``verdict``);
- a warning: a field in none of Elastic's schemas and not in the rule's indexes (TIDE's field
  catalogue). Shown, and the save goes ahead.
Elastic's conventions for its own repository aren't checked (see the runner).

At each sync, and on Sync this rule, the destination's custom rules are checked (``check_synced``) when
what is checked changed since (``fingerprint``: the query and what it searches, the catalogue's fields
the rule names in its patterns, the destination's Elastic version, Elastic's validator), and the result
is kept in the client's ``rule_elastic_checks`` for Rule Monitoring (``rule_issues.elastic_findings``).
Elastic's prebuilt rules aren't checked: Elastic checked them. In an image without the validator nothing
is checked or said.
"""
from __future__ import annotations

import atexit
import fnmatch
import glob
import hashlib
import json
import logging
import os
import re
import subprocess  # nosec B404 # runs Elastic's validator, a fixed script, in the image's own venv
import threading
import time
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from app.log import siem_label
from app.services import many_rows

logger = logging.getLogger(__name__)

PYTHON = "/opt/elastic-venv/bin/python"
RUNNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "elastic_validator_runner.py")
FORM_TIMEOUT_S = 60          # one rule, before writing it
SYNC_TIMEOUT_S = 600         # one batch at a sync
BATCH = 500                  # rules per runner at a sync
STACK_TTL_S = 3600           # how long a SIEM's Elastic version is taken as known

# The fields of a rule its check depends on, as Kibana holds them (the runner reads these and no more).
CHECKED = ("type", "language", "query", "index", "related_integrations", "timestamp_override",
           "event_category_override", "tiebreaker_field", "timestamp_field", "threshold", "new_terms",
           "new_terms_fields", "history_window_start", "threat_index", "threat_query", "threat_mapping",
           "threat_language", "threat_indicator_path", "threat_filters")
# Fields an Edit form change touches that change what is checked.
QUERY_KEYS = ("type", "language", "query", "index", "data_view_id", "event_category_override", "tiebreaker_field",
              "timestamp_field", "threshold", "new_terms_fields", "history_window_start", "threat_index",
              "threat_query", "threat_mapping", "threat_language")

DDL = """
    CREATE TABLE IF NOT EXISTS rule_elastic_checks (
        rule_id     VARCHAR NOT NULL,
        siem_id     VARCHAR NOT NULL,
        space       VARCHAR NOT NULL,
        fingerprint VARCHAR NOT NULL,
        checked_at  TIMESTAMP NOT NULL,
        problems    JSON,
        PRIMARY KEY (rule_id, siem_id, space)
    )
"""


def available() -> bool:
    """Whether this image has Elastic's validator."""
    return os.path.exists(PYTHON) and os.path.exists(RUNNER)


def version() -> str:
    """Elastic's validator as built into the image: detection-rules' version and the commit it came from."""
    try:
        with open(os.path.join(os.path.dirname(os.path.dirname(PYTHON)), ".tide-commit"), encoding="utf-8") as fh:
            commit = fh.read().split()[0][:12]
    except (OSError, IndexError):
        commit = ""
    found = glob.glob(os.path.join(os.path.dirname(os.path.dirname(PYTHON)), "lib", "python*", "site-packages",
                                   "detection_rules-*.dist-info"))
    pkg = os.path.basename(found[0])[len("detection_rules-"):-len(".dist-info")] if found else ""
    return f"{pkg} {commit}".strip()


def run(rules: Dict[str, Dict[str, Any]], fields: Dict[str, Dict[str, str]], stack: Optional[str],
        timeout: int = SYNC_TIMEOUT_S) -> Optional[Dict[str, List[Dict[str, Any]]]]:
    """Elastic's problems with each of ``rules`` (``{key: rule as Kibana holds it}``), given the fields
    the client's indexes have (``{pattern: {field: type}}``) and the destination's Elastic version:
    ``{key: [problem]}``. None when it isn't in this image or didn't answer, which is logged. The kept
    validator answers when it can (``_kept_answer``); otherwise a process of its own, as before."""
    if not available() or not rules:
        return {} if available() else None
    request = {"rules": {k: {f: r.get(f) for f in CHECKED if r.get(f) not in (None, "", [])} for k, r in rules.items()},
               "fields": fields, "stack": stack}
    started = time.perf_counter()
    answer = _kept_answer(request, timeout) if keep_enabled() else None
    if answer is _TIMED_OUT:
        logger.warning("Elastic's validator didn't answer in %s s for %d rules", timeout, len(rules))
        return None
    how = "kept"
    if answer is None:
        how = "own process"
        try:
            done = subprocess.run([PYTHON, "-I", RUNNER], input=json.dumps(request, default=str), capture_output=True,  # nosec B603 # a fixed command, the rules go in on stdin
                                  text=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.warning("Elastic's validator didn't answer for %d rules: %s", len(rules), exc)
            return None
        for line in (done.stderr or "").splitlines()[-20:]:
            logger.info(line[:500])
        if done.returncode != 0:
            logger.warning("Elastic's validator failed (exit %s) for %d rules", done.returncode, len(rules))
            return None
        try:
            answer = json.loads(done.stdout or "{}")
        except ValueError:
            logger.warning("Elastic's validator gave an answer TIDE can't read")
            return None
    results = answer.get("results") or {}
    logger.info(f"[perf] Elastic's validator: {len(rules)} rules in {(time.perf_counter() - started) * 1000:.0f}ms ({how})")
    return {k: list(v or []) for k, v in results.items()}


# ── the kept validator ──────────────────────────────────────────────────
# Starting Elastic's validator costs about 3.5 s (its Python and Elastic's schemas), most of a rule save's
# time, while checking a rule takes milliseconds. So one process is kept and asked again: started at the
# first check, it exits by itself after KEEP_IDLE_S with no work (so its memory is held only while TIDE is
# used) and is replaced after KEEP_REQUESTS checks. One check at a time: a second meanwhile runs in a
# process of its own, as before. A kept process that fails or has died is stopped and the check tried
# once in a fresh one, then in a process of its own; one that doesn't answer in time is stopped and the
# check isn't tried again until the next sync, as before (a process of its own would take as long).
# ELASTIC_VALIDATOR_KEEP=false turns it off. It waits for work and runs nothing on a timer.
KEEP_IDLE_S = 900
KEEP_REQUESTS = 200
_TIMED_OUT = object()


def keep_enabled() -> bool:
    return os.getenv("ELASTIC_VALIDATOR_KEEP", "true").strip().lower() not in ("0", "false", "no", "off")


class _Kept:
    def __init__(self) -> None:
        self.proc: Optional[subprocess.Popen] = None
        self.served = 0
        self.lock = threading.Lock()


_kept = _Kept()


def _drain(stream) -> None:
    """Log what a kept validator says on stderr (a rule Elastic couldn't check), until it exits."""
    try:
        for line in stream:
            if line.strip():
                logger.info(line.rstrip()[:500])
    except (OSError, ValueError):
        pass


def _start_kept() -> subprocess.Popen:
    proc = subprocess.Popen([PYTHON, "-I", RUNNER, "--serve", str(KEEP_IDLE_S)],  # nosec B603 # a fixed command in the image's own venv
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    threading.Thread(target=_drain, args=(proc.stderr,), name="elastic-validator-stderr", daemon=True).start()
    return proc


def _stop(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001 - it is gone or going either way
        pass
    for stream in (proc.stdin, proc.stdout):
        try:
            if stream:
                stream.close()
        except Exception:  # noqa: BLE001
            pass


def _read_line(proc: subprocess.Popen, timeout: float) -> Optional[str]:
    """One line from the kept validator, or None when none came within ``timeout``."""
    box: List[str] = []
    reader = threading.Thread(target=lambda: box.append(proc.stdout.readline()), daemon=True)
    reader.start()
    reader.join(max(0.0, timeout))
    return box[0] if box else None


def _kept_answer(request: Dict[str, Any], timeout: float) -> Any:
    """The kept validator's answer to ``request``; None when it is busy with another check or failed
    (then stopped), so the caller runs a process of its own; ``_TIMED_OUT`` when it didn't answer in time."""
    if not _kept.lock.acquire(blocking=False):
        return None
    try:
        for _attempt in (1, 2):                  # a second time in a fresh one: the last may have just exited idle
            proc = _kept.proc
            if proc is None or proc.poll() is not None or _kept.served >= KEEP_REQUESTS:
                _stop(proc)
                try:
                    proc = _kept.proc = _start_kept()
                except OSError as exc:
                    logger.warning("Could not start Elastic's validator to keep: %s", exc)
                    _kept.proc = None
                    return None
                _kept.served = 0
            try:
                proc.stdin.write(json.dumps(request, default=str) + "\n")
                proc.stdin.flush()
                line = _read_line(proc, timeout)
            except (OSError, ValueError):
                line = None
            answer = None
            if line:
                try:
                    answer = json.loads(line)
                except ValueError:
                    answer = None
            if isinstance(answer, dict) and "results" in answer:
                _kept.served += 1
                return answer
            if isinstance(answer, dict) and answer.get("error"):
                logger.warning("The kept Elastic validator couldn't check %d rules: %s", len(request["rules"]), answer["error"])
            _stop(proc)
            _kept.proc = None
            if line is None:                    # it didn't answer in time: a fresh one wouldn't either
                return _TIMED_OUT
        return None
    finally:
        _kept.lock.release()


def stop_kept() -> None:
    """Stop the kept validator (TIDE shutting down; tests)."""
    with _kept.lock:
        _stop(_kept.proc)
        _kept.proc = None


atexit.register(stop_kept)


# ── what it needs: the client's fields, the destination's version ───────

def fields_for(db, siem_id: str, patterns: Iterable[str]) -> Dict[str, Dict[str, str]]:
    """The fields TIDE's field catalogue holds for ``patterns`` on a SIEM: ``{pattern: {field: type}}``."""
    from app.services.mapping_catalogue import OK, MappingCatalogue
    patterns = [str(p) for p in dict.fromkeys(patterns) if p]
    if not patterns:
        return {}
    try:
        entries = MappingCatalogue(db, siem_id).entries(patterns)
    except Exception:  # noqa: BLE001 - checked against Elastic's schemas alone then
        logger.warning("Could not read the field catalogue of SIEM %s for Elastic's validator", siem_label(siem_id),
                       exc_info=True)
        return {}
    return {p: {f: str((info or ["keyword"])[0]) for f, info in (e.fields or {}).items()}
            for p, e in entries.items() if e.status == OK}


_stacks: Dict[str, Tuple[float, Optional[str]]] = {}


def stack_of(siem: Dict[str, Any]) -> Optional[str]:
    """A SIEM's Elastic version ("8.19.11"), asked of Kibana at most once an hour; None if unknown."""
    from app import elastic_helper
    url, key = str(siem.get("kibana_url") or ""), siem.get("api_token_enc") or ""
    if not url:
        return None
    at, known = _stacks.get(url, (0.0, None))
    if time.monotonic() - at < STACK_TTL_S:
        return known
    found = elastic_helper.kibana_version(url, key)
    _stacks[url] = (time.monotonic(), found)
    return found


def _patterns(rule: Dict[str, Any]) -> List[str]:
    return [str(p) for p in (rule.get("index") or []) + (rule.get("threat_index") or []) if p]


# ── before writing a rule ───────────────────────────────────────────────

def check_rule(db, siem: Dict[str, Any], rule: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """Elastic's problems with one rule about to be written to the SIEM ``siem`` (``{"id", "kibana_url",
    "api_token_enc"}``): ``[problem]``, or None when it wasn't checked."""
    if not available():
        return None
    found = run({"rule": rule}, fields_for(db, siem.get("id") or "", _patterns(rule)), stack_of(siem), FORM_TIMEOUT_S)
    return None if found is None else found.get("rule", [])


def touches_query(changes: Dict[str, Any]) -> bool:
    """Whether an edit changes what Elastic checks: an edit that doesn't is never stopped by it."""
    return any(k in changes for k in QUERY_KEYS)


def blocking(problems: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    return [p for p in problems or [] if p.get("kind") == "error"]


def warnings(problems: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    return [p for p in problems or [] if p.get("kind") == "warning"]


def _at(problem: Dict[str, Any]) -> str:
    line, column = int(problem.get("line") or 0), int(problem.get("column") or 0)
    return f" at line {line}, column {column}" if line and column else f" at line {line}" if line else ""


def describe(problem: Dict[str, Any]) -> str:
    """One problem in words, for the rule form and Rule Monitoring."""
    message = str(problem.get("message") or "").strip().rstrip(".")
    if problem.get("kind") == "warning":
        field = problem.get("field") or "A field"
        return (f"{field} is in none of Elastic's schemas (ECS, its integrations' and Endpoint's), and TIDE hasn't "
                "seen it in the rule's indexes.")
    if problem.get("what") == "syntax":
        return f"Elastic can't parse the query{_at(problem)}: {message}."
    return f"Elastic finds a value or comparison that doesn't fit its field{_at(problem)}: {message}."


def stops(db, client_id: str) -> bool:
    """Whether the client stops a save or deploy whose query Elastic's validator refuses (its page's
    Stop saves Elastic's validator refuses; off unless ticked). Otherwise the error is named, as a warning."""
    try:
        return bool((db.get_client(client_id) or {}).get("elastic_blocks"))
    except Exception:  # noqa: BLE001 - unreadable: only warn
        return False


def form_error(problems: List[Dict[str, Any]], doing: str) -> str:
    """Why a save or deploy was stopped: "Could not <doing>: …"."""
    return f"Could not {doing}: {describe(problems[0])} Correct the query and try again."


def form_note(problems: Optional[List[Dict[str, Any]]]) -> str:
    """What a save or deploy that went ahead adds about what Elastic found: "" when nothing."""
    note = ""
    errors = blocking(problems)
    if errors:
        note += f" {describe(errors[0])} It was written anyway: correct the query."
    found = warnings(problems)
    fields = [p.get("field") for p in found if p.get("field")]
    if len(fields) == 1:
        note += f" {describe(found[0])} Check its name."
    elif fields:
        shown = ", ".join(fields[:5]) + (f" and {len(fields) - 5} more" if len(fields) > 5 else "")
        note += (f" {shown} are in none of Elastic's schemas, and TIDE hasn't seen them in the rule's indexes. "
                 "Check their names.")
    return note


def verdict(problems: Optional[List[Dict[str, Any]]], stop: bool, doing: str) -> Tuple[Optional[str], str]:
    """``(why the save is stopped, or None; what a save that goes ahead adds to its message)``: an error
    stops it only when the client says so (``stops``)."""
    if stop and blocking(problems):
        return form_error(blocking(problems), doing), ""
    return None, form_note(problems)


# ── at a sync ───────────────────────────────────────────────────────────

def ensure(conn) -> None:
    from app.services.rule_facts import ready
    ready(conn)              # the facts' columns the custom rules are picked by
    conn.execute(DDL)


# A name as a query writes a field (``process.name``, ``@timestamp``, ``kubernetes.labels.app/name``), and one
# with a wildcard in it (``process.*``). A lone ``*`` (match anything, any value) names no field.
_NAME = re.compile(r"[@\w][\w.@/-]*")
_WILD = re.compile(r"[\w.@/-]*\*[\w.@/*-]*")


def named_fields(rule: Dict[str, Any], fields: Dict[str, str]) -> Dict[str, str]:
    """Of one index pattern's ``fields`` (``{field: type}``), those the rule's checked parts could name: a
    field written out in them, one whose last part is (KQL's nested ``process:{ name: … }``), or one a
    wildcard in them matches. Elastic's validator looks up only the fields a rule's query names, so
    whether these exist and their types is all of the pattern its check depends on. The index patterns
    themselves (``logs-*``) name no field."""
    text = json.dumps([rule.get(k) for k in CHECKED if k not in ("index", "threat_index")], default=str)
    names = set(_NAME.findall(text))
    wild = sorted(w for w in set(_WILD.findall(text)) if w.strip("*"))
    matches = re.compile("|".join(fnmatch.translate(w) for w in wild)).match if wild else (lambda _f: None)
    return {f: t for f, t in fields.items() if f in names or f.rsplit(".", 1)[-1] in names or matches(f)}


def fingerprint(rule: Dict[str, Any], fields: Dict[str, Dict[str, str]], stack: Optional[str], made_by: str) -> str:
    """What a rule's check depends on, as a hash: when it changes, the rule is checked again. Of each of
    its patterns' fields, only those it could name (``named_fields``) count, so a field added to an index
    pattern doesn't send every rule searching it back to the validator."""
    body = json.dumps({"rule": {k: rule.get(k) for k in CHECKED}, "stack": stack, "by": made_by,
                       "fields": {p: sorted(named_fields(rule, fields.get(p) or {}).items()) for p in _patterns(rule)}},
                      sort_keys=True, default=str)
    return hashlib.sha256(body.encode()).hexdigest()[:32]


# The custom rules of a SIEM's spaces, or the rules of a key list among them: only theirs is read.
_RULES_SQL = """
    SELECT rule_id, space, raw_data FROM detection_rules
    WHERE siem_id = ? AND list_contains(?::VARCHAR[], space) AND NOT COALESCE(deprecated, false) AND NOT {prebuilt}{keys}
"""
_KEYS_SQL = (" AND EXISTS (SELECT 1 FROM (SELECT unnest(?::VARCHAR[]) AS r, unnest(?::VARCHAR[]) AS sp) x "
             "WHERE x.r = rule_id AND x.sp = space)")


def check_synced(db, client_id: str, scopes: Iterable[Tuple[str, str]],
                 rule_keys: Optional[Set[Tuple[str, str, str]]] = None) -> Dict[str, int]:
    """Check the custom rules of the destinations ``scopes`` (``(siem_id, space)``), or only the rules
    ``rule_keys``, whose fingerprint changed, and keep what Elastic found. Needs the client's database
    context. ``{"rules", "checked", "problems"}``; nothing is done without the validator."""
    from app.services.rule_origins import PREBUILT_SQL
    stats = {"rules": 0, "checked": 0, "problems": 0}
    if not available():
        return stats
    made_by = version()
    by_siem: Dict[str, Set[str]] = {}
    for siem_id, space in scopes:
        by_siem.setdefault(siem_id, set()).add(str(space or "default"))
    for siem_id, spaces in by_siem.items():
        siem = db.get_siem_inventory_item(siem_id) or {}
        with db.get_connection() as conn:
            ensure(conn)
            params: List[Any] = [siem_id, sorted(spaces)]
            if rule_keys is not None:
                mine = sorted((r, sp) for r, s, sp in rule_keys if s == siem_id and sp in spaces)
                if not mine:
                    continue
                params += [[r for r, _sp in mine], [sp for _r, sp in mine]]
            rows = [(r[0], r[1], r[2]) for r in conn.execute(
                _RULES_SQL.format(prebuilt=PREBUILT_SQL, keys=_KEYS_SQL if rule_keys is not None else ""), params).fetchall()]
            kept = {(r[0], r[1]): r[2] for r in conn.execute(
                "SELECT rule_id, space, fingerprint FROM rule_elastic_checks WHERE siem_id = ?", [siem_id]).fetchall()}
        rules = {}
        for rule_id, space, raw in rows:
            try:
                rules[(rule_id, space)] = json.loads(raw) if isinstance(raw, str) else (raw or {})
            except ValueError:
                continue
        stats["rules"] += len(rules)
        fields = fields_for(db, siem_id, {p for r in rules.values() for p in _patterns(r)})
        stack = stack_of(siem) if rules else None
        prints = {k: fingerprint(r, fields, stack, made_by) for k, r in rules.items()}
        due = [k for k in rules if kept.get(k) != prints[k]]
        for at in range(0, len(due), BATCH):
            part = due[at:at + BATCH]
            found = run({f"{k[0]}\x1f{k[1]}": rules[k] for k in part}, fields, stack)
            if found is None:
                break                        # not checked: tried again at the next sync
            now = datetime.now()
            results = []
            for k in part:
                problems = found.get(f"{k[0]}\x1f{k[1]}", [])
                stats["problems"] += len(problems)
                results.append([k[0], siem_id, k[1], prints[k], now, json.dumps(problems)])
            with db.get_connection() as conn:       # a few statements for the batch: one each was a write to disk each
                many_rows.insert(conn, "INSERT INTO rule_elastic_checks", results,
                                 tail="ON CONFLICT (rule_id, siem_id, space) DO UPDATE SET fingerprint = EXCLUDED.fingerprint, "
                                      "checked_at = EXCLUDED.checked_at, problems = EXCLUDED.problems")
            stats["checked"] += len(part)
        if rule_keys is None:
            with db.get_connection() as conn:       # rules no longer there, or now prebuilt
                for (rule_id, space) in set(kept) - set(rules):
                    if space in spaces:
                        conn.execute("DELETE FROM rule_elastic_checks WHERE rule_id = ? AND siem_id = ? AND space = ?",
                                     [rule_id, siem_id, space])
    return stats


def problems_by_rule(conn, siem_id: str) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    """What Elastic found in each of a SIEM's rules at its last check: ``{(rule_id, space): [problem]}``."""
    try:
        rows = conn.execute("SELECT rule_id, space, problems::VARCHAR FROM rule_elastic_checks WHERE siem_id = ? "
                            "AND json_array_length(problems) > 0", [siem_id]).fetchall()
    except Exception:          # never checked in this tenant
        return {}
    return {(r[0], r[1]): json.loads(r[2] or "[]") for r in rows}
