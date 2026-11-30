"""Persisted field catalogue: what each SIEM's index patterns actually map.

Checking a rule's fields used to mean asking Elasticsearch about the newest
matching index on every sync. The catalogue stores the answer once per
(SIEM, index pattern) in the shared database, so:

* a normal sync makes no mapping calls for patterns it already knows;
* a pattern is fetched only when it is new, older than ``TTL_S``, or an
  operator asks for a refresh;
* the answer covers every index the pattern matches (``_field_caps``), not just
  the newest one, and includes whether each field is searchable / aggregatable;
* a failed fetch never overwrites a good entry, and a pattern that could not be
  checked is "unknown" (left out of scoring), never "missing".

Scoping is per SIEM (CLAUDE.md section 8): two SIEMs can hold the same pattern
name with different mappings. Spaces do not matter, indexes are not space-scoped.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from app.scoring import FOUND, MISSING, UNKNOWN

from app.log import siem_label
from app.services import many_rows

logger = logging.getLogger(__name__)

TTL_S = 24 * 3600
# A pattern that matched no index is asked about again a minute on, not a day: it is what someone is
# fixing (an integration installed, data started), and the next sync must see it, or Rule Monitoring
# keeps "No index matches the index pattern" for a day. The minute keeps one sync, which asks for each
# space in turn, from asking twice.
NO_INDICES_TTL_S = 60

OK, NO_INDICES = "ok", "no_indices"

# Compact per-field record: [type, aggregatable, searchable, type_conflict]
Fields = Dict[str, List[Any]]
Fetcher = Callable[[str], Tuple[str, Any]]   # pattern -> ("ok", Fields) | ("no_indices", {}) | ("error", message)
# patterns -> whether each matches an index now: True, False, or None when the SIEM couldn't say
Exists = Callable[[List[str]], List[Optional[bool]]]

# The minute means a sync asks again about every pattern that matched no index, and a SIEM's rules can name
# dozens (Elastic's rules search integrations most installs don't have). Asked a ``_field_caps`` request
# each, that was dozens of requests at every sync to hear "still nothing". ``ensure`` now asks ``exists``
# about all of them in one request, and only a pattern that matches now (or that it couldn't tell about)
# gets its field caps. Field caps is still what first says a pattern matches nothing, and it is asked
# again of each once in ``TTL_S`` and after a restart (``_said_nothing``, kept in memory): a search and
# field caps could, in some corner, disagree on what a pattern matches, and field caps is the one that counts.
_said_nothing: Dict[Tuple[str, str], datetime] = {}    # (siem_id, pattern) -> when field caps last found no index
_said_nothing_lock = threading.Lock()


class Entry:
    __slots__ = ("status", "fields", "fetched_at", "last_error")

    def __init__(self, status: str, fields: Fields, fetched_at: Optional[datetime], last_error: str = ""):
        self.status, self.fields, self.fetched_at, self.last_error = status, fields, fetched_at, last_error


class MappingCatalogue:
    """Field catalogue for one SIEM. ``db=None`` keeps everything in memory (scripts, tests)."""

    def __init__(self, db: Any, siem_id: str, ttl_s: int = TTL_S):
        self.db, self.siem_id, self.ttl_s = db, siem_id, ttl_s
        self._entries: Dict[str, Entry] = {}

    # ── persistence ──────────────────────────────────────────────────────
    def _load(self, patterns: List[str]) -> None:
        if not self.db or not patterns:
            return
        marks = ",".join("?" * len(patterns))
        with self.db.get_shared_connection() as conn:
            rows = conn.execute(
                "SELECT pattern, status, fields_json, fetched_at, last_error FROM siem_field_catalogue "
                f"WHERE siem_id = ? AND pattern IN ({marks})",
                [self.siem_id, *patterns],
            ).fetchall()
        for pattern, status, fields_json, fetched_at, last_error in rows:
            try:
                fields = json.loads(fields_json) if fields_json else {}
            except ValueError:
                continue                                   # corrupt row: treat as never fetched
            self._entries[pattern] = Entry(status, fields, fetched_at, last_error or "")

    STORED_AT_ONCE = 25         # patterns a statement: a pattern's field list can run to hundreds of KB

    def _store(self, fetched: List[Tuple[str, str, Fields]], now: datetime) -> None:
        """Keep what was fetched of each pattern, ``(pattern, status, fields)``, in a few statements for all
        of them (many_rows): a statement each was a write to disk each."""
        if not self.db or not fetched:
            return
        rows = []
        for pattern, status, fields in fetched:
            body = json.dumps(fields, separators=(",", ":"), sort_keys=True)
            rows.append([self.siem_id, pattern, status, body, len(fields), hashlib.sha1(body.encode(), usedforsecurity=False).hexdigest(), now])  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 # a change fingerprint, not for security
        with self.db.get_shared_connection() as conn:
            many_rows.insert(
                conn, "INSERT INTO siem_field_catalogue "
                      "(siem_id, pattern, status, fields_json, field_count, fingerprint, fetched_at, last_error)",
                rows, group="(?, ?, ?, ?, ?, ?, ?, NULL)", at_most=self.STORED_AT_ONCE,
                tail="ON CONFLICT (siem_id, pattern) DO UPDATE SET status = EXCLUDED.status, "
                     "fields_json = EXCLUDED.fields_json, field_count = EXCLUDED.field_count, "
                     "fingerprint = EXCLUDED.fingerprint, fetched_at = EXCLUDED.fetched_at, last_error = NULL")

    def _record_error(self, pattern: str, message: str) -> None:
        if not self.db or pattern not in self._entries:
            return
        with self.db.get_shared_connection() as conn:
            conn.execute(
                "UPDATE siem_field_catalogue SET last_error = ? WHERE siem_id = ? AND pattern = ?",
                [message[:300], self.siem_id, pattern],
            )

    # ── refresh policy ───────────────────────────────────────────────────
    def _is_fresh(self, pattern: str, now: datetime) -> bool:
        entry = self._entries.get(pattern)
        if not (entry and entry.fetched_at):
            return False
        ttl = min(self.ttl_s, NO_INDICES_TTL_S) if entry.status == NO_INDICES else self.ttl_s
        return now - entry.fetched_at < timedelta(seconds=ttl)

    def ensure(self, patterns: Iterable[str], fetch: Fetcher, force: bool = False, workers: int = 20,
               exists: Optional[Exists] = None) -> Dict[str, int]:
        """Make sure every pattern has a usable entry, fetching only what is new, stale or forced.

        ``{"patterns", "cached", "refreshed", "failed", "absent"}``: ``refreshed`` were asked for their
        fields, ``absent`` were known to match no index and still don't (``exists``, one request for all
        of them; without it, and when forced, each is asked for its fields as any other)."""
        wanted = sorted({p for p in patterns if p})
        self._load([p for p in wanted if p not in self._entries])
        now = datetime.now()
        todo = [p for p in wanted if force or not self._is_fresh(p, now)]
        stats = {"patterns": len(wanted), "cached": len(wanted) - len(todo), "refreshed": 0, "failed": 0, "absent": 0}
        if not todo:
            return stats

        absent = self._still_absent(todo, exists, now) if exists is not None and not force else []
        if absent:
            self._store([(p, NO_INDICES, {}) for p in absent], now)       # kept as field caps finding nothing was
            for pattern in absent:
                self._entries[pattern] = Entry(NO_INDICES, {}, now)
            stats["absent"] = len(absent)
            todo = [p for p in todo if p not in set(absent)]
        results = []
        if todo:
            with ThreadPoolExecutor(max_workers=min(workers, len(todo))) as pool:
                results = list(pool.map(lambda p: (p, *self._safe_fetch(fetch, p)), todo))
        self._store([r for r in results if r[1] != "error"], now)
        for pattern, status, payload in results:
            if status == "error":
                stats["failed"] += 1
                self._record_error(pattern, str(payload))
                logger.warning("Mapping catalogue: could not fetch %r for SIEM %s: %s; keeping %s",
                               pattern, siem_label(self.siem_id), payload,
                               "the previous entry" if pattern in self._entries else "no entry (fields unknown)")
                continue
            with _said_nothing_lock:
                if status == NO_INDICES:
                    _said_nothing[(self.siem_id, pattern)] = now
                else:
                    _said_nothing.pop((self.siem_id, pattern), None)
            previous = self._entries.get(pattern)
            self._entries[pattern] = Entry(status, payload, now)
            stats["refreshed"] += 1
            if previous and previous.status == OK:
                self._log_changes(pattern, previous.fields, payload)
        return stats

    def _still_absent(self, todo: List[str], exists: Exists, now: datetime) -> List[str]:
        """Those of ``todo`` that matched no index when field caps was last asked (within ``ttl_s``, in this
        process) and that ``exists`` says match none now. One it couldn't tell about, or that raises, is
        left to field caps, as before."""
        with _said_nothing_lock:
            known = [p for p in todo
                     if (entry := self._entries.get(p)) is not None and entry.status == NO_INDICES
                     and (said := _said_nothing.get((self.siem_id, p))) is not None
                     and now - said < timedelta(seconds=self.ttl_s)]
        if not known:
            return []
        try:
            answers = list(exists(known))
        except Exception as exc:   # noqa: BLE001 - the sync goes on: each is asked for its fields instead
            logger.warning("Mapping catalogue: could not ask SIEM %s which of %d index patterns match an index now: %s",
                           siem_label(self.siem_id), len(known), exc)
            return []
        return [p for p, there in zip(known, answers) if there is False]

    @staticmethod
    def _safe_fetch(fetch: Fetcher, pattern: str) -> Tuple[str, Any]:
        try:
            return fetch(pattern)
        except Exception as exc:   # noqa: BLE001 - one bad pattern must not sink the sync
            return "error", f"{type(exc).__name__}: {exc}"

    def _log_changes(self, pattern: str, before: Fields, after: Fields) -> None:
        added, removed = set(after) - set(before), set(before) - set(after)
        retyped = [f for f in set(before) & set(after) if before[f][0] != after[f][0]]
        if added or removed or retyped:
            logger.info("Mapping catalogue: %r on SIEM %s changed: +%d fields, -%d fields, %d type changes",
                        pattern, siem_label(self.siem_id), len(added), len(removed), len(retyped))

    # ── answers ──────────────────────────────────────────────────────────
    def entry(self, pattern: str) -> Optional[Entry]:
        return self._entries.get(pattern)

    def check(self, indices: Iterable[str], fields: Iterable[str]) -> Tuple[Dict[str, Dict[str, Any]], List[Tuple[str, str, str, str]]]:
        """Facts per field (see ``app.scoring``) and the per-index rows shown in the Rule modal.

        A field is FOUND when any of the rule's indexes has it, MISSING when the
        indexes were checked and none does, UNKNOWN when no index could be checked.
        """
        indices = [i for i in indices if i]
        rows: List[Tuple[str, str, str, str]] = []
        facts: Dict[str, Dict[str, Any]] = {}
        for field in sorted(fields):
            fact = {"state": UNKNOWN, "type": "", "aggregatable": None, "no_index": False}
            checked = empty = 0
            for idx in indices:
                entry = self._entries.get(idx)
                if entry is None:
                    rows.append((idx, field, "?", "unknown"))
                    continue
                checked += 1
                info = entry.fields.get(field)
                if info is not None:
                    rows.append((idx, field, "Yes", str(info[0])))
                    if fact["state"] != FOUND:
                        fact.update(state=FOUND, type=str(info[0]), aggregatable=bool(info[1]))
                else:
                    empty += entry.status == NO_INDICES
                    rows.append((idx, field, "-", "no index" if entry.status == NO_INDICES else "missing"))
                    if fact["state"] == UNKNOWN:
                        fact["state"] = MISSING
            # Missing because every checked pattern matches no indices at all (not because the mapping lacks it).
            fact["no_index"] = fact["state"] == MISSING and empty == checked
            facts[field] = fact
        return facts, rows

    def pattern_states(self, patterns: Iterable[str]) -> List[Dict[str, Any]]:
        """For the Rule modal: does each of a rule's index patterns match any index, as of its last check?
        ``state`` is "found" (it matched indices; ``fields`` is how many fields they have), "no_index"
        (checked, and it matches no index) or "unknown" (not checked yet). Unknown is never reported as
        missing. ``error`` is the last re-check's failure, if any (the previous result stands)."""
        patterns = [p for p in dict.fromkeys(patterns) if p]
        self._load([p for p in patterns if p not in self._entries])
        out = []
        for pattern in patterns:
            entry = self._entries.get(pattern)
            state = ("unknown" if entry is None else "no_index" if entry.status == NO_INDICES
                     else "found" if entry.status == OK else "unknown")
            out.append({"pattern": pattern, "state": state, "fields": len(entry.fields) if state == "found" else 0,
                        "checked_at": entry.fetched_at if entry else None, "error": entry.last_error if entry else ""})
        return out

    def entries(self, patterns: Iterable[str]) -> Dict[str, Entry]:
        """The stored entry of each of ``patterns`` that has been checked (unchecked ones are left
        out: unknown, never missing)."""
        patterns = [p for p in dict.fromkeys(patterns) if p]
        self._load([p for p in patterns if p not in self._entries])
        return {p: self._entries[p] for p in patterns if p in self._entries}

    def describe(self, indices: Iterable[str]) -> Dict[str, Any]:
        """For the Rule modal: how fresh the mapping data behind a rule is."""
        self._load([i for i in indices if i and i not in self._entries])
        stamps = [e.fetched_at for i in indices if (e := self._entries.get(i)) and e.fetched_at]
        return {"patterns": len([i for i in indices if i]), "known": len(stamps),
                "oldest": min(stamps) if stamps else None}
