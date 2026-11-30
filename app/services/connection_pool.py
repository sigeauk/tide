"""
Bounded per-tenant DuckDB connection pool.

Background — TIDE 4.0.x (`DatabaseService.get_connection()`) opened a fresh
``duckdb.connect()`` for every request and closed it at the end of the
context manager. With the per-tenant DuckDB-per-file routing introduced
in 4.0.10 + Migration 37, that meant every page load paid the cost of a
file-open, WAL replay, catalog scan, and schema introspection. On the
heatmap and dashboard pages this dominated the request budget.

Design — Plan §3 (4.1.0):
    * Pool is keyed by absolute db_path (so the shared DB and each
      tenant DB get their own slot).
    * Up to ``MAX_TENANTS`` distinct db_paths kept hot; oldest is closed
      via LRU eviction when a 9th tenant arrives.
    * Up to ``MAX_PER_TENANT`` connections per db_path (DuckDB connection
      objects are not safe to share across threads concurrently — the
      Queue gates that automatically).
    * Each fresh connection is tuned once with ``PRAGMA threads`` and
      ``PRAGMA memory_limit``; both values are read from settings so we
      can tune per-environment without code changes.
    * ``acquire(db_path)`` is a context manager. On exit the connection
      goes back to the queue if there is room; otherwise it is closed.
    * No third-party dependencies (air-gap constraint).

Nothing is left open on a connection (7.1.5):
    DuckDB keeps a transaction open on a connection for as long as a result
    on it has rows not fetched: after ``execute(...).fetchone()``, even of
    a one-row result, or an ``execute`` of a query whose result is never
    read. While any connection of a database is inside a transaction, no
    checkpoint runs on that database, so what a sync writes stays in its
    WAL and in memory, and the file grows when it is checkpointed at last.
    So:
    * ``fetchone`` reads a little ahead (``_AHEAD`` rows): a result that
      short is read whole there and then, which ends its transaction. The
      caller gets the same rows, one at a time, as before.
    * As a connection goes back to the pool, whatever is still open on it
      is ended: a longer result left half-read, a query never read, or a
      transaction begun and never committed (rolled back, with a warning:
      that one is a bug in the caller).
    * A connection used after its ``with`` block ended raises: by then it
      may be another request's.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import traceback
from collections import OrderedDict, deque
from contextlib import contextmanager
from queue import Empty, Queue
from typing import Optional

# Per-process record of DB files whose lazy schema-fix migrations have
# already been applied. Keyed by absolute db_path so each tenant DB is
# checked exactly once per worker process.
_TENANT_MIGRATED: set[str] = set()
_MIGRATION_LOCK = threading.Lock()

import duckdb

from app.services import db_fatal
from app.services.apm import capture_duckdb_span

logger = logging.getLogger(__name__)

# Sizing — Plan §3 (8 × 2). Tunable via env vars for benchmarking but the
# defaults are what we ship.
MAX_TENANTS: int = int(os.getenv("TIDE_POOL_MAX_TENANTS", "8"))
MAX_PER_TENANT: int = int(os.getenv("TIDE_POOL_MAX_PER_TENANT", "2"))

# DuckDB tuning — applied once when each connection is created.
DUCKDB_THREADS: int = int(os.getenv("TIDE_DUCKDB_THREADS", "4"))
DUCKDB_MEMORY_LIMIT: str = os.getenv("TIDE_DUCKDB_MEMORY_LIMIT", "512MB")


class _Slot:
    """Per-db_path queue + lock pair."""

    __slots__ = ("queue", "lock")

    def __init__(self) -> None:
        self.queue: Queue = Queue(maxsize=MAX_PER_TENANT)
        self.lock = threading.Lock()


# Statements DuckDB runs to the end at once: what they give back (a count, nothing) is already whole, so
# they leave no transaction open. Any other statement (SELECT, WITH, SHOW, DESCRIBE, PRAGMA, …) is read as
# a stream, and its transaction stays open until its last row is fetched.
_NO_STREAM = frozenset((
    "INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "CREATE", "ALTER", "DROP", "COMMENT", "SET", "RESET",
    "CHECKPOINT", "FORCE", "VACUUM", "ANALYZE", "ATTACH", "DETACH", "USE", "INSTALL", "LOAD", "COPY", "EXPORT",
    "IMPORT", "BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT"))
_BEGINS = frozenset(("BEGIN", "START"))
_ENDS = frozenset(("COMMIT", "END", "ROLLBACK", "ABORT"))
# Ways of fetching a whole result at once, which reads it to its end.
_WHOLE = frozenset(("df", "fetchdf", "fetch_df", "fetchnumpy", "arrow", "fetch_arrow_table", "pl"))
_AHEAD = 256        # rows fetchone reads ahead: a result shorter than this is read whole at its first row
_FIRST_WORD = re.compile(r"(?:\s+|--[^\n]*(?:\n|$)|/\*.*?\*/|\()*([A-Za-z]+)", re.S)

USED_AFTER = ("This database connection was used after its 'with' block ended. It went back to the pool then, and "
              "may be another request's by now: read what you need from it inside the block.")
ROWS_TAKEN = ("Rows of this result were already fetched one at a time, so the whole of it can't be fetched as a "
              "frame: fetch it one way or the other.")


def _first_word(statement) -> str:
    """A statement's first keyword, in capitals: past any white space, comments and opening brackets.
    '' when it isn't text or has none."""
    found = _FIRST_WORD.match(statement) if isinstance(statement, str) else None
    return found.group(1).upper() if found else ""


class _InstrumentedDuckDBConnection:
    """Proxy that preserves DuckDB chaining while capturing query spans. A DuckDB fatal error is
    passed to db_fatal here, even when the caller goes on to catch it.

    It also sees to it that nothing stays open on the connection (the module's docstring says why):
    ``fetchone`` and ``fetchmany`` read a short result whole, it knows whether a result or a transaction may
    still be open (``_settle``, as the pool takes the connection back), and once given back it refuses to be
    used."""

    __slots__ = ("_conn", "_path", "_unread", "_stream", "_begun", "_ahead", "_taken", "_released")

    def __init__(self, conn: duckdb.DuckDBPyConnection, db_path: str = "") -> None:
        self._conn = conn
        self._path = db_path
        self._unread = False        # the last statement's result may have rows not fetched yet
        self._stream = False        # ... and DuckDB keeps a transaction open while it has
        self._begun = False         # a transaction was begun and not ended
        self._ahead: deque = deque()    # rows fetchone or fetchmany read ahead, not handed out yet
        self._taken = False         # rows of this result were handed out by fetchone or fetchmany
        self._released = False      # given back to the pool

    def _usable(self) -> None:
        if self._released:
            raise RuntimeError(USED_AFTER)

    def _ran(self, statement, ok: bool = True) -> None:
        """Note the statement just run: its result is the one to read now, and it may begin or end a transaction."""
        word = _first_word(statement)
        self._ahead.clear()
        self._taken = False
        self._unread = ok
        self._stream = ok and word not in _NO_STREAM
        if word in _BEGINS and ok:
            self._begun = True
        elif word in _ENDS and ok:
            self._begun = False

    def execute(self, *args, **kwargs):
        self._usable()
        statement = args[0] if args else kwargs.get("query", "")
        with capture_duckdb_span(statement):
            try:
                self._conn.execute(*args, **kwargs)
            except Exception as exc:
                self._ran(statement, ok=False)
                db_fatal.handle(self._path, exc)
                raise
        self._ran(statement)
        return self

    def executemany(self, *args, **kwargs):
        self._usable()
        statement = args[0] if args else kwargs.get("query", "")
        with capture_duckdb_span(statement):
            try:
                self._conn.executemany(*args, **kwargs)
            except Exception as exc:
                self._ran(statement, ok=False)
                db_fatal.handle(self._path, exc)
                raise
        self._ran(statement)
        return self

    def sql(self, *args, **kwargs):
        self._usable()
        statement = args[0] if args else kwargs.get("query", "")
        with capture_duckdb_span(statement):
            try:
                out = self._conn.sql(*args, **kwargs)
            except Exception as exc:
                db_fatal.handle(self._path, exc)
                raise
        # A query comes back as a relation, which runs only when it is fetched and is then read whole; any
        # other statement has run by now, so one that begins or ends a transaction is noted.
        word = _first_word(statement)
        if word in _BEGINS:
            self._begun = True
        elif word in _ENDS:
            self._begun = False
        return out

    # ── reading a result ────────────────────────────────────────────────
    def _read(self, size: int) -> list:
        """Up to ``size`` more rows. Fewer than asked for is the end of the result, and of its transaction."""
        rows = self._conn.fetchmany(size)
        if len(rows) < size:
            self._unread = False
        return rows

    def fetchone(self):
        """The next row, or None: as DuckDB's, but reading ``_AHEAD`` rows at a time, so a result shorter than
        that is read to its end here and holds no transaction open afterwards."""
        self._usable()
        if not self._ahead and self._unread:
            self._ahead.extend(self._read(_AHEAD))
        if not self._ahead:
            return None
        self._taken = True
        return self._ahead.popleft()

    def fetchmany(self, size: int = 1) -> list:
        self._usable()
        rows = [self._ahead.popleft() for _ in range(min(int(size), len(self._ahead)))]
        if len(rows) < size and self._unread:
            rows.extend(self._read(max(int(size) - len(rows), _AHEAD)))
            while len(rows) > size:
                self._ahead.appendleft(rows.pop())
        if rows:
            self._taken = True
        return rows

    def fetchall(self) -> list:
        self._usable()
        rows = list(self._ahead)
        self._ahead.clear()
        if self._unread:
            rows.extend(self._conn.fetchall())
            self._unread = False
        return rows

    def __getattr__(self, name):
        self._usable()
        attr = getattr(self._conn, name)
        if name in _WHOLE:
            if self._taken:
                raise RuntimeError(ROWS_TAKEN)

            def whole(*args, **kwargs):
                out = attr(*args, **kwargs)
                self._unread = False
                return out
            return whole
        if name in ("begin", "commit", "rollback"):
            def transaction(*args, **kwargs):
                out = attr(*args, **kwargs)
                self._begun = name == "begin"
                return out
            return transaction
        return attr

    # ── going back to the pool ──────────────────────────────────────────
    def _settle(self) -> Optional[str]:
        """End what the caller left open, as the connection goes back to the pool, and refuse any later use.
        Returns None when nothing was open (most of the time: nothing is run), "result" when a result left
        unread was closed, "transaction" when a transaction begun and never ended was rolled back, and
        "failed" when it couldn't be ended (the pool closes the connection instead).

        One ROLLBACK does all of it: it ends a transaction that was begun, and where none was, DuckDB refuses
        it but has by then closed the unread result and the transaction it kept open."""
        self._released = True
        self._ahead.clear()
        if not (self._begun or (self._unread and self._stream)):
            return None
        try:
            self._conn.execute("ROLLBACK")
        except duckdb.TransactionException:
            return "result"         # no transaction had been begun: only a result was open
        except Exception:  # noqa: BLE001 - the pool closes it
            return "failed"
        return "transaction"

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        exit_method = getattr(self._conn, "__exit__", None)
        if exit_method is None:
            return False
        return exit_method(exc_type, exc, tb)


def _caller() -> str:
    """Where the connection being given back was used: the nearest frames outside the pool, the database
    service's own connection helpers and contextlib, innermost last."""
    skip = (os.sep + "contextlib.py", os.sep + "connection_pool.py")
    frames = [f for f in traceback.extract_stack(limit=14)
              if not f.filename.endswith(skip) and f.name not in ("get_connection", "get_shared_connection")]
    return " > ".join(f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in frames[-3:]) or "unknown"


class ConnectionPool:
    """Thread-safe LRU pool of DuckDB connections, bounded per db_path."""

    def __init__(self) -> None:
        # OrderedDict gives us O(1) move-to-end + O(1) popitem(last=False)
        # for LRU eviction.
        self._slots: "OrderedDict[str, _Slot]" = OrderedDict()
        self._lock = threading.Lock()
        # Counters exposed for /health and tests.
        self.hits: int = 0
        self.misses: int = 0
        self.evictions: int = 0
        # What connections came back with still open, and had ended (_InstrumentedDuckDBConnection._settle):
        # results left unread, and transactions begun and never ended (each of those is a caller's bug).
        self.results_closed: int = 0
        self.transactions_rolled_back: int = 0

    # ---- internal helpers --------------------------------------------------

    def _get_or_create_slot(self, db_path: str) -> _Slot:
        with self._lock:
            slot = self._slots.get(db_path)
            if slot is None:
                # Evict LRU slot if we are about to exceed the cap.
                while len(self._slots) >= MAX_TENANTS:
                    evicted_path, evicted_slot = self._slots.popitem(last=False)
                    self._drain_slot(evicted_slot, evicted_path)
                    self.evictions += 1
                slot = _Slot()
                self._slots[db_path] = slot
            else:
                # Mark as most-recently-used.
                self._slots.move_to_end(db_path, last=True)
            return slot

    def _drain_slot(self, slot: _Slot, db_path: str) -> None:
        """Close every cached connection in *slot*. Called under LRU eviction
        and during ``close_all``. Errors are logged but never raised — a
        misbehaving connection must not block pool teardown."""
        with slot.lock:
            while True:
                try:
                    conn = slot.queue.get_nowait()
                except Empty:
                    break
                try:
                    conn.close()
                except Exception as exc:  # pragma: no cover
                    logger.warning("ConnectionPool: failed to close %s: %s", db_path, exc)

    @staticmethod
    def _open(db_path: str) -> duckdb.DuckDBPyConnection:
        """Open a fresh DuckDB connection and apply per-process tuning.

        We always open writable; DuckDB read-only mode can serve stale
        catalogs from the WAL between processes (see ``app/database.py``
        legacy comment) and the locking guarantee we need is "one writer
        at a time", which the pool's per-slot Queue already enforces."""
        conn = duckdb.connect(db_path, read_only=False)
        try:
            conn.execute(f"PRAGMA threads={DUCKDB_THREADS}")
            conn.execute(f"PRAGMA memory_limit='{DUCKDB_MEMORY_LIMIT}'")
        except Exception as exc:  # pragma: no cover - PRAGMA must never block usage
            logger.warning("ConnectionPool: PRAGMA tuning failed for %s: %s", db_path, exc)
        # 4.1.19: self-healing tenant schema fix. Some early tenant DBs
        # were created without a PRIMARY KEY on threat_actors.name (the
        # canonical DDL has one, but the DDL drifted at some point in
        # 4.1.x). Without that PK the OpenCTI sync's ``ON CONFLICT
        # (name)`` upsert silently fails for every row, so OpenCTI data
        # never lands in the tenant DB. Apply the fix lazily, once per
        # process per DB.
        _maybe_repair_threat_actors_pk(conn, db_path)
        # App-wide reference data (ATT&CK, NIST, Sigma index) is attached
        # read-only to every connection; copies stored locally would shadow it.
        from app.services import reference_db
        reference_db.attach(conn)
        reference_db.drop_legacy_copies(conn, key=db_path)
        return conn

    # ---- public API --------------------------------------------------------

    @contextmanager
    def acquire(self, db_path: str):
        """Yield a pooled DuckDB connection for *db_path*.

        Behaviour:
          * Try to reuse an idle connection from the slot's queue (hit).
          * Otherwise open a fresh one (miss).
          * On exit, end whatever the caller left open on it (a result
            not read to its end, a transaction never committed), then
            return the connection to the queue if there is room; else
            close it. The object the caller held refuses any later use.
          * On any exception during use we close the connection rather
            than recycling it — DuckDB does not document recoverability
            from arbitrary exceptions and a poisoned connection would
            silently break the next request.
          * A DuckDB fatal error restarts TIDE (db_fatal); a file left
            unavailable after one is refused, saying why.
        """
        db_fatal.check_available(db_path)
        slot = self._get_or_create_slot(db_path)
        conn: Optional[duckdb.DuckDBPyConnection]
        try:
            conn = slot.queue.get_nowait()
            self.hits += 1
        except Empty:
            try:
                conn = self._open(db_path)
            except Exception as exc:
                db_fatal.handle(db_path, exc)
                raise
            self.misses += 1

        poisoned = False
        held = _InstrumentedDuckDBConnection(conn, db_path)
        try:
            yield held
        except Exception as exc:
            poisoned = True
            db_fatal.handle(db_path, exc)
            raise
        finally:
            if conn is not None:
                if not poisoned:
                    left = held._settle()
                    if left == "result":
                        self.results_closed += 1
                    elif left == "transaction":
                        self.transactions_rolled_back += 1
                        logger.warning(
                            "A database connection came back with a transaction begun and never committed; it was "
                            "rolled back, so what it wrote is not kept. Database %s, used by: %s",
                            os.path.basename(db_path), _caller())
                    elif left == "failed":
                        poisoned = True
                else:
                    held._released = True
                if poisoned:
                    try:
                        conn.close()
                    except Exception:  # pragma: no cover
                        pass
                else:
                    try:
                        slot.queue.put_nowait(conn)
                    except Exception:
                        # Queue full — close the surplus connection.
                        try:
                            conn.close()
                        except Exception:  # pragma: no cover
                            pass

    def close_all(self) -> None:
        """Close every cached connection. Called on app shutdown."""
        with self._lock:
            paths = list(self._slots.items())
            self._slots.clear()
        for db_path, slot in paths:
            self._drain_slot(slot, db_path)

    def evict(self, db_path: str) -> None:
        """Drop and close every cached connection for *db_path*.

        Used by maintenance jobs that need exclusive cross-connection
        access to a DuckDB file (e.g. the per-tenant rule distributor,
        which ATTACHes the tenant DB onto the shared connection \u2014
        DuckDB rejects that ATTACH while another connection in the same
        process holds the file open). Subsequent ``acquire(db_path)``
        calls will lazily open a fresh connection."""
        with self._lock:
            slot = self._slots.pop(db_path, None)
        if slot is not None:
            self._drain_slot(slot, db_path)

    def open_paths(self) -> list:
        """The database files the pool holds connections for now, most recently used last."""
        with self._lock:
            return list(self._slots)

    def stats(self) -> dict:
        """Snapshot of pool counters and current occupancy. Cheap; safe to
        call from /health."""
        with self._lock:
            occupancy = {p: s.queue.qsize() for p, s in self._slots.items()}
        return {
            "max_tenants": MAX_TENANTS,
            "max_per_tenant": MAX_PER_TENANT,
            "tenants_cached": len(occupancy),
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "results_closed": self.results_closed,
            "transactions_rolled_back": self.transactions_rolled_back,
            "occupancy": occupancy,
        }


# Module-level singleton — there is exactly one DuckDB process per app
# process, so a single pool is the correct shape. NOT a tenant cache (the
# `acquire(db_path)` API is keyed by physical file path) so this is allowed
# by the P2 forbidden-pattern grep test.
_pool: ConnectionPool = ConnectionPool()


def get_pool() -> ConnectionPool:
    return _pool


# Canonical column list for the threat_actors table, used by the lazy
# schema repair below. Must stay in lockstep with the DDL in
# ``app.services.tenant_manager._create_tenant_schema`` and
# ``app.services.database.DatabaseService._init_shared_schema``.
_THREAT_ACTORS_DDL = (
    "CREATE TABLE threat_actors_new ("
    "name VARCHAR PRIMARY KEY, "
    "description VARCHAR, "
    "ttps VARCHAR[], "
    "ttp_count INTEGER, "
    "aliases VARCHAR, "
    "origin VARCHAR, "
    "last_updated TIMESTAMP, "
    "source VARCHAR[], "
    "client_id VARCHAR"
    ")"
)
_THREAT_ACTORS_COPY = (
    "INSERT INTO threat_actors_new "
    "SELECT name, "
    "       ANY_VALUE(description), "
    "       ANY_VALUE(ttps), "
    "       ANY_VALUE(ttp_count), "
    "       ANY_VALUE(aliases), "
    "       ANY_VALUE(origin), "
    "       MAX(last_updated), "
    "       ANY_VALUE(source), "
    "       ANY_VALUE(client_id) "
    "FROM threat_actors "
    "WHERE name IS NOT NULL "
    "GROUP BY name"
)


def _maybe_repair_threat_actors_pk(conn, db_path: str) -> None:
    """Add the missing PRIMARY KEY on threat_actors.name if absent.

    Idempotent and bounded to one run per (process, db_path). Safe to
    call against the shared DB (where the PK already exists -> no-op)
    and against any tenant DB. If the table doesn't exist yet (very
    young tenant DB created before the table-creation migration ran)
    this is also a no-op; the next ``_create_tenant_schema`` call will
    create the table with the PK in place.
    """
    if db_path in _TENANT_MIGRATED:
        return
    with _MIGRATION_LOCK:
        if db_path in _TENANT_MIGRATED:
            return
        try:
            exists = conn.execute(
                "SELECT 1 FROM information_schema.tables "
                "WHERE table_name = 'threat_actors' AND table_schema = 'main'"
            ).fetchone()
            if not exists:
                _TENANT_MIGRATED.add(db_path)
                return
            has_pk = conn.execute(
                "SELECT 1 FROM duckdb_constraints() "
                "WHERE table_name = 'threat_actors' "
                "AND constraint_type = 'PRIMARY KEY'"
            ).fetchone()
            if has_pk:
                _TENANT_MIGRATED.add(db_path)
                return
            logger.warning(
                "ConnectionPool: %s has threat_actors without PRIMARY KEY "
                "on name; rebuilding (4.1.19 schema repair).", db_path,
            )
            conn.execute("BEGIN")
            try:
                conn.execute("DROP TABLE IF EXISTS threat_actors_new")
                conn.execute(_THREAT_ACTORS_DDL)
                conn.execute(_THREAT_ACTORS_COPY)
                conn.execute("DROP TABLE threat_actors")
                conn.execute("ALTER TABLE threat_actors_new RENAME TO threat_actors")
                conn.execute("COMMIT")
                logger.warning(
                    "ConnectionPool: threat_actors PK repair complete for %s",
                    db_path,
                )
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            _TENANT_MIGRATED.add(db_path)
        except Exception as exc:
            # Don't fail the connection open; the worst case is the
            # next OpenCTI sync continues to log the binder error, but
            # the rest of the app keeps working. Mark as attempted so
            # we don't loop on every acquire.
            logger.error(
                "ConnectionPool: threat_actors PK repair failed for %s: %s",
                db_path, exc,
            )
            _TENANT_MIGRATED.add(db_path)
