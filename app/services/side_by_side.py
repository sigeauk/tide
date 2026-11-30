"""Reads of a rule sync that don't depend on one another, made side by side.

A sync asks Kibana and Elasticsearch some thirty things: each space's pages of rules, the newest events,
how late events arrive, each space's alert counts, closed cases and outcomes, each space's exception
lists. Asked one after another, the sync takes the sum of their answers' times; most of them need no
other's answer, so :class:`Reads` asks up to ``TIDE_SYNC_PARALLEL`` of them at once (default 4), and the
sync takes about as long as its slowest chain.

- ``Reads.submit(fn, *args)`` starts ``fn`` on a worker and gives a :class:`Read`. ``Read.result()`` waits
  for its answer (or raises what ``fn`` raised); ``Read.ms`` is how long ``fn`` took.
- Only the asking goes to a worker. What is kept of an answer (anything written to TIDE's databases, a
  sync's step times) is the caller's, in the caller's order: the order it always had.
- A worker runs in a copy of the caller's context, so its log lines carry the sync's run and client.
- With ``TIDE_SYNC_PARALLEL=1`` nothing is started early: a read is made when its result is asked for, on
  the caller's thread, so a sync asks one thing after another exactly as it did before. The same when no
  ``Reads`` is given (:data:`ONE_AT_A_TIME`): a one-rule sync, tests.

Nothing here runs in the background: the workers live for one sync and are gone when it ends.
"""
from __future__ import annotations

import contextvars
import os
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Callable, Optional

DEFAULT = 4
MOST = 16


def setting() -> int:
    """``TIDE_SYNC_PARALLEL``: how many reads a sync makes at once (1 to 16; 1 is one after another)."""
    try:
        wanted = int(os.getenv("TIDE_SYNC_PARALLEL", "") or DEFAULT)
    except ValueError:
        wanted = DEFAULT
    return max(1, min(MOST, wanted))


class Read:
    """One read: started on a worker by ``Reads.submit``, or made when its result is first asked for."""

    __slots__ = ("_fn", "_args", "_kwargs", "_future", "_done", "_value", "_error", "ms")

    def __init__(self, fn: Callable[..., Any], args: tuple, kwargs: dict) -> None:
        self._fn, self._args, self._kwargs = fn, args, kwargs
        self._future: Optional[Future] = None
        self._done = False
        self._value: Any = None
        self._error: Optional[BaseException] = None
        self.ms = 0.0          # how long the read itself took, whichever thread made it

    def _run(self) -> None:
        started = time.perf_counter()
        try:
            self._value = self._fn(*self._args, **self._kwargs)
        except BaseException as exc:  # noqa: BLE001 - raised again where the result is asked for
            self._error = exc
        finally:
            self.ms = (time.perf_counter() - started) * 1000
            self._done = True

    def result(self) -> Any:
        """The read's answer; what it raised is raised here, each time it is asked."""
        if self._future is not None:
            self._future.result()
        elif not self._done:
            self._run()
        if self._error is not None:
            raise self._error
        return self._value


class Reads:
    """Up to ``parallel`` reads at once (``TIDE_SYNC_PARALLEL`` when not given). Use as a context manager,
    or ``close()`` it: a sync's reads end with the sync."""

    def __init__(self, parallel: Optional[int] = None) -> None:
        self.parallel = max(1, int(parallel)) if parallel is not None else setting()
        self._pool = (ThreadPoolExecutor(max_workers=self.parallel, thread_name_prefix="tide-sync-read")
                      if self.parallel > 1 else None)

    def submit(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Read:
        read = Read(fn, args, kwargs)
        if self._pool is not None:
            read._future = self._pool.submit(contextvars.copy_context().run, read._run)
        return read

    def close(self) -> None:
        if self._pool is not None:
            self._pool.shutdown(wait=True, cancel_futures=True)

    def __enter__(self) -> "Reads":
        return self

    def __exit__(self, *_exc) -> bool:
        self.close()
        return False


ONE_AT_A_TIME = Reads(1)        # each read made when its result is asked for: for callers that pass none
