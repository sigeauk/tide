"""One rule sync of a client at a time.

Two syncs of one client ran side by side whenever two were asked for close together: two people pressing
Sync, a simulation's two replays ending in the same second, a rule's refresh while the maintenance window
synced its client. Both read the same rules from the SIEM and wrote the same rows. :func:`turn` gives each
sync of a client its turn, wherever it was started from: the second waits for the first to end, then runs.

- It still runs. Only a sync that starts after it was asked for is sure to see what its asker had just
  changed in the SIEM, so the one already running can't stand in for it.
- Syncs of different clients don't wait for each other.
- :func:`syncing` says whether a sync of a client is running now, whoever started it.
- A sync that has waited ``WAIT_S`` goes ahead, with a warning in the log: one that hangs must not hold
  up every later sync of its client. That is no worse than before there were turns.
"""
from __future__ import annotations

import contextvars
import logging
import threading
import time
from contextlib import contextmanager
from typing import Callable, Dict, Iterator, Optional

from app.log import client_label

logger = logging.getLogger(__name__)

WAIT_S = 30 * 60        # how long a sync waits for its turn before going ahead anyway
NOTED_S = 0.5           # a wait this long or longer is a step of the sync that waited

_lock = threading.Lock()
_turns: Dict[str, threading.RLock] = {}     # a client's turn; re-entrant, so a sync that starts one of its own doesn't wait for itself
_running: Dict[str, int] = {}               # how many syncs of each client are running now (1, bar one that gave up waiting)
# What to call when a sync that had to wait gets its turn (the Sync tracker stops saying it is waiting).
_on_turn: contextvars.ContextVar[Optional[Callable[[], None]]] = contextvars.ContextVar("tide_sync_on_turn", default=None)


@contextmanager
def telling(on_turn: Optional[Callable[[], None]]) -> Iterator[None]:
    """Within the block, a sync on this thread that had to wait calls ``on_turn`` as its turn comes."""
    token = _on_turn.set(on_turn)
    try:
        yield
    finally:
        _on_turn.reset(token)


@contextmanager
def turn(client_id: str) -> Iterator[float]:
    """Run the block as this client's sync, once any sync of it already running has ended. Gives the
    seconds it waited."""
    with _lock:
        gate = _turns.setdefault(client_id, threading.RLock())
    asked = time.perf_counter()
    held = gate.acquire(timeout=WAIT_S)
    waited = time.perf_counter() - asked
    if not held:
        logger.warning("A sync of client %s has waited %d minutes for another to end and is going ahead beside it",
                       client_label(client_id), int(waited // 60))
    with _lock:
        _running[client_id] = _running.get(client_id, 0) + 1
    told = _on_turn.get()
    if told is not None and waited >= NOTED_S:
        try:
            told()
        except Exception:   # noqa: BLE001 - a tracker's message never stops a sync
            logger.debug("Could not tell a sync's tracker that its turn came", exc_info=True)
    try:
        yield waited
    finally:
        with _lock:
            left = _running.get(client_id, 1) - 1
            if left > 0:
                _running[client_id] = left
            else:
                _running.pop(client_id, None)
        if held:
            gate.release()


def syncing(client_id: str) -> bool:
    """Is a rule sync of this client running now, however it was started?"""
    with _lock:
        return _running.get(client_id, 0) > 0
