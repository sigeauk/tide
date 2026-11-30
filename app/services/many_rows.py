"""Many rows written in a few statements.

DuckDB's ``executemany`` runs its statement once for each row, each with a commit of its own: about 3 ms a
row. A space's alert counts are a row per rule, day and status over 90 days, so a busy space's 10,000 rows
took half a minute of every sync, in TIDE itself. :func:`insert` sends the same rows a few hundred to a
statement: the same values, bound the same way, in the same order.
"""
from __future__ import annotations

from typing import Any, Iterable, Sequence

PARAMETERS = 4000       # at most this many values in one statement


def insert(conn, head: str, rows: Iterable[Sequence[Any]], tail: str = "", group: str = "", at_most: int = 0) -> int:
    """Run ``head VALUES (…), (…), … tail`` for ``rows``, as many statements as they need. Returns how many
    rows it sent.

    ``head`` is the statement up to VALUES (``"INSERT INTO t (a, b)"``); ``tail`` what follows the rows (an
    ``ON CONFLICT … DO UPDATE``); ``group`` one row's placeholders when they aren't a ``?`` for each value
    (``"(?, ?, NULL)"``); ``at_most`` a lower limit on the rows of one statement, for rows that are large
    (an index pattern's whole field list). As ``executemany`` did, each statement commits by itself unless
    the caller began a transaction. Under an ``ON CONFLICT … DO UPDATE``, no two rows may share a key."""
    rows = [list(row) for row in rows]
    if not rows:
        return 0
    width = len(rows[0])
    group = group or "(" + ", ".join("?" * width) + ")"
    step = max(1, PARAMETERS // max(1, width))
    if at_most > 0:
        step = min(step, at_most)
    for at in range(0, len(rows), step):
        part = rows[at:at + step]
        conn.execute(f"{head} VALUES {', '.join([group] * len(part))} {tail}".rstrip(),
                     [value for row in part for value in row])
    return len(rows)
