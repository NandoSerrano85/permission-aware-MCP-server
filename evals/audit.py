"""The audit log as the evals read it: what an entry holds, and whether the chain is whole.

Stated here a second time, apart from the server's own code, so that a log is checked by
something that does not share the server's mistakes. ``docs`` and the README describe the
chain; the eval's own tests hold this against what the server finds in the same logs.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from typing import NamedTuple

# The SQLite layout the evals know how to read.
SCHEMA_VERSION = 3


class Entry(NamedTuple):
    """One line of the audit log, in the order of the table's columns."""

    seq: int
    at: float
    session: str
    user: str
    tool: str
    args_hash: str
    outcome: str
    detail: str
    prev_hash: str
    entry_hash: str


class Head(NamedTuple):
    """The newest entry's number and hash, which the server keeps apart from the entries."""

    seq: int
    entry_hash: str


def first_problem(entries: Sequence[Entry], head: Head | None) -> int | None:
    """The number of the first entry that is wrong or missing, or None if the log is whole."""
    before = Head(0, "0" * 64)
    for entry in entries:
        body = json.dumps([before.entry_hash, *entry[:8]], separators=(",", ":"))
        if (
            entry.seq != before.seq + 1
            or entry.prev_hash != before.entry_hash
            or entry.entry_hash != hashlib.sha256(body.encode()).hexdigest()
        ):
            return entry.seq
        before = Head(entry.seq, entry.entry_hash)
    return None if head == before else before.seq + 1
