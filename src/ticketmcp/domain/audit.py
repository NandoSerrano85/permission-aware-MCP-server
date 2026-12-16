"""The audit log's integrity: argument hashing and the hash chain.

Arguments are hashed, not stored, because ticket text and work notes can hold personal
data. Each entry's hash covers the entry before it, so editing or deleting a line
breaks every hash after it. Deleting the newest lines leaves nothing after them to
break, so the newest entry is also recorded separately, as the head.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from ticketmcp.domain.models import AuditEntry, AuditHead

GENESIS = "0" * 64


def hash_arguments(arguments: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical JSON form of a tool call's arguments."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def chain_hash(
    prev_hash: str,
    seq: int,
    at: float,
    session: str,
    user: str,
    tool: str,
    args_hash: str,
    outcome: str,
    detail: str,
) -> str:
    """Hash of one entry, including the hash of the entry before it."""
    body = json.dumps(
        [prev_hash, seq, at, session, user, tool, args_hash, outcome, detail],
        separators=(",", ":"),
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def first_broken_link(entries: Sequence[AuditEntry]) -> int | None:
    """Return the ``seq`` of the first entry that fails verification, or ``None``.

    An entry fails when its stored hash does not match its contents, when it does not
    point at the entry before it, or when a sequence number is missing.
    """
    prev_hash = GENESIS
    expected_seq = 1
    for entry in entries:
        recomputed = chain_hash(
            prev_hash,
            entry.seq,
            entry.at,
            entry.session,
            entry.user,
            entry.tool,
            entry.args_hash,
            entry.outcome,
            entry.detail,
        )
        if (
            entry.seq != expected_seq
            or entry.prev_hash != prev_hash
            or entry.entry_hash != recomputed
        ):
            return entry.seq
        prev_hash = entry.entry_hash
        expected_seq += 1
    return None


def first_problem(entries: Sequence[AuditEntry], head: AuditHead | None) -> int | None:
    """Like ``first_broken_link``, and also checks that the log ends where it should.

    Returns the ``seq`` of the first bad or missing entry, or ``None``.
    """
    broken = first_broken_link(entries)
    if broken is not None:
        return broken
    last = AuditHead(entries[-1].seq, entries[-1].entry_hash) if entries else AuditHead(0, GENESIS)
    return None if head == last else last.seq + 1
