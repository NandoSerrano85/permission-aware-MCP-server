"""Search cursors: opaque handles to the next page of one user's search.

A cursor is a random value handed to the model. The server keeps only hashes of it,
with the user it was issued to, the position of the next page in the backend's
results, and an expiry. Nothing in the cursor itself can be read or altered to move
the position: changing a character makes it a cursor the server never issued.

The binding to the search term is a hash over the cursor and the term together, so
the state file holds no search term, and a stored binding cannot be matched against
guessed terms without the cursor, which is never stored.
"""

from __future__ import annotations

import hashlib
import secrets

from ticketmcp.domain.models import SearchCursor

PREFIX = "cur_"
_RANDOM_BYTES = 18  # 144 bits: 24 URL-safe characters

UNKNOWN = "unknown cursor; search again without one"
OTHER_SEARCH = "this cursor belongs to a different search; repeat the search with the same text"
EXPIRED = "this cursor has expired; search again without one"


def new_handle() -> str:
    """A fresh cursor for the model to hold."""
    return PREFIX + secrets.token_urlsafe(_RANDOM_BYTES)


def handle_key(handle: str) -> str:
    """The stored form of a cursor. The cursor itself is never stored."""
    return hashlib.sha256(f"cursor:{handle}".encode()).hexdigest()


def term_binding(handle: str, term: str) -> str:
    """Hash that ties a cursor to the search term it continues."""
    return hashlib.sha256(f"term:{handle}\x00{term}".encode()).hexdigest()


def cursor_refusal(
    record: SearchCursor | None, handle: str, user: str, term: str, now: float
) -> tuple[str, str] | None:
    """Decide whether a cursor may be used.

    Returns ``None`` to proceed, or ``(message_for_caller, detail_for_audit)``. Another
    user's cursor gets the same answer as one never issued, so a caller cannot learn
    that it exists. The audit detail says which it was.
    """
    if record is None:
        return (UNKNOWN, "no cursor with this id (never issued, altered, or purged)")
    if record.user != user:
        return (UNKNOWN, f"cursor belongs to '{record.user}', not '{user}'")
    if not secrets.compare_digest(record.binding, term_binding(handle, term)):
        return (OTHER_SEARCH, "cursor was issued for a different search term")
    if now >= record.expires_at:
        return (EXPIRED, "cursor expired")
    return None
