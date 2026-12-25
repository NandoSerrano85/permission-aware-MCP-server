"""Value objects shared by the service, the backends and the state store."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

READ_TOOLS: tuple[str, ...] = ("search_tickets", "get_ticket", "search_knowledge")
WRITE_TOOL = "update_ticket"
TOOLS: tuple[str, ...] = (*READ_TOOLS, WRITE_TOOL)

# How much the server may do, set by an operator while it runs. Anything else read from
# the state file is treated as "paused": an unknown value fails closed.
MODES: tuple[str, ...] = ("normal", "read-only", "paused")


@dataclass(frozen=True, slots=True)
class Ticket:
    """One ticket. ``version`` changes whenever the ticket changes in the backend.

    ``description`` may be empty in search results, which do not use it.
    """

    number: str
    sys_id: str
    short_description: str
    description: str
    state: str
    assignment_group: str
    priority: str
    version: str


@dataclass(frozen=True, slots=True)
class Article:
    """One knowledge-base article."""

    number: str
    title: str
    text: str


@dataclass(frozen=True, slots=True)
class Change:
    """A requested write: a work note, a new state, or both."""

    work_note: str | None = None
    state: str | None = None


@dataclass(frozen=True, slots=True)
class PendingChange:
    """A previewed change waiting for an operator's approval.

    ``fingerprint`` binds the approval to this exact user, ticket, ticket version and
    change. ``token_hash`` is empty until an operator approves; the token itself is
    never stored.
    """

    change_id: str
    user: str
    ticket_number: str
    ticket_sys_id: str
    ticket_version: str
    change: Change
    fingerprint: str
    created_at: float
    expires_at: float
    token_hash: str | None = None
    token_expires_at: float | None = None
    approved_by: str | None = None
    used_at: float | None = None
    # What the commit returned, as JSON, so that repeating it returns the same answer.
    outcome: str | None = None
    # "low", "normal" or "high", fixed at the preview, and how many different operators
    # must approve it. Changes stored before risk existed are normal, needing one.
    risk: str = "normal"
    approvals_needed: int = 1


@dataclass(frozen=True, slots=True)
class Site:
    """What a live ticketing system says about what a scope file can name.

    ``None`` means nothing to check against. State and priority names are case-folded.
    ``bad_groups`` maps a group the scope file names to why it cannot be used.
    """

    states: frozenset[str] | None = None
    priorities: frozenset[str] | None = None
    bad_groups: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AfterWrite:
    """A ticket as re-read after a write, and whether its work notes hold the change's id.

    ``exposed`` means the note was found where the customer can read it.
    """

    ticket: Ticket
    note_found: bool
    exposed: bool = False


@dataclass(frozen=True, slots=True)
class SearchCursor:
    """Where the next page of one user's search starts.

    ``key`` is a hash of the cursor the model holds, and ``binding`` a hash of the
    cursor with the search term; neither the cursor nor the term is stored.
    ``position`` counts the backend's in-group matches before the next page.
    """

    key: str
    user: str
    binding: str
    position: int
    created_at: float
    expires_at: float


@dataclass(frozen=True, slots=True)
class Review:
    """One operator's look at one change, kept to measure how carefully changes are read.

    ``shown_at`` is when the server first showed this operator the change, at the
    terminal or on the approval page; ``None`` when it never did, as when an approval
    comes from a Slack button. ``decided_at`` is when they approved it, ``None`` if they
    have not. ``words`` is the length of the change's screen. Nothing here holds the
    change's text.
    """

    change_id: str
    operator: str
    channel: str
    risk: str
    words: int
    seen_at: float  # when this row began: shown_at, or decided_at if never shown
    shown_at: float | None
    decided_at: float | None


@dataclass(frozen=True, slots=True)
class AuditHead:
    """The newest entry's number and hash, kept apart from the entries themselves."""

    seq: int
    entry_hash: str


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """One line of the audit log. ``entry_hash`` chains it to the line before."""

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
