"""Ports: the ticketing system and the state store, as the service sees them."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from math import ceil
from typing import Protocol

from ticketmcp.domain.models import (
    AfterWrite,
    Article,
    AuditEntry,
    AuditHead,
    Change,
    PendingChange,
    Review,
    SearchCursor,
    Ticket,
)


class BackendError(RuntimeError):
    """The ticketing system could not answer. The message must never hold a credential."""


class RateLimitedError(BackendError):
    """The ticketing system refused a request for coming too fast (HTTP 429).

    ``retry_after`` is how many seconds it asked the caller to wait. Nothing the request
    asked for was done.
    """

    def __init__(self, retry_after: float) -> None:
        self.retry_after = retry_after
        super().__init__(
            f"ticketing system is rate limiting requests (asked to wait {ceil(retry_after)} s)"
        )


class ChangeRefusedError(BackendError):
    """The system was asked, and this change cannot be made to this ticket as it is."""


class HalfWrittenError(BackendError):
    """Part of a change was written, then the system turned the rest away for coming too
    fast. The message says which part, and ``retry_after`` how long to hold off."""

    def __init__(self, message: str, retry_after: float) -> None:
        self.retry_after = retry_after
        super().__init__(message)


class TicketBackend(Protocol):
    """A ticketing system. Implementations raise ``BackendError`` on failure.

    The four attributes say what the system understands, so that a scope file naming
    something it does not is refused at startup rather than never matching. ``None``
    means each site defines its own.
    """

    states: frozenset[str] | None  # every state a ticket can be in
    settable_states: frozenset[str] | None  # those a change may set
    priorities: frozenset[str] | None
    group_format: re.Pattern[str] | None  # what an assignment group's name looks like

    def ticket_number(self, text: str) -> str:
        """A ticket number as this system writes it. It goes into a request's path or
        query, so anything else raises ``InvalidInput``."""
        ...

    def check_note(self, note: str) -> None:
        """Raise ``InvalidInput`` for a note this system cannot store as it reads."""
        ...

    def check_change(self, ticket: Ticket, change: Change) -> None:
        """Raise ``BackendError`` for a change this ticket cannot take as it stands, so it
        is refused before anyone is asked to approve it. Writes nothing."""
        ...

    def search_tickets(
        self, text: str, limit: int, groups: Sequence[str], offset: int = 0
    ) -> list[Ticket]:
        """At most ``limit`` matches, all from ``groups``, skipping the first ``offset``.

        The group filter must apply before the limit and the offset. If tickets the
        caller may not see used up places in the result, its length would reveal that
        they exist. The order must be the same from one call to the next, so that an
        offset continues where the previous page ended.
        """
        ...

    def get_ticket(self, number: str) -> Ticket | None: ...

    def search_knowledge(self, text: str, limit: int) -> list[Article]: ...

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket: ...

    def read_back(self, ticket: Ticket, marker: str) -> AfterWrite | None:
        """The ticket as it is now, read afresh, and whether any of its work notes holds
        ``marker``. ``None`` if the ticket no longer exists.

        Used after a write, to check that the ticket shows it. It must not trust what the
        write itself returned.
        """
        ...


class ApprovalNotifier(Protocol):
    """Tells operators that a change awaits their approval, outside the MCP connection."""

    def awaiting_approval(self, pending: PendingChange) -> None:
        """Called once a change is stored. Must not raise and must not block for long."""
        ...


class PushApprover(Protocol):
    """Asks operators on their own devices, and releases what they approve there."""

    def send(self, pending: PendingChange) -> int:
        """Ask about a stored change. Returns how many operators were asked."""
        ...

    def release_token(self, change_id: str) -> str:
        """The token a change released by push is committed with, by the server."""
        ...


class StateStore(Protocol):
    """Pending changes and the audit log, shared by the server and the approval command."""

    def get_mode(self) -> str:
        """The operating mode an operator set, or "normal" if none was set."""
        ...

    def add_pending(self, pending: PendingChange) -> None: ...

    def get_pending(self, change_id: str) -> PendingChange | None: ...

    def purge_pending(self, expired_before: float) -> int:
        """Delete pending changes that expired before the given time. Returns how many."""
        ...

    def add_cursor(self, cursor: SearchCursor) -> None: ...

    def get_cursor(self, key: str) -> SearchCursor | None: ...

    def purge_cursors(self, expired_before: float) -> int:
        """Delete cursors that expired before the given time. Returns how many."""
        ...

    def approve(
        self, change_id: str, token_hash: str, token_expires_at: float, approved_by: str
    ) -> bool: ...

    def mark_used(self, change_id: str, at: float) -> bool:
        """Atomically claim the change. False if it was already used."""
        ...

    def record_outcome(self, change_id: str, outcome: str) -> bool:
        """Keep what a claimed change's commit returned. Set once: False if the change is
        unknown, unclaimed or already has an outcome."""
        ...

    def add_approval(self, change_id: str, approver: str, at: float) -> tuple[bool, list[str]]:
        """Record that ``approver`` approved the change. Returns whether this was new, and
        every approver so far, oldest first. Atomic: two operators approving at once are
        both recorded, and one operator approving twice is recorded once."""
        ...

    def approvals(self, change_id: str) -> list[str]:
        """Who has approved the change so far, oldest first."""
        ...

    def note_shown(
        self, change_id: str, operator: str, channel: str, risk: str, words: int, at: float
    ) -> None:
        """Record that ``operator`` was shown the change at ``at``. Only the first time
        counts: showing it again changes nothing."""
        ...

    def note_decided(
        self, change_id: str, operator: str, channel: str, risk: str, words: int, at: float
    ) -> None:
        """Record that ``operator`` approved the change at ``at``, through ``channel``.
        Starts the row if the change was never shown to them; never moves a decision."""
        ...

    def reviews(self, since: float, operator: str | None = None) -> Sequence[Review]:
        """Reviews begun at or after ``since``, oldest first; one operator's if named."""
        ...

    def purge_reviews(self, before: float) -> int:
        """Delete reviews begun before ``before``. Returns how many."""
        ...

    def get_setting(self, key: str) -> str | None: ...

    def set_setting(self, key: str, value: str) -> str | None:
        """Set a setting. Returns the value it replaced. Logs nothing: what an operator
        switches goes through ``switch``."""
        ...

    def switch(
        self,
        key: str,
        value: str,
        at: float,
        operator: str,
        tool: str,
        args_hash: str,
        detail: Callable[[str | None], str],
    ) -> str | None:
        """Set a setting and append the audit entry for it, in one step: neither stands
        without the other. ``detail`` is given the value replaced, which is returned."""
        ...

    def count_calls(
        self, keys: Sequence[tuple[str, int]], window_start: float, forget_before: float
    ) -> list[int]:
        """Count one call under each ``(key, limit)`` in turn, in the window that starts
        at ``window_start``, and return each window's count, this call included.

        Counting stops at the first key whose count goes over its limit: the keys after it
        are not counted, and the list is shorter. One transaction, atomic across every
        process that shares the store. When a new window starts, windows that started
        before ``forget_before`` are deleted."""
        ...

    def hold(self, key: str, until: float) -> None:
        """Keep ``key`` held until ``until``, or until a later time it is already held to."""
        ...

    def held_until(self, key: str) -> float | None:
        """When the hold on ``key`` ends, or ``None`` if it was never held."""
        ...

    def open_changes(self, now: float) -> Sequence[PendingChange]:
        """Changes neither committed nor expired, oldest first: the operators' queue."""
        ...

    def audit_counts(
        self, since: float, bucket_seconds: int
    ) -> Sequence[tuple[float, str, str, int]]:
        """Audit entries at or after ``since``, counted by time bucket, tool and outcome:
        ``(bucket start, tool, outcome, count)``, oldest bucket first. Buckets are
        ``bucket_seconds`` long and the first starts at ``since``."""
        ...

    def call_counts(self, window_start: float) -> dict[str, int]:
        """Each rate-limit key's calls in the window that starts at ``window_start``."""
        ...

    def append_audit(
        self,
        at: float,
        session: str,
        user: str,
        tool: str,
        args_hash: str,
        outcome: str,
        detail: str,
    ) -> AuditEntry: ...

    def audit_entries(self, session: str | None = None) -> Sequence[AuditEntry]: ...

    def audit_snapshot(self) -> tuple[Sequence[AuditEntry], AuditHead | None]:
        """Every entry and the recorded head, read at one instant."""
        ...
