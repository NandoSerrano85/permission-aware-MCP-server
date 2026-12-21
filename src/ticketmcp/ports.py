"""Ports: the ticketing system and the state store, as the service sees them."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from ticketmcp.domain.models import (
    AfterWrite,
    Article,
    AuditEntry,
    AuditHead,
    Change,
    PendingChange,
    SearchCursor,
    Ticket,
)


class BackendError(RuntimeError):
    """The ticketing system could not answer. The message must never hold a credential."""


class TicketBackend(Protocol):
    """A ticketing system. Implementations raise ``BackendError`` on failure."""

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


class StateStore(Protocol):
    """Pending changes and the audit log, shared by the server and the approval command."""

    def get_mode(self) -> str:
        """The operating mode an operator set, or "normal" if none was set."""
        ...

    def set_mode(self, mode: str) -> str:
        """Set the operating mode. Returns the mode it replaced."""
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
