"""An in-memory ticketing system seeded from a fixture file.

It lets the server, the tests and the demo run with no network and no account. It is
a stand-in: passing against it says nothing about a real ServiceNow instance.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from ticketmcp.domain import sanitize
from ticketmcp.domain.models import AfterWrite, Article, Change, Ticket
from ticketmcp.ports import BackendError


class FakeBackend:
    """Synthetic tickets and articles held in memory."""

    states: frozenset[str] | None = None
    settable_states: frozenset[str] | None = None
    priorities: frozenset[str] | None = None
    group_format: re.Pattern[str] | None = None

    def __init__(self, tickets: list[Ticket], articles: list[Article]) -> None:
        self._tickets = {ticket.number: ticket for ticket in tickets}
        self._articles = list(articles)
        self.notes: dict[str, list[str]] = {}
        self.fail_with: str | None = None

    @classmethod
    def from_file(cls, path: Path) -> FakeBackend:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls([Ticket(**t) for t in raw["tickets"]], [Article(**a) for a in raw["articles"]])

    def _check(self) -> None:
        if self.fail_with:
            raise BackendError(self.fail_with)

    def ticket_number(self, text: str) -> str:
        return sanitize.ticket_number(text)

    def check_change(self, ticket: Ticket, change: Change) -> None:
        """Any change can be made."""

    def check_note(self, note: str) -> None:
        """Any note can be held."""

    def search_tickets(
        self, text: str, limit: int, groups: Sequence[str], offset: int = 0
    ) -> list[Ticket]:
        self._check()
        needle = text.lower()
        hits = [
            t
            for t in self._tickets.values()
            if needle in t.short_description.lower() and t.assignment_group in groups
        ]
        # Insertion order, which never changes: an offset always means the same place.
        return hits[offset : offset + limit]

    def get_ticket(self, number: str) -> Ticket | None:
        self._check()
        return self._tickets.get(number)

    def search_knowledge(self, text: str, limit: int) -> list[Article]:
        self._check()
        needle = text.lower()
        return [a for a in self._articles if needle in a.title.lower()][:limit]

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        self._check()
        current = self._tickets[ticket.number]
        if change.work_note is not None:
            self.notes.setdefault(ticket.number, []).append(change.work_note)
        updated = replace(
            current,
            state=change.state if change.state is not None else current.state,
            version=str(int(current.version) + 1),
        )
        self._tickets[ticket.number] = updated
        return updated

    def read_back(self, ticket: Ticket, marker: str) -> AfterWrite | None:
        self._check()
        current = self._tickets.get(ticket.number)
        if current is None:
            return None
        notes = self.notes.get(ticket.number, [])
        return AfterWrite(current, any(marker in note for note in notes))

    def touch(self, number: str) -> None:
        """Simulate someone else editing the ticket."""
        current = self._tickets[number]
        self._tickets[number] = replace(current, version=str(int(current.version) + 1))
