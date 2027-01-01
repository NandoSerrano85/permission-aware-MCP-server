"""The Python server as the eval runner's system under test, built inside this process.

The one part of the case runner that needs the ``ticketmcp`` package. It is imported only
when no ``--server`` is given, and goes when that package does.
"""

from __future__ import annotations

from contextlib import AsyncExitStack
from dataclasses import astuple
from pathlib import Path

from mcp import Client

import ticketmcp
from evals.audit import Entry, Head
from evals.cases import CaseError
from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import CliError, load_policy
from ticketmcp.operator import ApprovalError, approve, describe, set_mode
from ticketmcp.server import build_server
from ticketmcp.service import TicketService


def system_under_test() -> str:
    """Where the ``ticketmcp`` package being evaluated was imported from."""
    return str(Path(ticketmcp.__file__).resolve().parent)


class _Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class InProcess:
    """The imported ``ticketmcp`` package, one service per user over shared fakes."""

    def __init__(
        self, scopes: Path, fixtures: Path, folder: Path, stack: AsyncExitStack, start_time: float
    ) -> None:
        try:
            self._policy = load_policy(scopes)
        except CliError as exc:
            raise CaseError(str(exc)) from exc
        self._state = SqliteState(folder / "state.sqlite")
        self._backend = FakeBackend.from_file(fixtures)
        self._clock = _Clock(start_time)
        self._stack = stack

    async def client(self, user: str) -> Client:
        service = TicketService(
            self._backend,
            self._policy,
            self._state,
            user,
            self._clock,
            session=f"eval-{user}",
        )
        return await self._stack.enter_async_context(Client(build_server(service)))

    def approve(self, change_id: str) -> tuple[bool, str]:
        try:
            token = approve(self._state, change_id, "operator", self._policy.limits, self._clock)
        except ApprovalError as exc:
            return False, str(exc)
        return True, token

    def set_mode(self, mode: str) -> str | None:
        set_mode(self._state, mode, "operator", self._clock)
        return None

    def screen(self, change_id: str) -> str | None:
        pending = self._state.get_pending(change_id)
        return None if pending is None else describe(pending)

    def advance(self, seconds: float) -> None:
        self._clock.now += seconds

    def audit(self) -> tuple[list[Entry], Head | None]:
        entries, head = self._state.audit_snapshot()
        return [Entry(*astuple(e)) for e in entries], None if head is None else Head(*astuple(head))

    def last_words(self) -> str:
        return ""

    def close(self) -> None:
        self._state.close()
