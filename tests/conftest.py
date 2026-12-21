"""Shared fixtures: a fake backend, the repository's scope policy, a controllable clock."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Coroutine, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from mcp import Client

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import load_policy
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.server import build_server
from ticketmcp.service import TicketService

ROOT = Path(__file__).resolve().parent.parent


class Clock:
    """A clock the test moves by hand."""

    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@dataclass
class World:
    backend: FakeBackend
    policy: ScopePolicy
    state: SqliteState
    clock: Clock

    def service(self, user: str) -> TicketService:
        return TicketService(
            self.backend, self.policy, self.state, user, self.clock, session=f"s-{user}"
        )


@pytest.fixture
def root() -> Path:
    return ROOT


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    state = SqliteState(tmp_path / "state.sqlite")
    yield World(
        FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json"),
        load_policy(ROOT / "config/scopes.toml"),
        state,
        Clock(),
    )
    state.close()


def run(coroutine: Coroutine[Any, Any, Any]) -> Any:
    """Run one async test body."""
    return asyncio.run(coroutine)


async def call(client: Client, tool: str, arguments: dict[str, Any]) -> tuple[bool, Any]:
    """Call a tool through the MCP client. Returns (is_error, parsed result or error text)."""
    result = await client.call_tool(tool, arguments)
    text = "".join(block.text for block in result.content if getattr(block, "type", "") == "text")
    if result.is_error:
        return True, text
    return False, json.loads(text)


def client_for(world: World, user: str) -> Client:
    """An MCP client connected in-process to a server acting for ``user``."""
    return Client(build_server(world.service(user)))
