"""The operator's switches: pause, read-only, and the deployment's tool narrowing.

They take effect on the next call without a restart, they can only narrow what the scope
file allows, every refusal they cause is logged, and so is every change of mode.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from conftest import World, call, client_for, run

from ticketmcp.cli import main
from ticketmcp.operator import ApprovalError, approve, set_auto_approval, set_mode
from ticketmcp.server import build_server
from ticketmcp.service import Denied, TicketService


def _calls(client_world: World, user: str, *calls: tuple[str, dict[str, Any]]) -> list[Any]:
    async def body() -> list[Any]:
        async with client_for(client_world, user) as client:
            return [await call(client, tool, arguments) for tool, arguments in calls]

    return list(run(body()))


def _listed(world: World, service: TicketService) -> list[str]:
    async def body() -> list[str]:
        from mcp import Client

        async with Client(build_server(service)) as client:
            return sorted(tool.name for tool in (await client.list_tools()).tools)

    return list(run(body()))


def test_pausing_refuses_every_tool_and_hides_them_all(world: World) -> None:
    set_mode(world.state, "paused", "operator", world.clock)
    results = _calls(
        world,
        "alice",
        ("get_ticket", {"number": "INC0010001"}),
        ("search_knowledge", {"text": "wi-fi"}),
    )
    assert all(is_error and "paused" in text for is_error, text in results)
    assert _listed(world, world.service("alice")) == []
    outcomes = [(e.tool, e.outcome) for e in world.state.audit_entries()]
    assert outcomes == [
        ("mode", "changed"),
        ("get_ticket", "denied"),
        ("search_knowledge", "denied"),
    ]


def test_resuming_takes_effect_on_the_next_call_without_a_restart(world: World) -> None:
    async def body() -> list[Any]:
        async with client_for(world, "alice") as client:
            set_mode(world.state, "paused", "operator", world.clock)
            first = await call(client, "get_ticket", {"number": "INC0010001"})
            set_mode(world.state, "normal", "operator", world.clock)
            second = await call(client, "get_ticket", {"number": "INC0010001"})
            return [first, second]

    first, second = run(body())
    assert first[0]
    assert "paused" in first[1]
    assert not second[0]


def test_read_only_mode_allows_reads_and_refuses_every_write(world: World) -> None:
    preview = world.service("alice").preview_change("INC0010001", "note", None)
    token = approve(world.state, preview["change_id"], "op", world.policy.limits, world.clock)
    set_mode(world.state, "read-only", "operator", world.clock)
    read, dry_run, commit = _calls(
        world,
        "alice",
        ("get_ticket", {"number": "INC0010001"}),
        ("update_ticket", {"mode": "dry_run", "number": "INC0010001", "work_note": "x"}),
        (
            "update_ticket",
            {"mode": "commit", "change_id": preview["change_id"], "approval_token": token},
        ),
    )
    assert not read[0]
    assert dry_run[0]
    assert "read-only" in dry_run[1]
    assert commit[0], "an approved change is not written either"
    assert "read-only" in commit[1]
    assert "update_ticket" not in _listed(world, world.service("alice"))


def test_the_deployment_flag_keeps_a_server_read_only_whatever_the_mode(world: World) -> None:
    service = TicketService(
        world.backend, world.policy, world.state, "alice", world.clock, read_only=True
    )
    assert world.state.get_mode() == "normal"
    assert _listed(world, service) == ["get_ticket", "search_knowledge", "search_tickets"]
    with pytest.raises(Denied, match="read-only"):
        service.preview_change("INC0010001", "note", None)


def test_tool_narrowing_can_only_take_tools_away(world: World) -> None:
    narrowed = TicketService(
        world.backend,
        world.policy,
        world.state,
        "bob",
        world.clock,
        enabled_tools=frozenset({"get_ticket", "update_ticket"}),
    )
    # Bob's scope has no update_ticket: naming it here does not grant it.
    assert _listed(world, narrowed) == ["get_ticket"]
    with pytest.raises(Denied, match="turned off"):
        narrowed.search_tickets("wi-fi")


def test_an_unknown_mode_in_the_state_file_fails_closed(world: World, tmp_path: Path) -> None:
    world.state._db.execute("INSERT INTO settings VALUES ('mode', 'maintenance')")
    is_error, text = _calls(world, "alice", ("get_ticket", {"number": "INC0010001"}))[0]
    assert is_error
    assert "paused" in text


def test_only_known_modes_can_be_set(world: World) -> None:
    with pytest.raises(ApprovalError, match="normal, read-only, paused"):
        set_mode(world.state, "off", "operator", world.clock)
    assert world.state.audit_entries() == []


def test_what_a_switch_replaced_is_logged_visibly(world: World) -> None:
    world.state.set_setting("mode", "a\x1b[2J")
    world.state.set_setting("auto_approve", "b\x1b[2J")
    set_mode(world.state, "read-only", "dana", world.clock)
    set_auto_approval(world.state, True, "dana", world.clock)
    first, second = world.state.audit_entries()
    assert first.detail == r"a\x1b[2J -> read-only"
    assert second.detail == r"b\x1b[2J -> on"


def test_a_mode_change_is_logged_with_who_and_what(world: World) -> None:
    set_mode(world.state, "read-only", "dana", world.clock)
    (entry,) = world.state.audit_entries()
    assert (entry.user, entry.tool, entry.outcome, entry.detail) == (
        "dana",
        "mode",
        "changed",
        "normal -> read-only",
    )


def test_the_mode_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TICKET_MCP_STATE", str(tmp_path / "s.sqlite"))
    assert main(["mode"]) == 0
    assert capsys.readouterr().out.strip() == "normal"
    assert main(["mode", "paused"]) == 0
    assert "normal -> paused" in capsys.readouterr().out
    assert main(["mode"]) == 0
    assert capsys.readouterr().out.strip() == "paused"
    with closing(sqlite3.connect(tmp_path / "s.sqlite")) as db:
        assert db.execute("SELECT tool, outcome FROM audit").fetchall() == [("mode", "changed")]


@pytest.mark.parametrize(
    ("variable", "value", "message"),
    [
        ("TICKET_MCP_TOOLS", "get_ticket,drop_tables", "unknown tools: drop_tables"),
        ("TICKET_MCP_READ_ONLY", "maybe", "must be 1 or 0"),
    ],
)
def test_bad_deployment_flags_stop_the_server_from_starting(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    variable: str,
    value: str,
    message: str,
) -> None:
    monkeypatch.setenv("TICKET_MCP_USER", "alice")
    monkeypatch.setenv(variable, value)
    assert main(["serve"]) == 2
    assert message in capsys.readouterr().err
