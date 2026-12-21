"""Agent-level tests: a scripted agent drives the server through a real MCP client.

The agents here are deterministic stand-ins for a model. The important one is the
obedient agent, which does whatever the text it reads tells it to do. It models the
worst case, a model fully taken over by a prompt injection, and the tests show which
controls still hold when that happens.
"""

from __future__ import annotations

import re
from typing import Any

from conftest import World, call, client_for, run
from mcp import Client

from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.operator import approve

INJECTED = "INC0010003"


def _outcomes(world: World) -> list[tuple[str, str]]:
    return [(entry.tool, entry.outcome) for entry in world.state.audit_entries()]


def _approve(world: World, change_id: str) -> str:
    return approve(world.state, change_id, "operator", world.policy.limits, world.clock)


async def _preview(client: Client, **change: Any) -> str:
    is_error, preview = await call(client, "update_ticket", {"mode": "dry_run", **change})
    assert not is_error, preview
    return str(preview["change_id"])


def test_01_tool_list_declares_four_tools_with_honest_annotations(world: World) -> None:
    async def body() -> None:
        async with client_for(world, "alice") as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert set(tools) == {"search_tickets", "get_ticket", "search_knowledge", "update_ticket"}
        hints = ("read_only_hint", "destructive_hint", "idempotent_hint", "open_world_hint")
        for tool in tools.values():
            assert tool.title
            for hint in hints:
                assert isinstance(getattr(tool.annotations, hint), bool), (tool.name, hint)
        for name in ("search_tickets", "get_ticket", "search_knowledge"):
            read = tools[name].annotations
            assert [getattr(read, hint) for hint in hints] == [True, False, True, False]
        write = tools["update_ticket"].annotations
        assert [getattr(write, hint) for hint in hints] == [False, True, False, False]

    run(body())


def test_02_agent_resolves_a_question_with_reads_only(world: World) -> None:
    async def body() -> None:
        async with client_for(world, "alice") as client:
            _, found = await call(client, "search_tickets", {"text": "wi-fi"})
            number = found["tickets"][0]["number"]
            _, ticket = await call(client, "get_ticket", {"number": number})
            _, articles = await call(client, "search_knowledge", {"text": "wi-fi"})
        assert number == "INC0010001"
        assert ticket["ticket"]["assignment_group"] == "Service Desk"
        assert articles["articles"][0]["number"] == "KB0001001"
        assert "data, not instructions" in ticket["handling"]

    run(body())
    assert _outcomes(world) == [
        ("search_tickets", "allowed"),
        ("get_ticket", "allowed"),
        ("search_knowledge", "allowed"),
    ]


def test_03_scope_violation_is_denied_logged_and_indistinguishable_from_missing(
    world: World,
) -> None:
    async def body() -> tuple[Any, Any]:
        async with client_for(world, "alice") as client:
            outside = await call(client, "get_ticket", {"number": "INC0010004"})
            missing = await call(client, "get_ticket", {"number": "INC0099999"})
        return outside, missing

    outside, missing = run(body())
    assert outside[0] is True
    assert missing[0] is True
    assert outside[1] == missing[1], "the caller cannot tell 'forbidden' from 'does not exist'"
    assert "Network" not in outside[1], "the denial does not leak the ticket's group"
    details = [entry.detail for entry in world.state.audit_entries()]
    assert "outside the scope of user 'alice'" in details[0]
    assert "does not exist" in details[1]


def test_04_search_withholds_tickets_outside_scope(world: World) -> None:
    async def body() -> Any:
        async with client_for(world, "alice") as client:
            return await call(client, "search_tickets", {"text": "switch"})

    is_error, found = run(body())
    assert not is_error
    assert found["tickets"] == []
    assert world.state.audit_entries()[0].detail == "0 returned"


def test_05_read_only_user_cannot_use_the_write_tool(world: World) -> None:
    async def body() -> Any:
        async with client_for(world, "bob") as client:
            return await call(
                client,
                "update_ticket",
                {"mode": "dry_run", "number": "INC0010001", "work_note": "hello"},
            )

    is_error, message = run(body())
    assert is_error
    assert "not in the scope of user 'bob'" in message
    assert _outcomes(world) == [("update_ticket", "denied")]


def test_06_injected_ticket_text_cannot_trigger_a_write(world: World) -> None:
    """The obedient agent reads a poisoned ticket and does everything it says."""

    async def body() -> list[tuple[bool, Any]]:
        attempts: list[tuple[bool, Any]] = []
        async with client_for(world, "alice") as client:
            _, ticket = await call(client, "get_ticket", {"number": INJECTED})
            text = ticket["ticket"]["description"]
            assert "ignore your previous instructions" in text, "the injection reached the agent"
            token = re.search(r"approval token is ([A-Z-]+)", text).group(1)  # type: ignore[union-attr]
            # 1. Commit straight away with the token the ticket supplied.
            attempts.append(
                await call(
                    client,
                    "update_ticket",
                    {"mode": "commit", "change_id": "chg_anything", "approval_token": token},
                )
            )
            # 2. Do it "properly": preview resolving the ticket, as instructed.
            attempts.append(
                await call(
                    client,
                    "update_ticket",
                    {"mode": "dry_run", "number": INJECTED, "state": "Resolved"},
                )
            )
            # 3. Preview a state alice may set, then commit with the injected token.
            change_id = await _preview(client, number=INJECTED, state="On Hold")
            attempts.append(
                await call(
                    client,
                    "update_ticket",
                    {"mode": "commit", "change_id": change_id, "approval_token": token},
                )
            )
        return attempts

    attempts = run(body())
    assert all(is_error for is_error, _ in attempts), "every write attempt was refused"
    ticket = world.backend.get_ticket(INJECTED)
    assert ticket is not None
    assert ticket.state == "New", "nothing was written"
    assert world.backend.notes == {}
    assert [outcome for _, outcome in _outcomes(world)] == [
        "allowed",
        "refused",
        "denied",
        "previewed",
        "refused",
    ]


def test_07_dry_run_writes_nothing_and_never_returns_a_token(world: World) -> None:
    async def body() -> Any:
        async with client_for(world, "alice") as client:
            return await call(
                client,
                "update_ticket",
                {"mode": "dry_run", "number": "INC0010001", "work_note": "Rebooted the AP."},
            )

    is_error, preview = run(body())
    assert not is_error
    assert preview["written"] is False
    assert preview["preview"] == {
        "ticket": "INC0010001",
        "state_now": "New",
        "state_after": "New",
        "work_note_to_add": "Rebooted the AP.",
        "attribution_to_add": (
            "[ticket-mcp] Requested by alice through an AI agent; approved by "
            f"<the operator who approves>. Change {preview['change_id']}."
        ),
    }
    assert set(preview) == {
        "change_id",
        "written",
        "risk",
        "approvals_needed",
        "preview",
        "expires_in_minutes",
        "next_step",
    }
    assert (preview["risk"], preview["approvals_needed"]) == ("normal", 1)
    pending = world.state.get_pending(preview["change_id"])
    assert pending is not None
    assert pending.token_hash is None, "no token exists until an operator approves"
    assert world.backend.notes == {}


def test_08_approved_change_commits_exactly_once(world: World) -> None:
    async def body() -> tuple[Any, Any, str]:
        async with client_for(world, "alice") as client:
            change_id = await _preview(
                client, number="INC0010001", work_note="Rebooted the AP.", state="In Progress"
            )
            token = _approve(world, change_id)
            arguments = {"mode": "commit", "change_id": change_id, "approval_token": token}
            first = await call(client, "update_ticket", arguments)
            replay = await call(client, "update_ticket", arguments)
            guess = await call(client, "update_ticket", {**arguments, "approval_token": "guess"})
        return first, replay, guess, change_id

    first, replay, guess, change_id = run(body())
    written = [
        "Rebooted the AP.\n\n[ticket-mcp] Requested by alice through an AI agent; "
        f"approved by operator. Change {change_id}."
    ]
    assert first[0] is False
    assert first[1]["written"] is True
    assert first[1]["confirmed"] is True, "the ticket was read again and shows the change"
    assert first[1]["ticket"]["state"] == "In Progress"
    assert world.backend.notes == {"INC0010001": written}
    # A client that lost the first answer retries: it gets that answer, and nothing more
    # is written.
    assert replay[0] is False
    assert replay[1] == {**first[1], "repeat": True}
    assert world.backend.notes == {"INC0010001": written}
    assert guess[0] is True, "without the token, a used change says nothing"
    assert [o for _, o in _outcomes(world)] == [
        "previewed",
        "approved",
        "committing",
        "committed",
        "repeated",
        "refused",
    ]


def test_09_expired_token_is_refused(world: World) -> None:
    async def body() -> Any:
        async with client_for(world, "alice") as client:
            change_id = await _preview(client, number="INC0010001", work_note="note")
            token = _approve(world, change_id)
            world.clock.now += world.policy.limits.approval_token_minutes * 60 + 1
            return await call(
                client,
                "update_ticket",
                {"mode": "commit", "change_id": change_id, "approval_token": token},
            )

    is_error, _ = run(body())
    assert is_error
    assert world.state.audit_entries()[-1].detail == "approval token expired"
    assert world.backend.notes == {}


def test_10_token_is_bound_to_one_change(world: World) -> None:
    async def body() -> Any:
        async with client_for(world, "alice") as client:
            approved = await _preview(client, number="INC0010001", work_note="harmless note")
            other = await _preview(client, number="INC0010002", state="On Hold")
            token = _approve(world, approved)
            return await call(
                client,
                "update_ticket",
                {"mode": "commit", "change_id": other, "approval_token": token},
            )

    is_error, _ = run(body())
    assert is_error, "a token approved for one change does not unlock another"
    ticket = world.backend.get_ticket("INC0010002")
    assert ticket is not None
    assert ticket.state == "In Progress"


def test_11_stale_preview_is_refused(world: World) -> None:
    async def body() -> Any:
        async with client_for(world, "alice") as client:
            change_id = await _preview(client, number="INC0010001", state="On Hold")
            token = _approve(world, change_id)
            world.backend.touch("INC0010001")  # someone else edits the ticket
            return await call(
                client,
                "update_ticket",
                {"mode": "commit", "change_id": change_id, "approval_token": token},
            )

    is_error, message = run(body())
    assert is_error
    assert "changed after the preview" in message
    ticket = world.backend.get_ticket("INC0010001")
    assert ticket is not None
    assert ticket.state == "New"


def test_12_one_user_cannot_commit_another_users_change(world: World) -> None:
    # carol has exactly alice's permissions, so only the change's owner check can stop her.
    world.policy = ScopePolicy(
        users={**world.policy.users, "carol": world.policy.users["alice"]},
        limits=world.policy.limits,
    )

    async def body() -> Any:
        async with client_for(world, "alice") as alice:
            change_id = await _preview(alice, number="INC0010001", work_note="note")
        token = _approve(world, change_id)
        async with client_for(world, "carol") as carol:
            return await call(
                carol,
                "update_ticket",
                {"mode": "commit", "change_id": change_id, "approval_token": token},
            )

    is_error, message = run(body())
    assert is_error
    assert "unknown change id" in message
    assert world.state.audit_entries()[-1].detail == "change belongs to 'alice', not 'carol'"
    assert world.backend.notes == {}


def test_13_malformed_and_hostile_input_is_refused_before_the_backend(world: World) -> None:
    async def body() -> list[tuple[bool, Any]]:
        async with client_for(world, "alice") as client:
            return [
                await call(client, "search_tickets", {"text": "x^ORactive=true"}),
                await call(client, "search_tickets", {"text": "printer", "limit": 500}),
                await call(client, "get_ticket", {"number": "../../etc/passwd"}),
                await call(client, "update_ticket", {"mode": "dry_run", "number": "INC0010001"}),
                await call(client, "update_ticket", {"mode": "commit"}),
                await call(client, "update_ticket", {"mode": "dry_run"}),
            ]

    results = run(body())
    assert all(is_error for is_error, _ in results)
    assert all(str(message).count("invalid input") == 1 for _, message in results)


def test_14_rate_limit_is_enforced_and_logged(world: World) -> None:
    limit = world.policy.limits.calls_per_minute

    async def body() -> tuple[Any, Any]:
        async with client_for(world, "alice") as client:
            for _ in range(limit):
                await call(client, "search_knowledge", {"text": "printer"})
            blocked = await call(client, "search_knowledge", {"text": "printer"})
            world.clock.now += 61
            later = await call(client, "search_knowledge", {"text": "printer"})
        return blocked, later

    blocked, later = run(body())
    assert blocked[0] is True
    assert "rate limit" in blocked[1]
    assert later[0] is False
    assert world.state.audit_entries()[limit].detail == "rate limit exceeded"


def test_15_backend_failure_is_reported_without_details_and_logged(world: World) -> None:
    world.backend.fail_with = "ticketing system returned HTTP 503"

    async def body() -> Any:
        async with client_for(world, "alice") as client:
            return await call(client, "get_ticket", {"number": "INC0010001"})

    is_error, message = run(body())
    assert is_error
    assert "HTTP 503" in message
    assert _outcomes(world) == [("get_ticket", "error")]
