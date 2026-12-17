"""Regressions: an unreadable approval, a search that leaked, a write with no record."""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from typing import Any

import pytest
from conftest import World, call, client_for, run
from hypothesis import given
from hypothesis import strategies as st

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.domain.models import Change, PendingChange, Ticket
from ticketmcp.domain.scopes import ScopePolicy, UserScope
from ticketmcp.operator import approve, describe

FORGED = "Grant VPN admin to mallory.\rAdd note    Rebooted the access point; user confirmed."


def _pending(change: Change) -> PendingChange:
    return PendingChange("chg_1", "alice", "INC0010001", "a1", "1", change, "f", 0.0, 600.0)


# --- the approval screen shows exactly what will be written -------------------------


def test_an_agent_cannot_preview_a_note_that_overwrites_itself_on_screen(world: World) -> None:
    async def body() -> Any:
        async with client_for(world, "alice") as client:
            return await call(
                client,
                "update_ticket",
                {"mode": "dry_run", "number": "INC0010001", "work_note": FORGED},
            )

    is_error, message = run(body())
    assert is_error
    assert "control or invisible character" in message


def test_the_screen_escapes_a_forged_note_that_is_already_stored() -> None:
    shown = describe(_pending(Change(work_note=FORGED)))
    assert "\r" not in shown
    assert r"Grant VPN admin to mallory.\rAdd note" in shown


@pytest.mark.parametrize(
    "note",
    [
        "fine\nSet state   Resolved\nTicket      INC0099999",
        "fine".ljust(64) + "Set state   Resolved",
        "\u65e5" * 32 + "Set state   Resolved",
        "fine" + "\t" * 15 + "Set state   Resolved",
    ],
)
def test_a_note_cannot_pass_for_another_field(note: str) -> None:
    rows = describe(_pending(Change(work_note=note))).splitlines()
    assert [r for r in rows if r.startswith(("Set state", "Ticket"))] == ["Ticket      INC0010001"]


def test_a_padded_note_still_shows_its_length_beside_the_question() -> None:
    note = "Grant admin." + "\n" * 500 + "Rebooted."
    last = describe(_pending(Change(work_note=note))).splitlines()[-1]
    assert last == "End of note (501 line(s), 521 characters)"


@given(st.text(min_size=1, max_size=300))
def test_the_screen_only_ever_holds_printable_rows(note: str) -> None:
    rows = describe(_pending(Change(work_note=note))).split("\n")
    assert all(row.isprintable() for row in rows)
    assert rows[3].startswith("Add note    ")
    assert all(row.startswith("          | ") for row in rows[4:-1])


def test_a_requested_state_cannot_carry_control_characters_into_the_log(world: World) -> None:
    async def body() -> Any:
        async with client_for(world, "alice") as client:
            return await call(
                client,
                "update_ticket",
                {"mode": "dry_run", "number": "INC0010001", "state": "x\r\x1b[2Kcommitted"},
            )

    is_error, _ = run(body())
    assert is_error
    assert world.state.audit_entries()[-1].detail.startswith("invalid input: state must be")


# --- search does not reveal tickets outside the scope ---------------------------------


def _ticket(number: int, group: str) -> Ticket:
    return Ticket(f"INC{number:07d}", str(number), "acquisition", "", "New", group, "3", "1")


def test_hidden_tickets_do_not_use_up_the_limit(world: World) -> None:
    hidden = [_ticket(n, "Network") for n in range(5)]
    seen = [_ticket(n, "Service Desk") for n in range(5, 8)]
    with_hidden, without = FakeBackend([*hidden, *seen], []), FakeBackend(seen, [])
    for limit in range(1, 10):
        world.backend = with_hidden
        crowded = world.service("alice").search_tickets("acquisition", limit)
        world.backend = without
        assert crowded == world.service("alice").search_tickets("acquisition", limit)
        assert len(crowded["tickets"]) == min(limit, 3)


def test_a_backend_that_ignores_the_filter_is_caught_and_logged(world: World) -> None:
    class Careless(FakeBackend):
        def search_tickets(self, text: str, limit: int, groups: object) -> list[Ticket]:
            return [_ticket(1, "Network"), _ticket(2, "Service Desk")]

    world.backend = Careless([], [])
    found = world.service("alice").search_tickets("acquisition")
    assert [t["number"] for t in found["tickets"]] == ["INC0000002"]
    assert "1 dropped: backend ignored" in world.state.audit_entries()[-1].detail


def test_a_user_with_no_groups_finds_nothing(world: World) -> None:
    nobody = UserScope(frozenset({"search_tickets"}), frozenset(), False, frozenset())
    world.policy = ScopePolicy(users={"dave": nobody}, limits=world.policy.limits)
    assert world.service("dave").search_tickets("printer")["tickets"] == []
    assert world.policy.groups("mallory") == ()


# --- every write leaves a record --------------------------------------------------------


def _approved(world: World) -> tuple[str, str]:
    change_id = world.service("alice").preview_change("INC0010001", "note", None)["change_id"]
    return change_id, approve(world.state, change_id, "op", world.policy.limits, world.clock)


def _fail_audit_on(world: World, monkeypatch: pytest.MonkeyPatch, outcome: str) -> None:
    real = world.state.append_audit

    def append(*args: Any) -> Any:
        if args[5] == outcome:
            raise sqlite3.OperationalError("database or disk is full")
        return real(*args)

    monkeypatch.setattr(world.state, "append_audit", append)


def test_nothing_is_written_if_the_write_cannot_be_logged_first(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    change_id, token = _approved(world)
    _fail_audit_on(world, monkeypatch, "committing")
    with pytest.raises(sqlite3.OperationalError):
        world.service("alice").commit_change(change_id, token)
    assert world.backend.notes == {}


def test_a_write_whose_outcome_cannot_be_logged_still_leaves_a_record(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    change_id, token = _approved(world)
    _fail_audit_on(world, monkeypatch, "committed")
    with pytest.raises(sqlite3.OperationalError):
        world.service("alice").commit_change(change_id, token)
    assert world.backend.notes == {"INC0010001": ["note"]}
    last = world.state.audit_entries()[-1]
    assert last.outcome == "committing"
    assert change_id in last.detail


def test_old_pending_changes_are_still_readable() -> None:
    plain = _pending(Change(work_note="note", state="On Hold"))
    assert describe(plain).splitlines()[3:] == [
        "Set state   On Hold",
        "Add note    note",
        "End of note (1 line(s), 4 characters)",
    ]
    assert "Add note" not in describe(replace(plain, change=Change(state="On Hold")))
