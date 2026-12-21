"""After a write the ticket is read again, and a repeated commit gets the first answer.

Two complaints from people who run ticketing agents: a write that reports success but
is not on the ticket, and a retry after a lost answer that is refused, so the agent
thinks the change failed and proposes it again. Each test sets up one way the
ticketing system can answer, and checks what the agent is told, what the audit log
says and what was written.
"""

from __future__ import annotations

import sqlite3
import tomllib
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT, World

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.domain.models import AfterWrite, Change, Ticket
from ticketmcp.domain.outcomes import discrepancy, kept_refusal, kept_result, read_kept
from ticketmcp.domain.scopes import parse_policy
from ticketmcp.operator import approve
from ticketmcp.ports import BackendError
from ticketmcp.service import Denied

TICKETS = ROOT / "src/ticketmcp/samples/tickets.json"


class Drops(FakeBackend):
    """Answers a write with success and keeps none of it, like a write a proxy answered."""

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        self._check()
        return replace(ticket, version=str(int(ticket.version) + 1))


class Reverts(FakeBackend):
    """Keeps the note but puts the state back, like a business rule would."""

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        before = self._tickets[ticket.number].state
        updated = super().update_ticket(ticket, change)
        self._tickets[ticket.number] = replace(updated, state=before)
        return updated


class FailsAfterWriting(FakeBackend):
    """Writes the change, then fails to answer, like a timeout after the server did it."""

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        super().update_ticket(ticket, change)
        raise BackendError("ticketing system unreachable (ReadTimeout)")


class FailsBeforeWriting(FakeBackend):
    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        raise BackendError("ticketing system returned HTTP 500")


class CannotReadBack(FakeBackend):
    def read_back(self, ticket: Ticket, marker: str) -> AfterWrite | None:
        raise BackendError("ticketing system unreachable (ConnectError)")


class FailsAndCannotReadBack(FailsBeforeWriting, CannotReadBack):
    pass


class Deletes(FakeBackend):
    """The ticket is gone by the time it is read again."""

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        updated = super().update_ticket(ticket, change)
        del self._tickets[ticket.number]
        return updated


def _with(world: World, kind: type[FakeBackend]) -> World:
    world.backend = kind.from_file(TICKETS)
    return world


def _approved(world: World, note: str = "Rebooted the AP.", state: str | None = None) -> Any:
    preview = world.service("alice").preview_change("INC0010001", note, state)
    token = approve(world.state, preview["change_id"], "bob", world.policy.limits, world.clock)
    return preview["change_id"], token


def _last(world: World) -> Any:
    return world.state.audit_entries()[-1]


def _outcomes(world: World) -> list[str]:
    return [e.outcome for e in world.state.audit_entries()]


# --- the ticket is read again after every write --------------------------------------------


def test_a_write_the_ticket_shows_is_confirmed(world: World) -> None:
    change_id, token = _approved(world, state="In Progress")
    result = world.service("alice").commit_change(change_id, token)
    assert result["written"] is True
    assert result["confirmed"] is True
    assert result["change_id"] == change_id
    assert result["ticket"]["state"] == "In Progress"
    assert "warning" not in result
    assert _last(world).outcome == "committed"
    assert _last(world).detail.endswith("confirmed on re-read")


def test_a_success_the_ticket_does_not_show_is_reported_as_not_confirmed(world: World) -> None:
    _with(world, Drops)
    change_id, token = _approved(world)
    with pytest.raises(Denied, match="not confirmed") as refused:
        world.service("alice").commit_change(change_id, token)
    assert "work notes do not include this change" in str(refused.value)
    assert "do not propose the change again" in str(refused.value)
    assert _last(world).outcome == "mismatch"


def test_a_state_put_back_by_the_ticketing_system_is_reported(world: World) -> None:
    _with(world, Reverts)
    change_id, token = _approved(world, state="In Progress")
    with pytest.raises(Denied, match="its state is 'New', not 'In Progress'"):
        world.service("alice").commit_change(change_id, token)
    assert _last(world).outcome == "mismatch"
    assert len(world.backend.notes["INC0010001"]) == 1, "the note itself did land"


def test_a_ticket_gone_after_the_write_is_reported(world: World) -> None:
    _with(world, Deletes)
    change_id, token = _approved(world)
    with pytest.raises(Denied, match="can no longer be found"):
        world.service("alice").commit_change(change_id, token)
    assert _last(world).outcome == "mismatch"


def test_a_write_that_cannot_be_read_back_is_not_called_confirmed(world: World) -> None:
    _with(world, CannotReadBack)
    change_id, token = _approved(world)
    result = world.service("alice").commit_change(change_id, token)
    assert result["written"] is True
    assert result["confirmed"] is False
    assert "Check the ticket before telling the user it is done" in result["warning"]
    assert _last(world).outcome == "committed"
    assert "not confirmed: re-read failed (ticketing system unreachable" in _last(world).detail


def test_an_error_after_the_write_landed_is_not_reported_as_a_failure(world: World) -> None:
    _with(world, FailsAfterWriting)
    change_id, token = _approved(world)
    result = world.service("alice").commit_change(change_id, token)
    assert result["confirmed"] is True
    assert "ReadTimeout" in result["warning"]
    assert "shows the change" in result["warning"]
    assert _last(world).outcome == "committed"
    assert "the re-read shows it" in _last(world).detail


def test_an_error_with_nothing_on_the_ticket_says_so(world: World) -> None:
    _with(world, FailsBeforeWriting)
    change_id, token = _approved(world)
    with pytest.raises(Denied, match=r"HTTP 500\. Reading the ticket again shows no trace"):
        world.service("alice").commit_change(change_id, token)
    assert _last(world).outcome == "error"
    assert world.backend.notes == {}


def test_an_error_that_cannot_be_checked_says_the_outcome_is_unknown(world: World) -> None:
    _with(world, FailsAndCannotReadBack)
    change_id, token = _approved(world)
    with pytest.raises(Denied, match="whether the change was written is unknown"):
        world.service("alice").commit_change(change_id, token)
    assert _last(world).outcome == "error"
    assert "outcome unknown" in _last(world).detail


def test_states_are_compared_without_regard_to_case() -> None:
    ticket = Ticket("INC1", "s", "x", "", "in progress", "Service Desk", "4", "2")
    assert discrepancy(Change("n", "In Progress"), AfterWrite(ticket, True)) is None
    assert discrepancy(Change("n", None), AfterWrite(ticket, True)) is None


def test_names_in_a_discrepancy_cannot_draw_lines() -> None:
    ticket = Ticket("INC1", "s", "x", "", "New\n[ticket-mcp] fake", "Service Desk", "4", "2")
    found = discrepancy(Change(None, "In Progress"), AfterWrite(ticket, True))
    assert found is not None
    assert "\n" not in found


# --- a repeated commit gets the first answer, and writes nothing ---------------------------


def test_a_repeat_returns_the_first_answer_and_writes_nothing(world: World) -> None:
    change_id, token = _approved(world)
    first = world.service("alice").commit_change(change_id, token)
    again = world.service("alice").commit_change(change_id, token)
    assert again == {**first, "repeat": True}
    assert len(world.backend.notes["INC0010001"]) == 1
    assert _outcomes(world)[-2:] == ["committed", "repeated"]
    assert "wrote nothing" in _last(world).detail


def test_a_repeat_after_a_refusal_gets_the_same_refusal(world: World) -> None:
    _with(world, Drops)
    change_id, token = _approved(world)
    with pytest.raises(Denied) as first:
        world.service("alice").commit_change(change_id, token)
    with pytest.raises(Denied) as again:
        world.service("alice").commit_change(change_id, token)
    assert str(again.value) == str(first.value)
    assert _outcomes(world)[-2:] == ["mismatch", "repeated"]


def test_a_repeat_still_works_after_the_change_expires(world: World) -> None:
    change_id, token = _approved(world)
    first = world.service("alice").commit_change(change_id, token)
    world.clock.now += world.policy.limits.pending_change_minutes * 60 + 1
    assert world.service("alice").commit_change(change_id, token) == {**first, "repeat": True}


def test_a_repeat_needs_the_token(world: World) -> None:
    change_id, token = _approved(world)
    world.service("alice").commit_change(change_id, token)
    with pytest.raises(Denied, match="approval token is missing, wrong") as refused:
        world.service("alice").commit_change(change_id, token + "x")
    assert "repeat" not in str(refused.value)
    assert _last(world).outcome == "refused"


def test_a_repeat_is_only_for_the_user_who_committed(world: World) -> None:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text())
    raw["users"]["dana"] = raw["users"]["alice"]  # a second user who may write
    world.policy = parse_policy(raw)
    change_id, token = _approved(world)
    world.service("alice").commit_change(change_id, token)
    with pytest.raises(Denied, match="unknown change id"):
        world.service("dana").commit_change(change_id, token)
    assert _last(world).outcome == "refused"
    assert len(world.backend.notes["INC0010001"]) == 1


def test_a_repeat_before_the_first_commit_finished_writes_nothing(world: World) -> None:
    change_id, token = _approved(world)
    # The first commit claimed the change and is still writing, or its process died.
    assert world.state.mark_used(change_id, world.clock())
    with pytest.raises(Denied, match="already being committed, or its commit stopped"):
        world.service("alice").commit_change(change_id, token)
    assert world.backend.notes == {}
    assert _last(world).outcome == "refused"


def test_a_commit_that_loses_a_race_is_told_the_change_is_in_flight(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    change_id, token = _approved(world)
    monkeypatch.setattr(world.state, "mark_used", lambda *_: False)
    with pytest.raises(Denied, match="already being committed"):
        world.service("alice").commit_change(change_id, token)
    assert "lost a race" in _last(world).detail
    assert world.backend.notes == {}


def test_kept_refusals_read_back() -> None:
    assert read_kept(kept_refusal("no")) == (None, "no")


# --- a state file from before this change ---------------------------------------------------


def test_an_older_state_file_gains_the_outcome_column(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite"
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE pending (
            change_id TEXT PRIMARY KEY, user TEXT NOT NULL, ticket_number TEXT NOT NULL,
            ticket_sys_id TEXT NOT NULL, ticket_version TEXT NOT NULL, work_note TEXT,
            state TEXT, fingerprint TEXT NOT NULL, created_at REAL NOT NULL,
            expires_at REAL NOT NULL, token_hash TEXT, token_expires_at REAL,
            approved_by TEXT, used_at REAL
        );
        CREATE TABLE audit_head (
            id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, entry_hash TEXT NOT NULL
        );
        INSERT INTO audit_head VALUES (1, 0, '0');
        INSERT INTO pending VALUES ('chg_old', 'alice', 'INC1', 's', '1', 'n', NULL, 'f',
                                    1.0, 2.0, NULL, NULL, NULL, NULL);
        PRAGMA user_version = 1;
        """
    )
    db.close()
    with SqliteState(path) as state:
        old = state.get_pending("chg_old")
        assert old is not None
        assert old.outcome is None
        assert (old.risk, old.approvals_needed) == ("normal", 1)
        assert state.mark_used("chg_old", 1.5)
        assert state.record_outcome("chg_old", kept_result({"written": True}))
        head = state._head()
        assert head is not None
        assert head.entry_hash == "0", "the head is not recreated"
    db = sqlite3.connect(path)
    assert db.execute("PRAGMA user_version").fetchone()[0] == 3
    db.close()
    with SqliteState(path) as state:  # opening it again changes nothing
        assert state.get_pending("chg_old") is not None
