"""Approval levels by risk: two operators for a high-risk change, and an operator's
switch that lets low-risk changes through without one.

The scope file's ``[approvals]`` section says what counts as high and low risk. Without
it every change needs one operator, as before.
"""

from __future__ import annotations

import time
import tomllib
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT, World

from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import EXIT_ERROR, EXIT_OK, main
from ticketmcp.domain.models import Change, Ticket
from ticketmcp.domain.risk import HIGH, LOW, NORMAL, RiskRules, classify
from ticketmcp.domain.scopes import ScopeConfigError, parse_policy
from ticketmcp.operator import (
    AUTO_APPROVER,
    ApprovalError,
    approve,
    auto_approval_on,
    auto_approve,
    describe,
    record_approval,
    set_auto_approval,
)
from ticketmcp.service import Denied

RULES = {
    "high_risk_states": ["On Hold"],
    "high_risk_priorities": ["2 - High"],
    "low_risk_priorities": ["4 - Low"],
}
# alice's tickets: INC0010001 is moderate, INC0010002 high and INC0010003 low priority.
MODERATE, HIGH_PRIORITY, LOW_PRIORITY = "INC0010001", "INC0010002", "INC0010003"


def _raw() -> dict[str, Any]:
    return tomllib.loads((ROOT / "config/scopes.toml").read_text())


def _with_rules(world: World, **rules: Any) -> None:
    raw = _raw()
    raw["approvals"] = {**RULES, **rules}
    world.policy = parse_policy(raw)


def _ticket(priority: str) -> Ticket:
    return Ticket("INC1", "s", "short", "", "New", "Service Desk", priority, "1")


def _approvals(world: World) -> list[tuple[str, str, str]]:
    return [
        (e.user, e.outcome, e.detail)
        for e in world.state.audit_entries()
        if e.tool in {"approve", "auto-approve"}
    ]


# --- what counts as which risk ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("priority", "change", "risk"),
    [
        ("3 - Moderate", Change(work_note="n"), NORMAL),
        ("4 - Low", Change(work_note="n"), LOW),
        ("4 - low", Change(work_note="n"), LOW),
        ("4 - Low", Change(work_note="n", state="In Progress"), NORMAL),
        ("4 - Low", Change(state="on hold"), HIGH),
        ("2 - High", Change(work_note="n"), HIGH),
        ("3 - Moderate", Change(state="On Hold"), HIGH),
    ],
)
def test_risk_follows_the_rules(priority: str, change: Change, risk: str) -> None:
    rules = RiskRules(
        tuple(RULES["high_risk_states"]),
        tuple(RULES["high_risk_priorities"]),
        tuple(RULES["low_risk_priorities"]),
    )
    assert classify(rules, _ticket(priority), change) == risk


def test_without_an_approvals_section_every_change_is_normal() -> None:
    rules = parse_policy(_raw()).approvals
    for priority in ("1 - Critical", "4 - Low"):
        assert classify(rules, _ticket(priority), Change(state="Closed")) == NORMAL
        assert classify(rules, _ticket(priority), Change(work_note="n")) == NORMAL


@pytest.mark.parametrize(
    ("section", "message"),
    [
        ({"high_risk_approvers": 1}, "from 2 to 5"),
        ({"high_risk_approvers": 6}, "from 2 to 5"),
        ({"high_risk_approvers": True}, "from 2 to 5"),
        ({"high_risk_states": "Closed"}, "list of non-empty strings"),
        ({"low_risk_priorities": [""]}, "list of non-empty strings"),
        ({"low_risk_priority": ["4 - Low"]}, "unknown keys"),
        (
            {"high_risk_priorities": ["4 - Low"], "low_risk_priorities": ["4 - LOW"]},
            "both high and low",
        ),
    ],
)
def test_a_bad_approvals_section_is_refused(section: dict[str, Any], message: str) -> None:
    raw = _raw()
    raw["approvals"] = section
    with pytest.raises(ScopeConfigError, match=message):
        parse_policy(raw)


# --- high risk: several different operators ------------------------------------------------


def _high_risk_preview(world: World) -> dict[str, Any]:
    _with_rules(world)
    return world.service("alice").preview_change(MODERATE, "Waiting on the vendor.", "On Hold")


def test_a_high_risk_preview_says_how_many_operators_it_needs(world: World) -> None:
    preview = _high_risk_preview(world)
    assert (preview["risk"], preview["approvals_needed"]) == (HIGH, 2)
    assert "approval_token" not in preview
    assert "2 different human operators, other than alice" in preview["next_step"]
    assert "previewed" in world.state.audit_entries()[-1].outcome
    assert "high risk" in world.state.audit_entries()[-1].detail


def test_a_high_risk_change_needs_two_different_operators(world: World) -> None:
    preview = _high_risk_preview(world)
    change_id, limits = preview["change_id"], world.policy.limits
    first = record_approval(world.state, change_id, "bob", limits, world.clock)
    assert (first.approvers, first.needed, first.token) == (("bob",), 2, None)
    with pytest.raises(ApprovalError, match="already approved this change"):
        record_approval(world.state, change_id, "bob", limits, world.clock)
    alice = world.service("alice")
    with pytest.raises(Denied, match="approval token is missing, wrong"):
        alice.commit_change(change_id, "a guess")
    assert world.state.audit_entries()[-1].detail == "no operator has approved this change"
    world.clock.now += 1
    second = record_approval(world.state, change_id, "carol", limits, world.clock)
    assert second.approvers == ("bob", "carol")
    assert second.token is not None
    result = alice.commit_change(change_id, second.token)
    assert result["written"] is True
    note = world.backend.notes[MODERATE][-1]
    assert "approved by bob and carol." in note
    assert _approvals(world) == [
        ("bob", "approval-recorded", f"{change_id} on {MODERATE} for 'alice': approval 1 of 2"),
        ("carol", "approved", f"{change_id} on {MODERATE} for 'alice', by bob, carol"),
    ]


def test_the_person_the_agent_acts_for_cannot_approve_a_high_risk_change(world: World) -> None:
    preview = _high_risk_preview(world)
    with pytest.raises(ApprovalError, match="you asked for this change"):
        record_approval(
            world.state, preview["change_id"], "alice", world.policy.limits, world.clock
        )
    assert world.state.approvals(preview["change_id"]) == []
    assert _approvals(world)[-1][:2] == ("alice", "refused")


def test_a_normal_change_can_still_be_approved_by_one_operator(world: World) -> None:
    _with_rules(world)
    preview = world.service("alice").preview_change(MODERATE, "Rebooted the AP.", None)
    assert (preview["risk"], preview["approvals_needed"]) == (NORMAL, 1)
    token = approve(world.state, preview["change_id"], "bob", world.policy.limits, world.clock)
    assert world.service("alice").commit_change(preview["change_id"], token)["written"] is True


def test_approve_records_a_first_approval_and_says_more_are_needed(world: World) -> None:
    preview = _high_risk_preview(world)
    with pytest.raises(ApprovalError, match="approval 1 of 2 recorded"):
        approve(world.state, preview["change_id"], "bob", world.policy.limits, world.clock)
    assert world.state.approvals(preview["change_id"]) == ["bob"]


def test_lowering_the_number_needed_in_the_store_leaves_a_change_no_one_can_approve(
    world: World,
) -> None:
    preview = _high_risk_preview(world)
    assert isinstance(world.state, SqliteState)
    world.state._db.execute(
        "UPDATE pending SET approvals_needed = 1 WHERE change_id = ?", (preview["change_id"],)
    )
    with pytest.raises(ApprovalError, match="altered"):
        record_approval(world.state, preview["change_id"], "bob", world.policy.limits, world.clock)


def test_the_approval_screen_shows_the_risk_and_who_has_approved(world: World) -> None:
    preview = _high_risk_preview(world)
    pending = world.state.get_pending(preview["change_id"])
    assert pending is not None
    shown = describe(pending, ["bob"])
    assert "Risk        high: needs 2 different operators, not 'alice'; so far 'bob'" in shown
    assert "Risk" not in describe(
        world.state.get_pending(
            world.service("alice").preview_change(MODERATE, "x", None)["change_id"]
        )
        or pending
    )


def test_an_approval_after_the_token_was_minted_is_refused(world: World) -> None:
    preview = _high_risk_preview(world)
    limits = world.policy.limits
    record_approval(world.state, preview["change_id"], "bob", limits, world.clock)
    record_approval(world.state, preview["change_id"], "carol", limits, world.clock)
    with pytest.raises(ApprovalError, match="already approved or committed"):
        record_approval(world.state, preview["change_id"], "dave", limits, world.clock)


# --- low risk: automatic approval, when an operator switches it on ---------------------------


def test_with_automatic_approval_off_a_low_risk_change_needs_an_operator(world: World) -> None:
    _with_rules(world)
    preview = world.service("alice").preview_change(LOW_PRIORITY, "Sent the user a link.", None)
    assert preview["risk"] == LOW
    assert "approval_token" not in preview
    assert "A human operator must approve" in preview["next_step"]


def test_with_automatic_approval_on_a_low_risk_preview_carries_its_token(world: World) -> None:
    _with_rules(world)
    assert set_auto_approval(world.state, True, "ops-lead", world.clock) is False
    alice = world.service("alice")
    preview = alice.preview_change(LOW_PRIORITY, "Sent the user a link.", None)
    assert preview["risk"] == LOW
    assert preview["preview"]["attribution_to_add"].endswith(
        f"approved by {AUTO_APPROVER}. Change {preview['change_id']}."
    )
    result = alice.commit_change(preview["change_id"], preview["approval_token"])
    assert result["written"] is True
    assert f"approved by {AUTO_APPROVER}." in world.backend.notes[LOW_PRIORITY][-1]
    assert _approvals(world) == [
        ("ops-lead", "changed", "off -> on"),
        (AUTO_APPROVER, "approved", f"{preview['change_id']} on {LOW_PRIORITY} for 'alice'"),
    ]


def test_automatic_approval_never_covers_a_normal_or_high_risk_change(world: World) -> None:
    _with_rules(world)
    set_auto_approval(world.state, True, "ops-lead", world.clock)
    alice = world.service("alice")
    for number, state in ((MODERATE, None), (LOW_PRIORITY, "In Progress"), (MODERATE, "On Hold")):
        preview = alice.preview_change(number, "A note.", state)
        assert "approval_token" not in preview
        with pytest.raises(ApprovalError, match="only a low-risk change"):
            auto_approve(world.state, preview["change_id"], world.policy.limits, world.clock)


def test_switching_automatic_approval_off_affects_the_next_preview(world: World) -> None:
    _with_rules(world)
    set_auto_approval(world.state, True, "ops-lead", world.clock)
    assert set_auto_approval(world.state, False, "ops-lead", world.clock) is True
    assert not auto_approval_on(world.state)
    preview = world.service("alice").preview_change(LOW_PRIORITY, "Sent a link.", None)
    assert "approval_token" not in preview


# --- the terminal ---------------------------------------------------------------------------


@pytest.fixture
def env(root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(root)
    scopes = tmp_path / "scopes.toml"
    scopes.write_text(
        (root / "config/scopes.toml").read_text()
        + '\n[approvals]\nhigh_risk_states = ["On Hold"]\nlow_risk_priorities = ["4 - Low"]\n'
    )
    monkeypatch.setenv("TICKET_MCP_SCOPES", str(scopes))
    monkeypatch.setenv("TICKET_MCP_STATE", str(tmp_path / "state.sqlite"))
    monkeypatch.setenv("TICKET_MCP_BACKEND", "fake")
    return tmp_path / "state.sqlite"


def test_two_operators_approve_from_their_terminals(
    env: Path, world: World, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    world.clock.now = time.time()
    _with_rules(world)
    with SqliteState(env) as state:
        world.state = state
        change_id = world.service("alice").preview_change(MODERATE, "Vendor.", "On Hold")[
            "change_id"
        ]
    monkeypatch.setattr("getpass.getuser", lambda: "bob")
    assert main(["approve", change_id, "--yes"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "so far none" in out
    assert "Your approval is recorded (1 of 2). 1 more operator(s)" in out
    assert main(["approve", change_id, "--yes"]) == EXIT_ERROR
    assert "already approved this change" in capsys.readouterr().err
    monkeypatch.setattr("getpass.getuser", lambda: "carol")
    assert main(["approve", change_id, "--yes"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "so far 'bob'" in out
    assert "One-time token" in out


def test_the_auto_approve_command_shows_and_switches(
    env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["auto-approve"]) == EXIT_OK
    assert capsys.readouterr().out.strip() == "off"
    assert main(["auto-approve", "on"]) == EXIT_OK
    assert "off -> on" in capsys.readouterr().out
    assert main(["auto-approve"]) == EXIT_OK
    assert capsys.readouterr().out.strip() == "on"
    assert main(["audit", "verify"]) == EXIT_OK
