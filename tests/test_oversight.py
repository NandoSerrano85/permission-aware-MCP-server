"""Approval health: how long each operator took to approve what they were shown, against
the time the change takes to skim, and the rubber-stamping signal built from it.
"""

from __future__ import annotations

import itertools
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import ROOT, World
from test_cli import env  # noqa: F401  (the fixture)

from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import EXIT_OK, main
from ticketmcp.domain.approvals import fingerprint
from ticketmcp.domain.models import Change, PendingChange, Review
from ticketmcp.domain.oversight import (
    MIN_READING_SECONDS,
    RETENTION_SECONDS,
    WINDOW_SECONDS,
    health,
    reading_seconds,
    screen_words,
)
from ticketmcp.domain.scopes import Limits
from ticketmcp.operator import (
    AUTO_APPROVER,
    approve,
    approve_as_shown,
    describe,
    record_approval,
    show_to,
)

NOW = 1_766_300_000.0
LIFETIME = 600.0  # how long a change may wait for approval
_ids = itertools.count()


def _review(
    operator: str = "carol",
    *,
    shown: float | None = NOW - 3000,
    took: float | None = 1.0,
    words: int = 80,  # 10 seconds to skim
    channel: str = "approval page",
) -> Review:
    decided = None if took is None else (shown if shown is not None else NOW - 3000) + took
    first = shown if shown is not None else decided
    assert first is not None
    return Review(f"chg_{next(_ids)}", operator, channel, "normal", words, first, shown, decided)


# --- reading time and the rule ------------------------------------------------------------


def test_reading_time_is_skimming_speed_with_a_floor() -> None:
    assert reading_seconds(0) == MIN_READING_SECONDS
    assert reading_seconds(8) == MIN_READING_SECONDS
    assert reading_seconds(80) == 10.0
    assert screen_words("Change   chg_1\nTicket INC0010001\n") == 4


def test_nearly_every_change_approved_mostly_unread_is_flagged() -> None:
    reviews = [_review(took=1.0) for _ in range(6)] + [_review(took=30.0) for _ in range(4)]
    [carol] = health(reviews, NOW, LIFETIME)
    assert carol.flagged
    assert (carol.shown, carol.approved, carol.quick, len(carol.decisions)) == (10, 10, 6, 10)
    assert carol.median_reading == 10.0
    assert "approved 10 of 10 changes shown in 7 days; 6 of 10" in carol.summary()


def test_too_few_timed_approvals_are_not_judged() -> None:
    [carol] = health([_review(took=0.5) for _ in range(9)], NOW, LIFETIME)
    assert not carol.flagged


def test_half_quick_is_flagged_and_less_is_not() -> None:
    half = [_review(took=1.0) for _ in range(5)] + [_review(took=20.0) for _ in range(5)]
    assert health(half, NOW, LIFETIME)[0].flagged
    fewer = [_review(took=1.0) for _ in range(4)] + [_review(took=20.0) for _ in range(6)]
    assert not health(fewer, NOW, LIFETIME)[0].flagged


def test_changes_shown_and_left_lower_the_approve_share_once_they_have_expired() -> None:
    quick = [_review(took=1.0) for _ in range(10)]
    left_long_ago = _review(took=None, shown=NOW - 2 * LIFETIME)
    [carol] = health([*quick, left_long_ago], NOW, LIFETIME)
    assert (carol.shown, carol.approved) == (11, 10)
    assert not carol.flagged, "10 of 11 is under 95%: this operator does turn changes down"
    still_open = _review(took=None, shown=NOW - 60)
    [carol] = health([*quick, still_open], NOW, LIFETIME)
    assert carol.shown == 10, "a change still waiting tells nothing yet"
    assert carol.flagged


def test_approvals_from_slack_count_but_are_not_timed() -> None:
    reviews = [_review(shown=None, channel="slack") for _ in range(12)]
    [dana] = health(reviews, NOW, LIFETIME)
    assert (dana.approved, dana.untimed, dana.decisions) == (12, 12, ())
    assert not dana.flagged, "without a showing there is nothing to time"


def test_flagged_operators_come_first() -> None:
    reviews = [_review("bob", took=60.0)] + [_review("zoe", took=0.2) for _ in range(10)]
    assert [(h.operator, h.flagged) for h in health(reviews, NOW, LIFETIME)] == [
        ("zoe", True),
        ("bob", False),
    ]


# --- recorded by the approval paths -------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def state(tmp_path: Path) -> Iterator[SqliteState]:
    opened = SqliteState(tmp_path / "state.sqlite")
    yield opened
    opened.close()


def _store(state: SqliteState, at: float, risk: str = "normal") -> PendingChange:
    change = Change(work_note="Rebooted the access point; the user reconnected.", state=None)
    change_id = f"chg_{next(_ids)}"
    pending = PendingChange(
        change_id,
        "alice",
        "INC0010001",
        "sys1",
        "v1",
        change,
        fingerprint("alice", "INC0010001", "v1", change, 1),
        at,
        at + LIFETIME,
        risk=risk,
    )
    state.add_pending(pending)
    return pending


def _alerts(state: SqliteState) -> list[tuple[str, str]]:
    return [(e.user, e.detail) for e in state.audit_entries() if e.tool == "approval-health"]


def test_a_quick_approval_is_timed_from_the_first_showing(state: SqliteState) -> None:
    clock = Clock()
    pending = _store(state, clock.now)
    show_to(state, pending, "carol", "approval page", clock.now)
    clock.now += 30
    show_to(state, pending, "carol", "terminal", clock.now)  # seen again: not a new start
    clock.now += 1
    approve(state, pending.change_id, "carol", Limits(), clock)
    [review] = state.reviews(0.0)
    assert review.decided_at is not None
    assert review.shown_at is not None
    assert review.decided_at - review.shown_at == 31
    assert review.words == screen_words(describe(pending))


def test_one_alert_when_an_operator_tips_into_rubber_stamping(state: SqliteState) -> None:
    clock = Clock()
    for i in range(12):
        pending = _store(state, clock.now)
        show_to(state, pending, "carol", "approval page", clock.now)
        clock.now += 0.5
        approve(state, pending.change_id, "carol", Limits(), clock)
        assert len(_alerts(state)) == (0 if i < 9 else 1), f"approval {i + 1}"
    [(who, detail)] = _alerts(state)
    assert who == "carol"
    assert detail.startswith("possible rubber-stamping: approved 10 of 10 changes shown")
    assert "work note" not in detail
    assert "Rebooted" not in detail


def test_careful_approvals_raise_no_alert(state: SqliteState) -> None:
    clock = Clock()
    for _ in range(12):
        pending = _store(state, clock.now)
        show_to(state, pending, "carol", "terminal", clock.now)
        clock.now += 45
        approve(state, pending.change_id, "carol", Limits(), clock)
    assert _alerts(state) == []
    [carol] = health(state.reviews(0.0), clock.now, LIFETIME)
    assert (carol.approved, carol.quick) == (12, 0)


def test_automatic_approval_is_not_a_person_and_is_not_measured(state: SqliteState) -> None:
    clock = Clock()
    pending = _store(state, clock.now, risk="low")
    record_approval(state, pending.change_id, AUTO_APPROVER, Limits(), clock)
    assert state.reviews(0.0) == []


def test_a_slack_approval_is_kept_untimed(state: SqliteState) -> None:
    clock = Clock()
    pending = _store(state, clock.now)
    approve_as_shown(
        state,
        pending.change_id,
        "dana",
        pending.fingerprint,
        Limits(),
        clock,
        channel="slack",
        session="slack",
    )
    [review] = state.reviews(0.0)
    assert (review.operator, review.channel, review.shown_at) == ("dana", "slack", None)


def test_a_change_no_longer_awaiting_approval_is_not_counted_as_shown(
    state: SqliteState,
) -> None:
    clock = Clock()
    pending = _store(state, clock.now)
    approve(state, pending.change_id, "carol", Limits(), clock)
    approved = state.get_pending(pending.change_id)
    assert approved is not None
    show_to(state, approved, "dana", "approval page", clock.now)
    show_to(state, pending, "erin", "approval page", pending.expires_at)  # expired
    assert {r.operator for r in state.reviews(0.0)} == {"carol"}


def test_previews_delete_reviews_older_than_two_weeks(world: World) -> None:
    now = world.clock.now
    world.state.note_shown(
        "chg_old", "carol", "terminal", "normal", 10, now - RETENTION_SECONDS - 1
    )
    world.state.note_shown("chg_new", "carol", "terminal", "normal", 10, now - 60)
    world.service("alice").preview_change("INC0010001", "Checked the logs.", None)
    assert [r.change_id for r in world.state.reviews(0.0)] == ["chg_new"]


# --- the terminal report ------------------------------------------------------------------


def test_the_terminal_report_names_who_is_flagged_and_why(
    env: Path,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
) -> None:
    with SqliteState(env) as opened:
        clock = Clock()
        clock.now = time.time() - 3600
        for _ in range(10):
            pending = _store(opened, clock.now)
            show_to(opened, pending, "carol", "terminal", clock.now)
            clock.now += 1
            approve(opened, pending.change_id, "carol", Limits(), clock)
        pending = _store(opened, clock.now)
        show_to(opened, pending, "dana", "terminal", clock.now)
        clock.now += 40
        approve(opened, pending.change_id, "dana", Limits(), clock)
    assert main(["reviews"]) == EXIT_OK
    out = capsys.readouterr().out
    carol = next(line for line in out.splitlines() if line.startswith("carol"))
    assert "approved 10 of 10 shown" in carol
    assert "10 of 10 quick" in carol
    assert carol.endswith("POSSIBLE RUBBER-STAMPING")
    dana = next(line for line in out.splitlines() if line.startswith("dana"))
    assert "0 of 1 quick" in dana
    assert "RUBBER" not in dana
    assert "Talk to the operator; nothing is blocked." in out


def test_the_terminal_report_with_no_approvals(
    env: Path,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["reviews"]) == EXIT_OK
    assert "No approvals by people in this time." in capsys.readouterr().out


def test_the_window_is_a_week_and_reviews_outlast_it() -> None:
    assert WINDOW_SECONDS == 7 * 86400 < RETENTION_SECONDS
    assert (ROOT / "src/ticketmcp/domain/oversight.py").exists()
