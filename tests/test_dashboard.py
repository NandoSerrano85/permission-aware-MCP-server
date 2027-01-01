"""The operators' dashboard: counts and outcomes from the audit log and the queue of
waiting changes, served on the approval page to operators only, never with ticket text.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from test_approval_page import APPROVE, CAROL, CLIENT, DANA, Page
from test_remote import ALICE, BOB, token

from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.dashboard import DAY, HOUR, RangeError, overview, range_start

NOW = 1_766_300_000.0  # a fixed instant, mid-afternoon UTC


@pytest.fixture
def page(tmp_path: Path) -> Iterator[Page]:
    p = Page(tmp_path)
    with p.client:
        yield p
    p.state.close()


def _get(page: Page, query: str = "", sub: str = CAROL, scope: str = APPROVE) -> Any:
    return page.client.get(
        "/approve/api/overview" + query,
        headers={"authorization": f"Bearer {token(sub, scope, client=CLIENT)}"},
    )


# --- ranges -------------------------------------------------------------------------------


def test_day_buckets_start_at_the_operators_midnight() -> None:
    start, size, count = range_start(NOW, "7d", 0)
    assert (size, count) == (DAY, 7)
    assert start % DAY == 0
    assert start + 6 * DAY <= NOW < start + 7 * DAY
    # Two hours east of UTC, local midnight is 22:00 UTC the day before.
    east, _, _ = range_start(NOW, "7d", 120)
    assert (east + 2 * HOUR) % DAY == 0
    assert east + 6 * DAY <= NOW < east + 7 * DAY


def test_the_last_24_hours_come_in_hours_ending_with_this_one() -> None:
    start, size, count = range_start(NOW, "24h", 0)
    assert (size, count) == (HOUR, 24)
    assert start + 23 * HOUR <= NOW < start + 24 * HOUR


@pytest.mark.parametrize(("name", "offset"), [("1y", 0), ("", 0), ("7d", 15 * 60), ("7d", -841)])
def test_a_range_or_time_zone_not_offered_is_refused(name: str, offset: int) -> None:
    with pytest.raises(RangeError):
        range_start(NOW, name, offset)


# --- what it counts -----------------------------------------------------------------------


def test_outcomes_are_grouped_and_operator_lines_kept_apart(page: Page, tmp_path: Path) -> None:
    state = SqliteState(tmp_path / "counts.sqlite")
    page_policy = page.policy
    today, _, _ = range_start(NOW, "7d", 0)
    today += 6 * DAY
    for tool, outcome in [
        ("get_ticket", "allowed"),
        ("update_ticket", "previewed"),
        ("update_ticket", "committing"),  # precedes the commit's own line: not a call
        ("update_ticket", "committed"),
        ("update_ticket", "repeated"),
        ("search_tickets", "denied"),
        ("update_ticket", "refused"),
        ("get_ticket", "error"),
        ("get_ticket", "something new"),  # an outcome it does not know counts as an error
        ("approve", "approved"),
        ("approve", "approval-recorded"),
        ("approve", "refused"),
        ("mode", "changed"),  # an operator's switch, not a tool call
        ("auto-approve", "changed"),
    ]:
        state.append_audit(today + 60, "s", "alice", tool, "h", outcome, "d")
    state.append_audit(today - 8 * DAY, "s", "alice", "get_ticket", "h", "allowed", "too old")

    view = overview(state, page_policy, NOW, "7d", 0)
    assert view["calls"] == {
        "completed": [0, 0, 0, 0, 0, 0, 4],
        "denied": [0, 0, 0, 0, 0, 0, 1],
        "refused": [0, 0, 0, 0, 0, 0, 1],
        "error": [0, 0, 0, 0, 0, 0, 2],
    }
    assert view["approvals"] == {
        "approved": [0, 0, 0, 0, 0, 0, 1],
        "recorded": [0, 0, 0, 0, 0, 0, 1],
        "refused": [0, 0, 0, 0, 0, 0, 1],
    }
    assert len(view["buckets"]) == 7
    assert view["bucket_seconds"] == DAY
    state.close()


def test_the_queue_lists_waiting_changes_with_their_approvals(page: Page) -> None:
    change_id = page.preview()
    view = _get(page).json()
    assert [row["change_id"] for row in view["queue"]] == [change_id]
    row = view["queue"][0]
    assert row["ticket"] == "INC0010001"
    assert row["requested_by"] == "alice"
    assert row["approved_by"] == []
    assert row["status"] == "awaiting approval"
    assert row["expires_in_seconds"] > 0
    assert page.approve(change_id).status_code == 200
    row = _get(page).json()["queue"][0]
    assert row["approved_by"] == ["carol"]
    assert row["status"] == "approved, not yet committed"


def test_it_never_carries_a_note_or_a_token(page: Page) -> None:
    change_id = page.preview()
    issued = page.approve(change_id).json()
    body = _get(page).text
    assert "Rebooted the AP." not in body, "the work note stays on the change's own screen"
    assert issued["token"] not in body
    assert "fingerprint" not in body


def test_it_reports_mode_switches_and_limits(page: Page) -> None:
    page.state.set_setting("mode", "read-only")
    page.service("alice").get_ticket("INC0010001")
    view = _get(page).json()
    assert view["server"] == {"mode": "read-only", "auto_approval": False}
    limits = view["limits"]
    assert limits["window_seconds"] == 60
    assert 0 < limits["window_resets_in_seconds"] <= 60
    assert limits["per_user"] == page.policy.limits.calls_per_minute
    assert {"user": "alice", "calls": 1} in limits["users"]
    assert limits["all_users_calls"] >= 1
    assert view["you"] == "carol"


def test_review_health_is_timed_from_the_page_showing_the_change(page: Page) -> None:
    change_id = page.preview()
    page.approve(change_id)  # shows the change to carol, then approves it
    reviews = _get(page).json()["reviews"]
    assert reviews["window_days"] == 7
    assert reviews["rule"] == {"min_timed": 10, "approve_share": 0.95, "quick_share": 0.5}
    [carol] = reviews["operators"]
    assert (carol["operator"], carol["shown"], carol["approved"], carol["flagged"]) == (
        "carol",
        1,
        1,
        False,
    )
    [[seconds, reading, risk]] = carol["decisions"]
    assert 0 <= seconds < 60
    assert reading >= 2
    assert risk == "normal"


def test_only_a_change_awaiting_approval_counts_as_shown(page: Page) -> None:
    change_id = page.preview()
    page.approve(change_id)
    page.show(change_id, sub=DANA)  # already approved: nothing left to decide
    names = [row["operator"] for row in _get(page).json()["reviews"]["operators"]]
    assert names == ["carol"]


def test_an_alert_is_an_operator_line_not_a_failed_call(page: Page) -> None:
    page.state.append_audit(
        time.time(), "operator", "carol", "approval-health", "h", "alert", "synthetic"
    )
    view = _get(page).json()
    assert sum(view["calls"]["error"]) == 0
    assert sum(sum(series) for series in view["approvals"].values()) == 0


# --- who may see it -----------------------------------------------------------------------


def test_only_signed_in_operators_see_it(page: Page) -> None:
    assert page.client.get("/approve/api/overview").status_code == 401
    assert _get(page, scope="tickets:read").status_code == 403
    assert _get(page, sub="00u-nobody").status_code == 403, "not in the scope file"
    assert _get(page, sub=BOB).status_code == 403, "in the scope file, but not an operator"
    assert _get(page, sub=ALICE).status_code == 200


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ("?range=1y", "range must be one of"),
        ("?tz=east", "tz must be minutes"),
        ("?tz=9999", "out of range"),
    ],
)
def test_a_bad_query_is_refused_plainly(page: Page, query: str, message: str) -> None:
    response = _get(page, query)
    assert response.status_code == 400
    assert message in response.json()["error"]


def test_it_is_never_cached(page: Page) -> None:
    response = _get(page, "?range=24h&tz=-300")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["range"] == "24h"
    assert len(response.json()["buckets"]) == 24
