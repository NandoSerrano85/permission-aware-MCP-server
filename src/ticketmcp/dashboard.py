"""The operators' dashboard: what is waiting, what happened, and how close to the limits.

Everything here is read from the state store and the scope file; nothing is written. It
is served only to operators, on the approval page. It holds counts, outcomes, change ids,
ticket numbers and the names of users and operators, which operators already see at the
terminal. It never holds a work note, ticket text or an approval token: the queue links
to each change, whose screen the approval page shows as before.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from ticketmcp.domain import oversight
from ticketmcp.domain.models import PendingChange
from ticketmcp.domain.sanitize import visible
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.operator import auto_approval_on
from ticketmcp.ports import StateStore

HOUR, DAY = 3600, 86400
# Each range: how far back, in buckets of what size.
RANGES: Mapping[str, tuple[int, int]] = {"24h": (24, HOUR), "7d": (7, DAY), "30d": (30, DAY)}
RATE_WINDOW_SECONDS = 60

# Audit outcomes, as the dashboard groups them. A tool call ends in one of these.
CALL_GROUPS: Mapping[str, str] = {
    "allowed": "completed",
    "previewed": "completed",
    "committed": "completed",
    "repeated": "completed",
    "denied": "denied",
    "refused": "refused",
}
CALL_SERIES = ("completed", "denied", "refused", "error")
APPROVAL_GROUPS: Mapping[str, str] = {
    "approved": "approved",
    "approval-recorded": "recorded",
    "refused": "refused",
}
APPROVAL_SERIES = ("approved", "recorded", "refused")
# Lines an operator writes, not tool calls. "committing" precedes every commit's result.
_OPERATOR_TOOLS = frozenset({"approve", "auto-approve", "mode", "approval-health"})
_NOT_AN_END = frozenset({"committing"})


class RangeError(ValueError):
    """The requested range or time zone is not one the dashboard offers."""


def range_start(now: float, name: str, tz_offset_minutes: int) -> tuple[float, int, int]:
    """Where a range starts, its bucket size and its bucket count. Day buckets start at
    the operator's local midnight; ``tz_offset_minutes`` is minutes east of UTC."""
    if name not in RANGES:
        raise RangeError(f"range must be one of: {', '.join(RANGES)}")
    if not -14 * 60 <= tz_offset_minutes <= 14 * 60:
        raise RangeError("the time zone offset is out of range")
    count, size = RANGES[name]
    offset = tz_offset_minutes * 60
    current = math.floor((now + offset) / size) * size - offset
    return current - (count - 1) * size, size, count


def _status(pending: PendingChange) -> str:
    if pending.token_hash is not None:
        return "approved, not yet committed"
    return "awaiting approval"


def _queue(state: StateStore, now: float) -> list[dict[str, Any]]:
    rows = []
    for pending in state.open_changes(now):
        approvers = state.approvals(pending.change_id)
        rows.append(
            {
                "change_id": pending.change_id,
                "ticket": visible(pending.ticket_number),
                "requested_by": visible(pending.user),
                "risk": pending.risk,
                "approvals_needed": pending.approvals_needed,
                "approved_by": [visible(name) for name in approvers],
                "status": _status(pending),
                "waiting_seconds": max(0, int(now - pending.created_at)),
                "expires_in_seconds": max(0, int(pending.expires_at - now)),
            }
        )
    return rows


def _series(
    counts: Sequence[tuple[float, str, str, int]],
    start: float,
    size: int,
    buckets: int,
    *,
    approvals: bool,
) -> dict[str, list[int]]:
    names = APPROVAL_SERIES if approvals else CALL_SERIES
    series = {name: [0] * buckets for name in names}
    for bucket, tool, outcome, count in counts:
        if (tool == "approve") != approvals or (not approvals and tool in _OPERATOR_TOOLS):
            continue
        if outcome in _NOT_AN_END:
            continue
        groups = APPROVAL_GROUPS if approvals else CALL_GROUPS
        name = groups.get(outcome, None if approvals else "error")
        index = round((bucket - start) / size)
        if name is not None and 0 <= index < buckets:
            series[name][index] += count
    return series


def _limits(state: StateStore, policy: ScopePolicy, now: float) -> dict[str, Any]:
    window = now - now % RATE_WINDOW_SECONDS
    counts = state.call_counts(window)
    active = sorted(
        (
            (key.removeprefix("user:"), calls)
            for key, calls in counts.items()
            if key.startswith("user:")
        ),
        key=lambda pair: (-pair[1], pair[0]),
    )
    users = [{"user": visible(name), "calls": calls} for name, calls in active]
    holds = []
    for account in ["shared", *(f"user:{name}" for name in sorted(policy.users))]:
        until = state.held_until(f"account:{account}")
        if until is not None and until > now:
            holds.append({"account": visible(account), "seconds_left": math.ceil(until - now)})
    return {
        "window_seconds": RATE_WINDOW_SECONDS,
        "window_resets_in_seconds": math.ceil(window + RATE_WINDOW_SECONDS - now),
        "per_user": policy.limits.calls_per_minute,
        "all_users": policy.limits.all_users_calls_per_minute,
        "all_users_calls": counts.get("all-users", 0),
        "users": users,
        "holds": holds,
    }


# At most this many decisions per operator go to the page, newest last.
_DECISIONS_SHOWN = 200


def _reviews(state: StateStore, policy: ScopePolicy, now: float) -> dict[str, Any]:
    """Each operator's approvals this week: how many of the changes shown they approved,
    and how each timed approval compares with the time the change takes to skim."""
    rows = oversight.health(
        state.reviews(now - oversight.WINDOW_SECONDS),
        now,
        policy.limits.pending_change_minutes * 60,
    )
    rule = oversight.RULE
    return {
        "window_days": oversight.WINDOW_SECONDS // oversight.DAY,
        "skim_words_per_second": oversight.SKIM_WORDS_PER_SECOND,
        "min_reading_seconds": oversight.MIN_READING_SECONDS,
        "rule": {
            "min_timed": rule.min_timed,
            "approve_share": rule.approve_share,
            "quick_share": rule.quick_share,
        },
        "operators": [
            {
                "operator": visible(row.operator),
                "shown": row.shown,
                "approved": row.approved,
                "untimed": row.untimed,
                "quick": row.quick,
                "median_seconds": row.median_seconds,
                "median_reading": row.median_reading,
                "flagged": row.flagged,
                # Each timed approval: seconds taken, seconds to skim, and the risk.
                "decisions": [
                    [round(d.seconds, 1), round(d.reading, 1), d.risk]
                    for d in row.decisions[-_DECISIONS_SHOWN:]
                ],
            }
            for row in rows
        ],
    }


def overview(
    state: StateStore,
    policy: ScopePolicy,
    now: float,
    range_name: str = "7d",
    tz_offset_minutes: int = 0,
) -> dict[str, Any]:
    """Everything the dashboard shows, for one range.

    Raises:
        RangeError: if the range or the time zone offset is not offered.
    """
    start, size, buckets = range_start(now, range_name, tz_offset_minutes)
    counts = state.audit_counts(start, size)
    return {
        "generated_at": now,
        "server": {"mode": state.get_mode(), "auto_approval": auto_approval_on(state)},
        "queue": _queue(state, now),
        "range": range_name,
        "bucket_seconds": size,
        "buckets": [start + i * size for i in range(buckets)],
        "calls": _series(counts, start, size, buckets, approvals=False),
        "approvals": _series(counts, start, size, buckets, approvals=True),
        "limits": _limits(state, policy, now),
        "reviews": _reviews(state, policy, now),
    }
