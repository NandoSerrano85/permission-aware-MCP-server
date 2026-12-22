"""How carefully operators read changes before approving them.

An approval is only worth something if the operator read what they approved. A person
who approves nearly everything they are shown, mostly faster than the change can be
read, is rubber-stamping: the approval step still runs, but nobody is checking.

The server knows when it showed each operator a change (at the terminal or on the
approval page) and when they approved it. From those it measures, per operator, over the
last seven days:

- how many of the changes shown to them they approved;
- how long each approval took, against the time the change takes to skim;
- whether both point to rubber-stamping, by the rule in ``RubberStamp``.

The measure is a signal for a person to look at, not a verdict: an operator may have
read a change in the terminal before opening it on the page. Nothing here blocks an
approval.
"""

from __future__ import annotations

import statistics
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from ticketmcp.domain.models import Review

DAY = 86400
WINDOW_SECONDS = 7 * DAY
# Reviews are kept a little longer than the window, then deleted.
RETENTION_SECONDS = 14 * DAY
# Skimming speed: 8 words a second is 480 a minute, about twice ordinary reading speed.
SKIM_WORDS_PER_SECOND = 8
MIN_READING_SECONDS = 2.0


@dataclass(frozen=True, slots=True)
class RubberStamp:
    """When an operator's approvals count as rubber-stamping.

    All three must hold over the window: enough timed approvals to judge by, nearly
    every change shown approved, and at least half of the timed approvals faster than
    the change could be skimmed.
    """

    min_timed: int = 10
    approve_share: float = 0.95
    quick_share: float = 0.5


RULE = RubberStamp()


def screen_words(screen: str) -> int:
    """How many words the operator is shown: what reading time is measured against."""
    return len(screen.split())


def reading_seconds(words: int) -> float:
    """The least time in which a change of ``words`` words can be skimmed."""
    return max(MIN_READING_SECONDS, words / SKIM_WORDS_PER_SECOND)


@dataclass(frozen=True, slots=True)
class Decision:
    """One timed approval: how long it took, and how long the change takes to skim."""

    seconds: float
    reading: float
    risk: str

    @property
    def quick(self) -> bool:
        """Faster than the change could be skimmed."""
        return self.seconds < self.reading


@dataclass(frozen=True, slots=True)
class OperatorHealth:
    """One operator's approvals over the window."""

    operator: str
    shown: int  # changes shown to them whose outcome is known
    approved: int  # of those, the ones they approved
    untimed: int  # approvals with no showing to time from, such as from Slack
    decisions: tuple[Decision, ...]  # timed approvals, oldest first
    flagged: bool

    @property
    def approve_share(self) -> float | None:
        return self.approved / self.shown if self.shown else None

    @property
    def quick(self) -> int:
        return sum(1 for decision in self.decisions if decision.quick)

    @property
    def median_seconds(self) -> float | None:
        if not self.decisions:
            return None
        return float(statistics.median(d.seconds for d in self.decisions))

    @property
    def median_reading(self) -> float | None:
        if not self.decisions:
            return None
        return float(statistics.median(d.reading for d in self.decisions))

    def summary(self) -> str:
        """One plain sentence, for the audit log and the terminal."""
        days = WINDOW_SECONDS // DAY
        timed = len(self.decisions)
        return (
            f"approved {self.approved} of {self.shown} changes shown in {days} days; "
            f"{self.quick} of {timed} timed approvals came faster than the change "
            "could be skimmed"
        )


def health(
    reviews: Iterable[Review], now: float, decision_window_seconds: float, rule: RubberStamp = RULE
) -> list[OperatorHealth]:
    """Each operator's approvals in ``reviews``, flagged ones first, then by name.

    A change shown and not approved counts against the approve share only once its
    outcome is known: after ``decision_window_seconds`` (how long a change can wait for
    approval) has passed since it was shown.
    """
    by_operator: dict[str, list[Review]] = {}
    for review in reviews:
        by_operator.setdefault(review.operator, []).append(review)
    result = [
        _one(name, rows, now, decision_window_seconds, rule) for name, rows in by_operator.items()
    ]
    result.sort(key=lambda h: (not h.flagged, h.operator))
    return result


def _one(
    operator: str,
    rows: Sequence[Review],
    now: float,
    decision_window_seconds: float,
    rule: RubberStamp,
) -> OperatorHealth:
    shown = approved = untimed = 0
    decisions: list[Decision] = []
    for row in rows:
        if row.decided_at is not None:
            shown += 1
            approved += 1
            if row.shown_at is None:
                untimed += 1
            else:
                decisions.append(
                    Decision(
                        max(0.0, row.decided_at - row.shown_at),
                        reading_seconds(row.words),
                        row.risk,
                    )
                )
        elif row.shown_at is not None and now - row.shown_at >= decision_window_seconds:
            shown += 1
    quick = sum(1 for decision in decisions if decision.quick)
    flagged = (
        len(decisions) >= rule.min_timed
        and shown > 0
        and approved / shown >= rule.approve_share
        and quick / len(decisions) >= rule.quick_share
    )
    return OperatorHealth(operator, shown, approved, untimed, tuple(decisions), flagged)
