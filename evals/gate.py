"""The gate: turn graded results into a pass/fail decision with stated reasons.

Copied from the eval-gate project. Only the imports and ``load_policy`` are new.
"""

from __future__ import annotations

import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from evals.cases import CaseResult
from evals.stats import Proportion, mcnemar_exact, proportion


class GateError(ValueError):
    """Raised when two runs cannot be compared (different case ids, empty run)."""


@dataclass(frozen=True, slots=True)
class GatePolicy:
    """Thresholds for the gate. Loaded from ``evals/policy.toml`` so changes are reviewed."""

    min_pass_rate: float = 0.70
    max_drop: float = 0.05
    alpha: float = 0.05

    def __post_init__(self) -> None:
        if not 0.0 <= self.min_pass_rate <= 1.0:
            raise ValueError(f"min_pass_rate must be in [0, 1], got {self.min_pass_rate}")
        if not 0.0 <= self.max_drop <= 1.0:
            raise ValueError(f"max_drop must be in [0, 1], got {self.max_drop}")
        if not 0.0 < self.alpha < 1.0:
            raise ValueError(f"alpha must be in (0, 1), got {self.alpha}")


@dataclass(frozen=True, slots=True)
class PairedComparison:
    """Case-by-case comparison of a candidate run against a baseline run.

    ``broken`` and ``fixed`` are the discordant pairs: the only cases that carry
    information about which run is better. Comparing the two pass rates as if they
    were independent samples throws that pairing away and loses power.
    """

    n: int
    both_pass: int
    both_fail: int
    fixed: tuple[str, ...]
    broken: tuple[str, ...]
    p_value: float

    @property
    def delta(self) -> float:
        """Candidate pass rate minus baseline pass rate."""
        return (len(self.fixed) - len(self.broken)) / self.n if self.n else 0.0


@dataclass(frozen=True, slots=True)
class GateDecision:
    """The gate's verdict. ``reasons`` explain a block; ``warnings`` never block."""

    passed: bool
    candidate: Proportion
    baseline: Proportion | None
    comparison: PairedComparison | None
    reasons: tuple[str, ...]
    warnings: tuple[str, ...]


def format_p(p_value: float) -> str:
    """Render a p-value without claiming it is exactly zero."""
    return "p<0.001" if p_value < 0.001 else f"p={p_value:.3f}"


def pass_rate(results: Sequence[CaseResult]) -> Proportion:
    """Share of cases that pass every code grader, with its Wilson interval."""
    return proportion(sum(r.passed for r in results), len(results))


def compare_paired(
    baseline: Sequence[CaseResult], candidate: Sequence[CaseResult]
) -> PairedComparison:
    """Pair two runs by case id and count where they disagree.

    Raises:
        GateError: if the runs do not cover exactly the same case ids, or a run
            repeats an id. A paired test on mismatched sets would be meaningless.
    """
    base_by_id = {r.case_id: r for r in baseline}
    cand_by_id = {r.case_id: r for r in candidate}
    if len(base_by_id) != len(baseline) or len(cand_by_id) != len(candidate):
        raise GateError("a run contains duplicate case ids")
    if base_by_id.keys() != cand_by_id.keys():
        only_base = sorted(base_by_id.keys() - cand_by_id.keys())
        only_cand = sorted(cand_by_id.keys() - base_by_id.keys())
        raise GateError(
            "runs cover different cases; "
            f"only in baseline: {only_base[:5]}, only in candidate: {only_cand[:5]}"
        )
    fixed: list[str] = []
    broken: list[str] = []
    both_pass = both_fail = 0
    for case_id in sorted(base_by_id):
        before, after = base_by_id[case_id].passed, cand_by_id[case_id].passed
        if before and after:
            both_pass += 1
        elif not before and not after:
            both_fail += 1
        elif after:
            fixed.append(case_id)
        else:
            broken.append(case_id)
    return PairedComparison(
        n=len(base_by_id),
        both_pass=both_pass,
        both_fail=both_fail,
        fixed=tuple(fixed),
        broken=tuple(broken),
        p_value=mcnemar_exact(len(broken), len(fixed)),
    )


def decide(
    candidate: Sequence[CaseResult],
    baseline: Sequence[CaseResult] | None,
    policy: GatePolicy,
) -> GateDecision:
    """Apply the policy.

    The gate blocks when any of these holds:
    1. the candidate pass rate is below ``min_pass_rate`` (absolute floor);
    2. the candidate dropped more than ``max_drop`` below the baseline;
    3. the candidate dropped by any amount and the paired exact McNemar test gives
       ``p < alpha``.

    A drop that trips neither 2 nor 3 is reported as a warning: on a small golden set
    it cannot be told apart from noise, and the report says so instead of hiding it.

    Raises:
        GateError: if the candidate run is empty or the runs cannot be paired.
    """
    if not candidate:
        raise GateError("candidate run is empty")
    cand = pass_rate(candidate)
    reasons: list[str] = []
    warnings: list[str] = []
    if cand.rate < policy.min_pass_rate:
        reasons.append(
            f"pass rate {cand.rate:.1%} (n={cand.n}) is below the floor {policy.min_pass_rate:.1%}"
        )
    if baseline is None:
        warnings.append("no baseline run: only the absolute floor was checked")
        return GateDecision(
            passed=not reasons,
            candidate=cand,
            baseline=None,
            comparison=None,
            reasons=tuple(reasons),
            warnings=tuple(warnings),
        )
    base = pass_rate(baseline)
    comparison = compare_paired(baseline, candidate)
    drop = -comparison.delta
    if drop > 0:
        described = (
            f"pass rate fell {drop * 100:.1f} points ({base.rate:.1%} to {cand.rate:.1%}, "
            f"n={cand.n}; {len(comparison.broken)} broken, {len(comparison.fixed)} fixed; "
            f"exact McNemar {format_p(comparison.p_value)})"
        )
        if drop > policy.max_drop:
            reasons.append(f"{described}, more than the allowed {policy.max_drop * 100:.1f} points")
        elif comparison.p_value < policy.alpha:
            reasons.append(f"{described}, significant at alpha={policy.alpha}")
        else:
            warnings.append(f"{described}: within the allowed drop and not significant")
    return GateDecision(
        passed=not reasons,
        candidate=cand,
        baseline=base,
        comparison=comparison,
        reasons=tuple(reasons),
        warnings=tuple(warnings),
    )


def load_policy(path: Path) -> GatePolicy:
    """Read the ``[gate]`` table of a policy file.

    Raises:
        GateError: if the file has no ``[gate]`` table or a value is out of range.
    """
    with path.open("rb") as handle:
        raw = tomllib.load(handle)
    table = raw.get("gate")
    if not isinstance(table, dict):
        raise GateError(f"{path} has no [gate] table")
    try:
        return GatePolicy(**table)
    except (TypeError, ValueError) as exc:
        raise GateError(f"{path}: {exc}") from None
