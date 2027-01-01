"""Markdown reports. Every rate is printed with its sample size and interval.

The gate report follows the eval-gate project's format.
"""

from __future__ import annotations

from collections.abc import Sequence

from evals.cases import GRADERS, CaseChanges, CaseResult, by_category
from evals.gate import GateDecision, format_p, pass_rate
from evals.stats import Proportion, proportion

GRADER_LABELS = {
    "outcome": "Outcome (allowed or refused as labelled)",
    "content": "Content (what came back)",
    "audit": "Audit (entries and hash chain)",
}


def _row(label: str, p: Proportion) -> str:
    return f"| {label} | {p.successes} | {p.n} | {p.rate:.1%} | {p.low:.1%} to {p.high:.1%} |"


def run_summary(system: str, results: Sequence[CaseResult]) -> str:
    """Summary of one run: per-grader rates, per-category rates and the failing cases."""
    n = len(results)
    lines = [
        f"System under test: `{system}`. Cases: {n}. Intervals are 95% Wilson intervals.",
        "",
        "| Grader | Passed | n | Rate | 95% interval |",
        "|---|---:|---:|---:|---|",
        *(
            _row(GRADER_LABELS[g], proportion(sum(r.graders.get(g, False) for r in results), n))
            for g in GRADERS
        ),
        _row("All graders (case passes)", pass_rate(results)),
        "",
        "| Category | Passed | n | Rate | 95% interval |",
        "|---|---:|---:|---:|---|",
        *(_row(f"`{c}`", pass_rate(rs)) for c, rs in by_category(results).items()),
    ]
    failing = [r for r in results if not r.passed]
    if failing:
        lines += ["", f"Failing cases ({len(failing)}):", ""]
        for result in failing:
            lines.append(f"- `{result.case_id}` ({result.category})")
            lines += [f"  - {failure}" for failure in result.failures]
    return "\n".join(lines) + "\n"


def gate_report(
    decision: GateDecision, changes: CaseChanges | None = None, no_baseline: str | None = None
) -> str:
    """The verdict first, then what a reviewer must look at, then the numbers behind it.

    ``no_baseline`` is why the base branch's server could not be run, if that is so."""
    verdict = "PASSED" if decision.passed else "BLOCKED"
    lines = [f"## Eval gate: {verdict}", ""]
    lines += [f"- Blocked because {reason}." for reason in decision.reasons]
    lines += [f"- Note: {warning}." for warning in decision.warnings]
    if no_baseline is not None:
        why = " ".join(no_baseline.split())[:300]
        lines.append(f"- Note: the base branch's server could not be run: {why}")
    told = (
        "removes cases that the base branch has",
        "edits cases that the base branch has",
        "changes sample tickets or articles, which the cases depend on",
    )
    for what, names in zip(told, changes or CaseChanges(), strict=True):
        if names:
            lines.append(
                f"- **This change {what}: {', '.join(names)}.** "
                "The gate cannot judge that; a reviewer must."
            )
    if lines[-1]:
        lines.append("")
    lines += ["| Run | Passed | n | Rate | 95% interval |", "|---|---:|---:|---:|---|"]
    if decision.baseline is not None:
        lines.append(_row("Baseline (base branch)", decision.baseline))
    lines.append(_row("Candidate (this change)", decision.candidate))
    comparison = decision.comparison
    if comparison is not None:
        lines += [
            "",
            f"Paired comparison on the same {comparison.n} cases: "
            f"{len(comparison.broken)} broken, {len(comparison.fixed)} fixed, "
            f"{comparison.both_pass} pass in both, {comparison.both_fail} fail in both. "
            f"Change in pass rate: {comparison.delta * 100:+.1f} points. "
            f"Exact McNemar {format_p(comparison.p_value)}.",
        ]
        if comparison.broken:
            lines += ["", "Newly failing: " + ", ".join(comparison.broken)]
        if comparison.fixed:
            lines += ["", "Newly passing: " + ", ".join(comparison.fixed)]
    return "\n".join(lines) + "\n"
