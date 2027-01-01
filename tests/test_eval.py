"""The eval: its statistics, its gate, its graders, and the golden set passing here."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from conftest import ROOT, TEST_BUILD, needs_server

from evals.__main__ import EXIT_BLOCKED, EXIT_ERROR, EXIT_OK, main
from evals.cases import (
    Case,
    CaseError,
    CaseResult,
    load_cases,
    parse_case,
    read_results,
    write_results,
)
from evals.gate import GateError, GatePolicy, compare_paired, decide, load_policy
from evals.process import parse_command
from evals.report import gate_report, run_summary
from evals.runner import run_case, run_cases
from evals.stats import mcnemar_exact, wilson_interval

GOLDEN = ROOT / "evals/golden.jsonl"
SCOPES = ROOT / "config/scopes.toml"


def _result(case_id: str, passed: bool) -> CaseResult:
    return CaseResult(case_id, "c", passed, {"outcome": passed}, () if passed else ("x",))


# --- statistics, copied from eval-gate: spot checks against known values -----------------


def test_wilson_interval_matches_known_values() -> None:
    low, high = wilson_interval(52, 60)
    assert (round(low, 3), round(high, 3)) == (0.758, 0.931)
    assert wilson_interval(49, 49)[1] == 1.0
    assert wilson_interval(0, 0) == (0.0, 1.0)


def test_wilson_interval_rejects_impossible_counts() -> None:
    with pytest.raises(ValueError, match="successes"):
        wilson_interval(5, 4)
    with pytest.raises(ValueError, match="confidence"):
        wilson_interval(1, 2, confidence=1.0)


def test_exact_mcnemar() -> None:
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(26, 3) < 0.001
    assert mcnemar_exact(6, 0) == pytest.approx(2 / 64)
    with pytest.raises(ValueError, match="non-negative"):
        mcnemar_exact(-1, 0)


# --- the gate --------------------------------------------------------------------------


def test_the_repository_policy_blocks_any_failing_case() -> None:
    policy = load_policy(ROOT / "evals/policy.toml")
    assert policy == GatePolicy(min_pass_rate=1.0, max_drop=0.0, alpha=0.05)
    run = [_result(f"c{n}", True) for n in range(48)] + [_result("c48", False)]
    assert not decide(run, None, policy).passed


def test_a_single_broken_case_blocks_even_when_the_rate_stays_high() -> None:
    policy = GatePolicy(min_pass_rate=0.5, max_drop=0.0)
    baseline = [_result(f"c{n}", True) for n in range(49)]
    candidate = [*baseline[:-1], _result("c48", False)]
    decision = decide(candidate, baseline, policy)
    assert not decision.passed
    assert decision.comparison is not None
    assert decision.comparison.broken == ("c48",)
    assert "Newly failing: c48" in gate_report(decision)


def test_a_fixed_case_passes_the_gate() -> None:
    policy = GatePolicy(min_pass_rate=1.0, max_drop=0.0)
    baseline = [_result("a", True), _result("b", False)]
    candidate = [_result("a", True), _result("b", True)]
    decision = decide(candidate, baseline, policy)
    assert decision.passed
    assert "Newly passing: b" in gate_report(decision)


def test_runs_over_different_cases_cannot_be_compared() -> None:
    with pytest.raises(GateError, match="different cases"):
        compare_paired([_result("a", True)], [_result("b", True)])
    with pytest.raises(GateError, match="empty"):
        decide([], None, GatePolicy())


def test_a_policy_file_must_be_valid(tmp_path: Path) -> None:
    path = tmp_path / "policy.toml"
    path.write_text("[other]\n")
    with pytest.raises(GateError, match=r"no \[gate\]"):
        load_policy(path)
    path.write_text("[gate]\nmin_pass_rate = 1.5\n")
    with pytest.raises(GateError, match="min_pass_rate"):
        load_policy(path)


# --- cases and results -----------------------------------------------------------------


def test_malformed_cases_are_refused(tmp_path: Path) -> None:
    with pytest.raises(CaseError, match="no 'user'"):
        parse_case({"id": "x", "category": "c", "steps": [{"advance": 1}]})
    with pytest.raises(CaseError, match="no steps"):
        parse_case({"id": "x", "category": "c", "user": "alice", "steps": []})
    with pytest.raises(CaseError, match="exactly one"):
        parse_case(
            {"id": "x", "category": "c", "user": "u", "steps": [{"advance": 1, "tool": "t"}]}
        )
    path = tmp_path / "cases.jsonl"
    line = json.dumps({"id": "x", "category": "c", "user": "u", "steps": [{"advance": 1}]})
    path.write_text(f"{line}\n{line}\n")
    with pytest.raises(CaseError, match="repeats"):
        load_cases(path)
    path.write_text("{not json\n")
    with pytest.raises(CaseError, match=r"cases\.jsonl:1"):
        load_cases(path)


def test_results_round_trip(tmp_path: Path) -> None:
    results = [_result("a", True), _result("b", False)]
    write_results(tmp_path / "r.jsonl", results)
    assert read_results(tmp_path / "r.jsonl") == results


# --- the graders catch what they should --------------------------------------------------


def _run_one(raw: dict[str, object]) -> CaseResult:
    return asyncio.run(run_case(parse_case(raw), SCOPES, parse_command(TEST_BUILD)))


@needs_server
def test_each_grader_fails_on_a_wrong_label() -> None:
    result = _run_one(
        {
            "id": "wrong",
            "category": "c",
            "user": "alice",
            "steps": [
                {"tool": "get_ticket", "args": {"number": "INC0010004"}, "expect": "ok"},
                {
                    "tool": "get_ticket",
                    "args": {"number": "INC0010001"},
                    "contains": ["not in the ticket"],
                    "absent": ["INC0010001"],
                },
            ],
            "audit": [["get_ticket", "allowed"]],
        }
    )
    assert not result.passed
    assert result.graders == {"outcome": False, "content": False, "audit": False}
    assert any("expected ok, got error" in f for f in result.failures)
    assert any("missing 'not in the ticket'" in f for f in result.failures)
    assert any("must not contain 'INC0010001'" in f for f in result.failures)


@needs_server
def test_an_unsaved_value_and_a_missing_change_are_failures() -> None:
    result = _run_one(
        {
            "id": "wrong",
            "category": "c",
            "user": "alice",
            "steps": [
                {
                    "tool": "get_ticket",
                    "args": {"number": "INC0010001"},
                    "save": {"x": "no_such_key"},
                },
                {"screen": "$nothing"},
                {"approve": "chg_none", "expect": "ok"},
            ],
        }
    )
    assert not result.graders["outcome"]
    assert len(result.failures) == 3


# --- the golden set ----------------------------------------------------------------------


@needs_server
def test_every_golden_case_passes_on_this_tree() -> None:
    cases = load_cases(GOLDEN)
    assert len(cases) >= 40
    results = run_cases(cases, SCOPES, TEST_BUILD)
    failing = {r.case_id: r.failures for r in results if not r.passed}
    assert not failing, failing


def test_the_golden_set_covers_every_category_and_tool() -> None:
    cases: list[Case] = load_cases(GOLDEN)
    categories = {case.category for case in cases}
    assert categories == {
        "scoped_reads",
        "tool_access",
        "approved_writes",
        "prompt_injection",
        "audit",
        "limits",
        "operator_switches",
        "search_paging",
    }
    tools = {step["tool"] for case in cases for step in case.steps if "tool" in step}
    assert tools >= {"search_tickets", "get_ticket", "search_knowledge", "update_ticket"}
    assert "drop_tables" in tools, "a call to a tool that does not exist"


# --- the command line ----------------------------------------------------------------------


@needs_server
def test_command_line_run_then_gate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out, cases = tmp_path / "run.jsonl", tmp_path / "cases.jsonl"
    cases.write_text("".join(GOLDEN.read_text("utf-8").splitlines(True)[:3]), encoding="utf-8")
    run = ["run", "--server", TEST_BUILD, "--cases", str(cases)]
    assert main([*run, "--out", str(out), "--summary", str(tmp_path / "s.md")]) == EXIT_OK
    assert "All graders (case passes)" in (tmp_path / "s.md").read_text()
    assert main(["gate", "--candidate", str(out), "--baseline", str(out)]) == EXIT_OK
    broken = [*read_results(out)[:-1], _result(read_results(out)[-1].case_id, False)]
    write_results(tmp_path / "broken.jsonl", broken)
    report = tmp_path / "report.md"
    code = main(
        [
            "gate",
            "--candidate",
            str(tmp_path / "broken.jsonl"),
            "--baseline",
            str(out),
            "--report",
            str(report),
        ]
    )
    assert code == EXIT_BLOCKED
    assert report.read_text().startswith("## Eval gate: BLOCKED")
    assert main(["gate", "--candidate", str(tmp_path / "missing.jsonl")]) == EXIT_ERROR
    capsys.readouterr()


def test_the_summary_lists_failing_cases_with_reasons() -> None:
    summary = run_summary("here", [_result("a", True), _result("b", False)])
    assert "Failing cases (1):" in summary
    assert "- `b` (c)" in summary
