"""Command line: ``python -m evals run`` and ``python -m evals gate``.

Exit codes: 0 ran or passed, 1 the gate blocked, 2 an error.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from evals.cases import CaseError, load_cases, read_results, write_results
from evals.gate import GateError, decide, load_policy
from evals.report import gate_report, run_summary

ROOT = Path(__file__).resolve().parent.parent
EXIT_OK, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _cmd_run(args: argparse.Namespace) -> int:
    # Imported here so that `gate` works without the system under test installed.
    from evals.runner import run_cases, system_under_test

    # The server logs every refused call; the cases expect many, and the summary says which.
    logging.getLogger("mcp").setLevel(logging.WARNING)
    cases = load_cases(Path(args.cases))
    results = run_cases(cases, Path(args.system_root) / "config/scopes.toml")
    write_results(Path(args.out), results)
    summary = run_summary(system_under_test(), results)
    if args.summary:
        _write(Path(args.summary), summary)
    print(summary, end="")
    return EXIT_OK


def _cmd_gate(args: argparse.Namespace) -> int:
    policy = load_policy(Path(args.policy))
    candidate = read_results(Path(args.candidate))
    baseline = read_results(Path(args.baseline)) if args.baseline else None
    decision = decide(candidate, baseline, policy)
    report = gate_report(decision)
    if args.report:
        _write(Path(args.report), report)
    print(report, end="")
    return EXIT_OK if decision.passed else EXIT_BLOCKED


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m evals", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="run the golden set against the server")
    run.add_argument("--cases", default=str(ROOT / "evals/golden.jsonl"))
    run.add_argument(
        "--system-root",
        default=str(ROOT),
        help="checkout whose config/scopes.toml the system under test uses",
    )
    run.add_argument("--out", required=True, help="where to write one result per case")
    run.add_argument("--summary", help="also write the summary here")
    run.set_defaults(handler=_cmd_run)
    gate = commands.add_parser("gate", help="apply the gate to a run")
    gate.add_argument("--candidate", required=True)
    gate.add_argument("--baseline", help="the base branch's run over the same cases")
    gate.add_argument("--policy", default=str(ROOT / "evals/policy.toml"))
    gate.add_argument("--report", help="also write the report here")
    gate.set_defaults(handler=_cmd_gate)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        code: int = args.handler(args)
    except (CaseError, GateError, OSError, ImportError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return code


if __name__ == "__main__":
    sys.exit(main())
