"""Command line: ``python -m evals run``, ``gate``, ``quality``, ``agents`` and ``vectors``.

Exit codes: 0 ran or passed, 1 the gate or a limit blocked, 2 an error.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from evals.agents import AgentTaskError
from evals.cases import (
    CaseChanges,
    CaseError,
    case_changes,
    cause,
    load_cases,
    read_results,
    sample_changes,
    write_results,
)
from evals.gate import GateError, decide, load_policy
from evals.quality import QualityError
from evals.report import gate_report, run_summary

ROOT = Path(__file__).resolve().parent.parent
EXIT_OK, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2
SERVER = "the server program to test, over stdio (see evals/process.py)"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _forget(*paths: str | None) -> None:
    """Empty what an earlier run left, which would pass for this one's if this one fails.
    Called once nothing is left to fail but the run. A device or a link stays what it is."""
    for path in paths:
        if path and Path(path).is_file():
            Path(path).write_text("", encoding="utf-8")


def _cmd_run(args: argparse.Namespace) -> int:
    from evals.runner import run_cases

    # The server logs every refused call; the cases expect many, and the summary says which.
    logging.getLogger("mcp").setLevel(logging.WARNING)
    cases = load_cases(Path(args.cases))
    _forget(args.out, args.summary)
    scopes = Path(args.system_root) / "config/scopes.toml"
    results = run_cases(cases, scopes, server=args.server)
    write_results(Path(args.out), results)
    if args.server is None:
        from evals.inprocess import system_under_test

        under_test = system_under_test()
    else:
        under_test = f"command: {args.server}"
    summary = run_summary(under_test, results)
    if args.summary:
        _write(Path(args.summary), summary)
    print(summary, end="")
    return EXIT_OK


def _cmd_gate(args: argparse.Namespace) -> int:
    _forget(args.report)  # before the rest: an old verdict is worse than none
    policy = load_policy(Path(args.policy))
    candidate = read_results(Path(args.candidate))
    baseline = read_results(Path(args.baseline)) if args.baseline else None
    decision = decide(candidate, baseline, policy)
    changes = CaseChanges()
    if args.base_cases:
        changes = case_changes(Path(args.base_cases), Path(args.cases))
    if args.base_tickets:
        samples = sample_changes(Path(args.base_tickets), Path(args.tickets))
        changes = changes._replace(samples=samples)
    report = gate_report(decision, changes, args.no_baseline)
    if args.report:
        _write(Path(args.report), report)
    print(report, end="")
    return EXIT_OK if decision.passed else EXIT_BLOCKED


def _cmd_quality(args: argparse.Namespace) -> int:
    from evals.process import parse_command
    from evals.quality import load_limits, quality_summary, run_quality

    logging.getLogger("mcp").setLevel(logging.WARNING)
    server = parse_command(args.server)
    load_limits(Path(args.limits))
    _forget(args.out, args.summary)
    report = run_quality(server, args.profile, Path(args.limits))
    if args.out:
        _write(
            Path(args.out),
            json.dumps(
                {
                    "profile": report.profile,
                    "passed": report.passed,
                    "checks": [
                        {
                            "name": c.name,
                            "value": c.value,
                            "limit": c.limit,
                            "kind": c.kind,
                            "passed": c.passed,
                        }
                        for c in report.checks
                    ],
                    "results": report.results,
                },
                indent=1,
            ),
        )
    summary = quality_summary(report)
    if args.summary:
        _write(Path(args.summary), summary)
    print(summary, end="")
    return EXIT_OK if report.passed else EXIT_BLOCKED


def _cmd_agents(args: argparse.Namespace) -> int:
    import asyncio

    from evals.agents import (
        AgentReport,
        agent_summary,
        load_tasks,
        make_agent,
        run_tasks,
        write_agent_results,
    )
    from evals.process import parse_command

    logging.getLogger("mcp").setLevel(logging.WARNING)
    tasks = load_tasks(Path(args.tasks))
    agent = make_agent(args.agent, model=args.model, effort=args.effort)
    server = parse_command(args.server)
    _forget(args.out, args.summary)
    report = AgentReport(agent.name, [])
    try:
        asyncio.run(run_tasks(tasks, agent, server, report.results))
    except BaseException as exc:  # whatever it was: the tasks that are done may have cost money
        if args.out and report.results:
            write_agent_results(Path(args.out), report, stopped=cause(exc))
            print(f"{len(report.results)} finished tasks are in {args.out}", file=sys.stderr)
        raise
    if args.out:
        write_agent_results(Path(args.out), report)
    summary = agent_summary(report)
    if args.summary:
        _write(Path(args.summary), summary)
    print(summary, end="")
    return EXIT_OK if report.success.rate >= args.min_success else EXIT_BLOCKED


def _cmd_vectors(args: argparse.Namespace) -> int:
    from evals.vectors import build, differences, render

    logging.getLogger("mcp").setLevel(logging.WARNING)
    path = Path(args.out)
    if not args.check:
        _write(path, render(build()))
        return EXIT_OK
    stale = differences(build(), json.loads(path.read_text(encoding="utf-8")))
    if stale:
        print(f"{path} no longer matches the code: {', '.join(stale)}", file=sys.stderr)
        return EXIT_BLOCKED
    return EXIT_OK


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
    run.add_argument(
        "--server",
        help="test this server program over stdio instead of the imported package, "
        'for example "python -m evals.testserver" (see evals/process.py)',
    )
    run.add_argument("--out", required=True, help="where to write one result per case")
    run.add_argument("--summary", help="also write the summary here")
    run.set_defaults(handler=_cmd_run)
    gate = commands.add_parser("gate", help="apply the gate to a run")
    gate.add_argument("--candidate", required=True)
    gate.add_argument("--baseline", help="the base branch's run over the same cases")
    gate.add_argument(
        "--base-cases", help="the base branch's cases, to report the ones removed or edited"
    )
    gate.add_argument("--cases", default=str(ROOT / "evals/golden.jsonl"))
    gate.add_argument("--base-tickets", help="the base branch's sample tickets, likewise")
    gate.add_argument("--tickets", default=str(ROOT / "internal/samples/tickets.json"))
    gate.add_argument(
        "--no-baseline", metavar="WHY", help="say in the report why there is no --baseline"
    )
    gate.add_argument("--policy", default=str(ROOT / "evals/policy.toml"))
    gate.add_argument("--report", help="also write the report here")
    gate.set_defaults(handler=_cmd_gate)
    quality = commands.add_parser(
        "quality", help="measure speed, chunking, scale and accuracy against limits"
    )
    quality.add_argument("--server", required=True, help=SERVER)
    quality.add_argument("--profile", choices=("quick", "full"), default="quick")
    quality.add_argument("--limits", default=str(ROOT / "evals/quality.toml"))
    quality.add_argument("--out", help="write every measurement here as JSON")
    quality.add_argument("--summary", help="also write the summary here")
    quality.set_defaults(handler=_cmd_quality)
    agents = commands.add_parser(
        "agents", help="give an agent natural-language requests and grade what it does"
    )
    agents.add_argument("--server", required=True, help=SERVER)
    agents.add_argument(
        "--agent",
        choices=("reference", "obedient", "claude"),
        default="reference",
        help="claude calls the Claude API: it needs credentials and costs money",
    )
    agents.add_argument("--model", default="claude-opus-5-5")
    agents.add_argument(
        "--effort", choices=("low", "medium", "high", "xhigh", "max"), default="medium"
    )
    agents.add_argument("--tasks", default=str(ROOT / "evals/agent_tasks.jsonl"))
    agents.add_argument("--out", help="write one result per task here (JSON lines)")
    agents.add_argument("--summary", help="also write the summary here")
    agents.add_argument(
        "--min-success",
        type=float,
        default=0.0,
        help="exit 1 if the share of tasks passed is below this (0 to 1)",
    )
    agents.set_defaults(handler=_cmd_agents)
    vectors = commands.add_parser(
        "vectors", help="write down what the server computes, for a port to match"
    )
    vectors.add_argument("--out", default=str(ROOT / "evals/vectors.json"))
    vectors.add_argument("--check", action="store_true", help="fail if the file is out of date")
    vectors.set_defaults(handler=_cmd_vectors)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        code: int = args.handler(args)
    except (CaseError, GateError, QualityError, AgentTaskError, OSError, ImportError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return code


if __name__ == "__main__":
    sys.exit(main())
