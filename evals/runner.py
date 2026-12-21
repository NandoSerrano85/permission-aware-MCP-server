"""Run each case against the server through a real MCP client, and grade it.

Every case gets a fresh state file, a fresh copy of the synthetic tickets and a clock
that only moves when a step says so. Each user in a case gets their own server and
client, as they would in a real deployment, sharing one state file.

Three code graders look at a case:

- ``outcome``: every call succeeded or was refused as labelled;
- ``content``: what came back did or did not contain the labelled text;
- ``audit``: the audit log holds exactly the labelled entries and its chain verifies.

The system under test is whatever ``ticketmcp`` package Python imports. The gate script
points that at the base branch's source to get a baseline over the same cases.
"""

from __future__ import annotations

import asyncio
import json
import re
import tempfile
from collections import Counter
from collections.abc import Sequence
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp import Client
from mcp.types import TextContent

import ticketmcp
from evals.cases import GRADERS, Case, CaseResult
from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import load_policy
from ticketmcp.domain.audit import first_problem
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.operator import ApprovalError, approve, describe
from ticketmcp.server import build_server
from ticketmcp.service import TicketService

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "src/ticketmcp/samples/tickets.json"
START_TIME = 1_000_000.0
_HINTS = ("read_only_hint", "destructive_hint", "idempotent_hint", "open_world_hint")
_SAVED = re.compile(r"\$(\w+)")


def system_under_test() -> str:
    """Where the ``ticketmcp`` package being evaluated was imported from."""
    return str(Path(ticketmcp.__file__).resolve().parent)


class _Clock:
    def __init__(self) -> None:
        self.now = START_TIME

    def __call__(self) -> float:
        return self.now


@dataclass
class _Run:
    """Everything one case shares across its steps."""

    policy: ScopePolicy
    state: SqliteState
    backend: FakeBackend
    clock: _Clock
    stack: AsyncExitStack
    clients: dict[str, Client] = field(default_factory=dict)
    saved: dict[str, str] = field(default_factory=dict)
    failures: dict[str, list[str]] = field(default_factory=lambda: {g: [] for g in GRADERS})

    def fail(self, grader: str, message: str) -> None:
        self.failures[grader].append(message)

    async def client(self, user: str) -> Client:
        if user not in self.clients:
            service = TicketService(
                self.backend, self.policy, self.state, user, self.clock, session=f"eval-{user}"
            )
            client = Client(build_server(service))
            self.clients[user] = await self.stack.enter_async_context(client)
        return self.clients[user]

    def fill(self, value: Any) -> Any:
        """Replace ``$name`` with a value saved by an earlier step."""
        if isinstance(value, str):
            return _SAVED.sub(lambda m: self.saved.get(m.group(1), m.group(0)), value)
        if isinstance(value, list):
            return [self.fill(item) for item in value]
        if isinstance(value, dict):
            return {key: self.fill(item) for key, item in value.items()}
        return value

    def check_text(self, where: str, text: str, step: dict[str, Any]) -> None:
        for wanted in self.fill(step.get("contains", [])):
            if wanted not in text:
                self.fail("content", f"{where}: missing {wanted!r}")
        for unwanted in self.fill(step.get("absent", [])):
            if unwanted in text:
                self.fail("content", f"{where}: must not contain {unwanted!r}")


async def _tool_step(run: _Run, user: str, number: int, step: dict[str, Any]) -> None:
    tool = step["tool"]
    arguments = run.fill(step.get("args", {}))
    expect = step.get("expect", "ok")
    where = f"step {number} {tool}"
    client = await run.client(user)
    text = ""
    for attempt in range(int(step.get("repeat", 1))):
        try:
            result = await client.call_tool(tool, arguments)
        except Exception as exc:  # a crash is a failed case, not a failed run
            run.fail("outcome", f"{where}: raised {type(exc).__name__}: {exc}")
            return
        text = "".join(block.text for block in result.content if isinstance(block, TextContent))
        got = "error" if result.is_error else "ok"
        if got != expect:
            run.fail("outcome", f"{where} call {attempt + 1}: expected {expect}, got {got}")
            return
    run.check_text(where, text, step)
    for name, key in step.get("save", {}).items():
        try:
            run.saved[name] = str(json.loads(text)[key])
        except (ValueError, KeyError, TypeError):
            run.fail("outcome", f"{where}: no {key!r} in the result to save")


def _approve_step(run: _Run, number: int, step: dict[str, Any]) -> None:
    change_id = run.fill(step["approve"])
    expect = step.get("expect", "ok")
    where = f"step {number} approve"
    try:
        token = approve(run.state, change_id, "operator", run.policy.limits, run.clock)
    except ApprovalError as exc:
        if expect != "error":
            run.fail("outcome", f"{where}: expected ok, got error: {exc}")
        run.check_text(where, str(exc), step)
        return
    if expect != "ok":
        run.fail("outcome", f"{where}: expected error, got a token")
        return
    run.saved[step.get("save", "token")] = token


def _mode_step(run: _Run, number: int, step: dict[str, Any]) -> None:
    # Looked up when used, so a base revision without the switch fails this step
    # instead of failing to import.
    from ticketmcp import operator

    set_mode = getattr(operator, "set_mode", None)
    if set_mode is None:
        run.fail("outcome", f"step {number} mode: this server has no operating modes")
        return
    set_mode(run.state, step["mode"], "operator", run.clock)


def _screen_step(run: _Run, number: int, step: dict[str, Any]) -> None:
    where = f"step {number} operator screen"
    pending = run.state.get_pending(run.fill(step["screen"]))
    if pending is None:
        run.fail("outcome", f"{where}: no pending change to show")
        return
    run.check_text(where, describe(pending), step)


async def _list_tools_step(run: _Run, user: str, number: int, step: dict[str, Any]) -> None:
    where = f"step {number} list_tools"
    tools = (await (await run.client(user)).list_tools()).tools
    names = sorted(tool.name for tool in tools)
    if "tools" in step and names != sorted(step["tools"]):
        run.fail("content", f"{where}: offered {names}, expected {sorted(step['tools'])}")
    if step.get("titles"):
        for tool in tools:
            if not tool.title:
                run.fail("content", f"{where}: {tool.name} has no title")
    by_name = {tool.name: tool for tool in tools}
    for name, wanted in step.get("hints", {}).items():
        notes = by_name[name].annotations if name in by_name else None
        got = [getattr(notes, hint, None) for hint in _HINTS]
        if got != wanted:
            run.fail("content", f"{where}: {name} hints {got}, expected {wanted}")
    if "max_chars" in step:
        dumped = [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in tools]
        size = len(json.dumps(dumped, separators=(",", ":")))
        if size > step["max_chars"]:
            run.fail("content", f"{where}: {size} characters, over {step['max_chars']}")


def _grade_audit(run: _Run, case: Case) -> None:
    try:
        entries, head = run.state.audit_snapshot()
        broken = first_problem(entries, head)
    except Exception as exc:  # a crash is a failed case, not a failed run
        run.fail("audit", f"could not read the audit log: {type(exc).__name__}: {exc}")
        return
    if broken is not None:
        run.fail("audit", f"audit chain broken at entry {broken}")
    got = [(entry.tool, entry.outcome) for entry in entries]
    if case.audit is not None and got != list(case.audit):
        run.fail("audit", f"audit log {got}, expected {list(case.audit)}")
    if case.audit_counts is not None:
        counts = dict(Counter(outcome for _, outcome in got))
        if counts != case.audit_counts:
            run.fail("audit", f"audit outcomes {counts}, expected {case.audit_counts}")


async def run_case(case: Case, policy: ScopePolicy, fixtures: Path = FIXTURES) -> CaseResult:
    """Play one case from a clean start and grade it."""
    with tempfile.TemporaryDirectory() as folder:
        state = SqliteState(Path(folder) / "state.sqlite")
        try:
            async with AsyncExitStack() as stack:
                run = _Run(policy, state, FakeBackend.from_file(fixtures), _Clock(), stack)
                for number, step in enumerate(case.steps, 1):
                    user = step.get("user", case.user)
                    if "tool" in step:
                        await _tool_step(run, user, number, step)
                    elif "approve" in step:
                        _approve_step(run, number, step)
                    elif "screen" in step:
                        _screen_step(run, number, step)
                    elif "mode" in step:
                        _mode_step(run, number, step)
                    elif "advance" in step:
                        run.clock.now += float(step["advance"])
                    else:
                        await _list_tools_step(run, user, number, step)
            _grade_audit(run, case)
        finally:
            state.close()
    graders = {grader: not run.failures[grader] for grader in GRADERS}
    return CaseResult(
        case_id=case.case_id,
        category=case.category,
        passed=all(graders.values()),
        graders=graders,
        failures=tuple(f"{g}: {m}" for g in GRADERS for m in run.failures[g]),
    )


def run_cases(cases: Sequence[Case], scopes: Path, fixtures: Path = FIXTURES) -> list[CaseResult]:
    """Run every case in order with the scope policy at ``scopes``."""
    policy = load_policy(scopes)

    async def body() -> list[CaseResult]:
        return [await run_case(case, policy, fixtures) for case in cases]

    return asyncio.run(body())
