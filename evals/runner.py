"""Run each case against the server through a real MCP client, and grade it.

Every case gets a fresh state file, a fresh copy of the synthetic tickets and a clock
that only moves when a step says so. Each user in a case gets their own server and
client, as they would in a real deployment, sharing one state file.

The server is run one of two ways. By default it is built inside this process from the
``ticketmcp`` package Python imports. Given a command, it is run as separate programs
(``process.py``), which is how a server in another language is tested.

Three code graders look at a case:

- ``outcome``: every call succeeded or was refused as labelled;
- ``content``: what came back did or did not contain the labelled text;
- ``audit``: the audit log holds exactly the labelled entries and its chain verifies.

The gate script points the import at the base branch's source to get a baseline over
the same cases.
"""

from __future__ import annotations

import asyncio
import json
import re
import tempfile
from collections import Counter
from collections.abc import Sequence
from contextlib import AsyncExitStack
from dataclasses import astuple, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from mcp import Client
from mcp.types import TextContent

import ticketmcp
from evals.audit import Entry, Head, first_problem
from evals.cases import GRADERS, Case, CaseResult
from evals.process import ProcessSystem, parse_command
from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import load_policy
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


class System(Protocol):
    """One case's server, as the steps use it."""

    async def client(self, user: str) -> Client:
        """A new MCP client of ``user``'s own server."""

    def approve(self, change_id: str) -> tuple[bool, str]:
        """Approve as an operator: (True, the token) or (False, why not)."""

    def set_mode(self, mode: str) -> str | None:
        """Switch the operating mode; returns why that failed, if it did."""

    def screen(self, change_id: str) -> str | None:
        """What the operator is shown, or None if there is nothing to show."""

    def advance(self, seconds: float) -> None:
        """Move the clock forward."""

    def audit(self) -> tuple[list[Entry], Head | None]:
        """The audit log and its head, after the servers have stopped."""

    def last_words(self) -> str:
        """What a crashed server said, if that can be known."""


class _InProcess:
    """The imported ``ticketmcp`` package, one service per user over shared fakes."""

    def __init__(
        self, policy: ScopePolicy, fixtures: Path, folder: Path, stack: AsyncExitStack
    ) -> None:
        self._policy = policy
        self._state = SqliteState(folder / "state.sqlite")
        self._backend = FakeBackend.from_file(fixtures)
        self._clock = _Clock()
        self._stack = stack

    async def client(self, user: str) -> Client:
        service = TicketService(
            self._backend,
            self._policy,
            self._state,
            user,
            self._clock,
            session=f"eval-{user}",
        )
        return await self._stack.enter_async_context(Client(build_server(service)))

    def approve(self, change_id: str) -> tuple[bool, str]:
        try:
            token = approve(self._state, change_id, "operator", self._policy.limits, self._clock)
        except ApprovalError as exc:
            return False, str(exc)
        return True, token

    def set_mode(self, mode: str) -> str | None:
        # Looked up when used, so a base revision without the switch fails this step
        # instead of failing to import.
        from ticketmcp import operator

        switch = getattr(operator, "set_mode", None)
        if switch is None:
            return "this server has no operating modes"
        switch(self._state, mode, "operator", self._clock)
        return None

    def screen(self, change_id: str) -> str | None:
        pending = self._state.get_pending(change_id)
        return None if pending is None else describe(pending)

    def advance(self, seconds: float) -> None:
        self._clock.now += seconds

    def audit(self) -> tuple[list[Entry], Head | None]:
        entries, head = self._state.audit_snapshot()
        return [Entry(*astuple(e)) for e in entries], None if head is None else Head(*astuple(head))

    def last_words(self) -> str:
        return ""

    def close(self) -> None:
        self._state.close()


@dataclass
class _Run:
    """Everything one case shares across its steps."""

    system: System
    clients: dict[str, Client] = field(default_factory=dict)
    saved: dict[str, str] = field(default_factory=dict)
    failures: dict[str, list[str]] = field(default_factory=lambda: {g: [] for g in GRADERS})

    def fail(self, grader: str, message: str) -> None:
        self.failures[grader].append(message)

    async def client(self, user: str) -> Client:
        if user not in self.clients:
            self.clients[user] = await self.system.client(user)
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
    try:
        client = await run.client(user)
    except Exception as exc:  # a server that will not start fails its cases
        said = run.system.last_words()
        run.fail("outcome", f"{where}: no server: {type(exc).__name__}: {exc} {said}".strip())
        return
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
    approved, said = run.system.approve(change_id)
    if not approved:
        if expect != "error":
            run.fail("outcome", f"{where}: expected ok, got error: {said}")
        run.check_text(where, said, step)
        return
    if expect != "ok":
        run.fail("outcome", f"{where}: expected error, got a token")
        return
    run.saved[step.get("save", "token")] = said


def _mode_step(run: _Run, number: int, step: dict[str, Any]) -> None:
    failed = run.system.set_mode(step["mode"])
    if failed is not None:
        run.fail("outcome", f"step {number} mode: {failed}")


def _screen_step(run: _Run, number: int, step: dict[str, Any]) -> None:
    where = f"step {number} operator screen"
    shown = run.system.screen(run.fill(step["screen"]))
    if shown is None:
        run.fail("outcome", f"{where}: no pending change to show")
        return
    run.check_text(where, shown, step)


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
        entries, head = run.system.audit()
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


async def _play(run: _Run, case: Case) -> None:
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
            run.system.advance(float(step["advance"]))
        else:
            await _list_tools_step(run, user, number, step)


async def run_case(
    case: Case,
    policy: ScopePolicy,
    fixtures: Path = FIXTURES,
    server: tuple[list[str], Path] | None = None,
) -> CaseResult:
    """Play one case from a clean start and grade it.

    ``server`` is a command and the scope file to give it, to test a separate program.
    """
    with tempfile.TemporaryDirectory() as folder:
        stack = AsyncExitStack()
        inside: _InProcess | None = None
        if server is None:
            inside = _InProcess(policy, fixtures, Path(folder), stack)
            run = _Run(inside)
        else:
            run = _Run(ProcessSystem(server[0], server[1], Path(folder), stack, START_TIME))
        try:
            try:
                async with stack:
                    await _play(run, case)
            except Exception as exc:  # a crash is a failed case, not a failed run
                said = run.system.last_words()
                run.fail("outcome", f"the case stopped: {type(exc).__name__}: {exc} {said}".strip())
            _grade_audit(run, case)
        finally:
            if inside is not None:
                inside.close()
    graders = {grader: not run.failures[grader] for grader in GRADERS}
    return CaseResult(
        case_id=case.case_id,
        category=case.category,
        passed=all(graders.values()),
        graders=graders,
        failures=tuple(f"{g}: {m}" for g in GRADERS for m in run.failures[g]),
    )


def run_cases(
    cases: Sequence[Case], scopes: Path, fixtures: Path = FIXTURES, server: str | None = None
) -> list[CaseResult]:
    """Run every case in order with the scope policy at ``scopes``.

    ``server`` is the command of a server to run as a separate program; it serves its
    own sample tickets, so ``fixtures`` then applies to nothing.

    Raises:
        CaseError: if the command's program cannot be found.
    """
    policy = load_policy(scopes)
    command = None if server is None else (parse_command(server), scopes)

    async def body() -> list[CaseResult]:
        return [await run_case(case, policy, fixtures, command) for case in cases]

    return asyncio.run(body())
