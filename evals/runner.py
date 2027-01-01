"""Run each case against the server through a real MCP client, and grade it.

Every case gets a fresh state file, a fresh copy of the synthetic tickets and a clock
that only moves when a step says so. Each user in a case gets their own server and
client, as they would in a real deployment, sharing one state file.

The server is run one of two ways. Given a command, it is run as separate programs
(``process.py``), whatever language it is in. Without one, the Python server is built
inside this process (``inprocess.py``).

Three code graders look at a case:

- ``outcome``: every call succeeded or was refused as labelled;
- ``content``: what came back did or did not contain the labelled text;
- ``audit``: the audit log holds exactly the labelled entries and its chain verifies.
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
from typing import Any, Protocol

from mcp import Client
from mcp.types import TextContent

from evals.audit import Entry, Head, first_problem
from evals.cases import GRADERS, Case, CaseError, CaseResult
from evals.process import ProcessSystem, cause, parse_command

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "internal/samples/tickets.json"
START_TIME = 1_000_000.0
_HINTS = ("read_only_hint", "destructive_hint", "idempotent_hint", "open_world_hint")
_SAVED = re.compile(r"\$(\w+)")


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

    def close(self) -> None:
        """Let go of the state, after the audit log has been read."""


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


def _system(
    server: list[str] | None, scopes: Path, fixtures: Path, folder: Path, stack: AsyncExitStack
) -> System:
    if server is None:
        from evals.inprocess import InProcess  # the Python server, needed for nothing else

        return InProcess(scopes, fixtures, folder, stack, START_TIME)
    # A server that reads the variable serves these tickets, whichever it was built with.
    settings = {"TICKET_MCP_TEST_TICKETS_FILE": str(fixtures.resolve())}
    return ProcessSystem(server, scopes, folder, stack, START_TIME, settings)


async def _check_it_starts(server: list[str], user: str, scopes: Path, fixtures: Path) -> None:
    """A server that does not start, or does not answer, would take minutes over every case
    only to fail them all."""
    with tempfile.TemporaryDirectory() as folder:
        stack = AsyncExitStack()
        system = _system(server, scopes, fixtures, Path(folder), stack)
        try:
            async with stack:
                await (await system.client(user)).list_tools()
        except Exception as exc:
            said = system.last_words()
            raise CaseError(f"the server does not start: {cause(exc)} {said}".rstrip()) from exc


async def run_case(
    case: Case, scopes: Path, fixtures: Path = FIXTURES, server: list[str] | None = None
) -> CaseResult:
    """Play one case from a clean start, with these scopes and sample tickets, and grade it.

    ``server`` is the command of a separate program to test.
    """
    with tempfile.TemporaryDirectory() as folder:
        stack = AsyncExitStack()
        run = _Run(_system(server, scopes, fixtures, Path(folder), stack))
        try:
            try:
                async with stack:
                    await _play(run, case)
            except Exception as exc:  # a crash is a failed case, not a failed run
                said = run.system.last_words()
                run.fail("outcome", f"the case stopped: {type(exc).__name__}: {exc} {said}".strip())
            _grade_audit(run, case)
        finally:
            run.system.close()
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

    ``server`` is the command of a server to run as a separate program.

    Raises:
        CaseError: if the command's program cannot be found or does not start.
    """
    command = None if server is None else parse_command(server)

    async def body() -> list[CaseResult]:
        if command is not None and cases:
            await _check_it_starts(command, cases[0].user, scopes, fixtures)
        return [await run_case(case, scopes, fixtures, command) for case in cases]

    return asyncio.run(body())
