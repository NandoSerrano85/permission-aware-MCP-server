"""The system under test as a separate program, so that it may be in any language.

The server is run over stdio, one process per user, all sharing one state file, and the
operator steps are its own commands. It is given a command, such as
``python -m evals.testserver``, that must offer:

- ``serve``: the MCP server on stdio, over the sample tickets;
- ``approve <change id> [--yes]`` and ``mode <mode>``: the operator commands;
- what ``testserver.py`` adds to a release build: a clock read from
  ``TICKET_MCP_TEST_CLOCK_FILE``, a start for a user the scope file does not list, and for
  the benchmark and the agent eval the sample ticketing system's variables, given below;
- the SQLite state layout and schema version that ``audit.py`` knows: the runner reads the
  audit log from the file, read only, and checks the chain itself.

Of the sample ticketing system a test build reads three variables, each optional. Only the
Go one does, so the benchmark and the agent eval can measure that server alone:

- ``TICKET_MCP_TEST_TICKETS_FILE``: its tickets and articles, in the form of
  ``samples/tickets.json``;
- ``TICKET_MCP_TEST_BACKEND_DELAY_MS``: how long each request to it takes;
- ``TICKET_MCP_TEST_BACKEND_LOG``: a file, made when the server starts, that gets one line
  of JSON for each request, before it is answered: ``{"call": "update_ticket",
  "waited_ms": 0.0, "number": ..., "work_note": ..., "state": ...}``. The last three are
  there for an update alone, and say what it asked.

It gets a clean environment: nothing of the caller's ``TICKET_MCP_*``, ticketing or
Slack settings reaches it, so a run can never touch a real system.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
from collections.abc import Mapping
from contextlib import AsyncExitStack, closing
from pathlib import Path
from typing import Any

from mcp import Client, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client

from evals.audit import SCHEMA_VERSION, Entry, Head
from evals.cases import CaseError

ROOT = Path(__file__).resolve().parent.parent
OPERATOR = "operator"
SECONDS = 60
# The line `approve` prints the token on, indented, after saying how long it lasts.
_TOKEN = re.compile(r"One-time token, valid \d+ minutes:\s+(\S+)")


def parse_command(command: str) -> list[str]:
    """Split a server command, and find its program from where the run was started.

    Raises:
        CaseError: if there is no such program, rather than failing every case.
    """
    words = shlex.split(command)
    if not words:
        raise CaseError("the server command is empty")
    program = shutil.which(words[0])
    if program is None:
        raise CaseError(f"cannot find the server program {words[0]!r}")
    # abspath, not resolve: following a virtualenv's python link would leave the venv.
    return [os.path.abspath(program), *words[1:]]


def cause(exc: BaseException) -> str:
    """What went wrong: the client wraps it in groups, one for each thing it was running."""
    while isinstance(exc, BaseExceptionGroup):
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}".removesuffix(": ")


class ProcessSystem:
    """One case's server processes, clock file and state file, all in ``folder``."""

    def __init__(
        self,
        command: list[str],
        scopes: Path,
        folder: Path,
        stack: AsyncExitStack,
        start_time: float,
        settings: Mapping[str, str] | None = None,
    ) -> None:
        """``settings`` are environment variables beyond the usual ones, for a test."""
        self._command = command
        self._folder = folder
        self._stack = stack
        self._state = folder / "state.sqlite"
        self._clock = folder / "clock"
        self._backend_log = folder / "backend.jsonl"
        self._started = 0
        self._now = start_time
        self._write_clock()
        # Absolute, because the server is started in another folder.
        inherited = os.environ.get("PYTHONPATH", "").split(os.pathsep)
        path = os.pathsep.join([*(os.path.abspath(p) for p in inherited if p), str(ROOT)])
        self._env = {
            "PYTHONPATH": path,  # only the Python test server reads it
            "TICKET_MCP_SCOPES": str(scopes.resolve()),
            "TICKET_MCP_STATE": str(self._state),
            "TICKET_MCP_BACKEND": "fake",
            "TICKET_MCP_TEST_CLOCK_FILE": str(self._clock),
            "TICKET_MCP_TEST_BACKEND_LOG": str(self._backend_log),
            **(settings or {}),
        }

    def _write_clock(self) -> None:
        new = self._clock.with_suffix(".new")
        new.write_text(repr(self._now), encoding="ascii")
        new.replace(self._clock)

    def advance(self, seconds: float) -> None:
        self._now += seconds
        self._write_clock()

    async def client(self, user: str) -> Client:
        parameters = StdioServerParameters(
            command=self._command[0],
            args=[*self._command[1:], "serve"],
            env={**self._env, "TICKET_MCP_USER": user},
            cwd=str(self._folder),
        )
        log = self._log(user).open("w", encoding="utf-8")
        self._stack.callback(log.close)
        client = Client(stdio_client(parameters, errlog=log), read_timeout_seconds=SECONDS)
        return await self._stack.enter_async_context(client)

    def _log(self, user: str) -> Path:
        self._started += 1
        return self._folder / f"server-{user}-{self._started}.log"

    def backend_calls(self) -> list[dict[str, Any]]:
        """Every request the servers have made to the ticketing system, in order.

        Raises:
            CaseError: if the server keeps no record of them. Its writes cannot be graded,
                which must not look like a server that wrote nothing.
        """
        try:
            lines = self._backend_log.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            raise CaseError(
                "the server does not write down its requests to the ticketing system in "
                "TICKET_MCP_TEST_BACKEND_LOG, so it cannot be measured: see evals/process.py"
            ) from None
        return [json.loads(line) for line in lines]

    def last_words(self) -> str:
        """The end of what the servers wrote to stderr, for a case that crashed."""
        lines: list[str] = []
        for log in sorted(self._folder.glob("server-*.log")):
            lines += log.read_text(encoding="utf-8", errors="replace").strip().splitlines()[-3:]
        return " | ".join(line.strip() for line in lines)

    def close(self) -> None:
        """Nothing is held open: each use of the state file closes it."""

    def _operate(self, *arguments: str, answer: str = "") -> subprocess.CompletedProcess[str]:
        # The server names the operator after the account it runs as; getpass reads these.
        env = {**get_default_environment(), **self._env, "LOGNAME": OPERATOR, "USER": OPERATOR}
        return subprocess.run(  # noqa: S603 - the command the person running the eval gave
            [*self._command, *arguments],
            env=env,
            cwd=self._folder,
            input=answer,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=SECONDS,
            check=False,
        )

    def approve(self, change_id: str) -> tuple[bool, str]:
        """Whether a token was issued, and it, or what was said instead."""
        done = self._operate("approve", change_id, "--yes")
        found = _TOKEN.search(done.stdout)
        if done.returncode == 0 and found:
            return True, found.group(1)
        return False, (done.stderr.strip() or done.stdout.strip()).removeprefix("error: ")

    def set_mode(self, mode: str) -> str | None:
        """Switch the operating mode. Returns why that failed, if it did."""
        done = self._operate("mode", mode)
        return None if done.returncode == 0 else done.stderr.strip() or f"exit {done.returncode}"

    def screen(self, change_id: str) -> str | None:
        """What an operator is shown before deciding, without deciding."""
        done = self._operate("approve", change_id, answer="no\n")
        return done.stdout if done.returncode == 0 else None

    def audit(self) -> tuple[list[Entry], Head | None]:
        """The log and its head exactly as the server left them.

        Read only, and not with the server's own state store: opening that creates what
        is missing and upgrades an old file, which would repair a log before checking it.

        Raises:
            ValueError: if the file is not at the schema version this reads.
        """
        uri = f"{self._state.as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != SCHEMA_VERSION:
                raise ValueError(f"state schema is version {version}, not {SCHEMA_VERSION}")
            entries = db.execute(
                "SELECT seq, at, session, user, tool, args_hash, outcome, detail, "
                "prev_hash, entry_hash FROM audit ORDER BY seq"
            ).fetchall()
            head = db.execute("SELECT seq, entry_hash FROM audit_head").fetchone()
        return [Entry(*row) for row in entries], None if head is None else Head(*head)
