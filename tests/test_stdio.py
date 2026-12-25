"""The stdio server, sent raw lines a well-behaved client would not send.

``test_go_protocol.py`` sends the like to the Go server and compares. These also run where
Go is not installed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.models import AuditEntry

VERSION = "io.modelcontextprotocol/protocolVersion"
ENVELOPE = {VERSION: "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
READ = {"name": "get_ticket", "arguments": {"number": "INC0010001"}}
REFUSED = "refused before reaching a tool: "


def request(ident: Any, method: str, params: Any = None) -> str:
    message = {"jsonrpc": "2.0", "id": ident, "method": method}
    return json.dumps(message if params is None else {**message, "params": params})


HANDSHAKE = request(
    "open",
    "initialize",
    {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
)


def serve(
    root: Path, folder: Path, *lines: str, answers: int | None = None
) -> tuple[list[Any], list[AuditEntry]]:
    """What the server answers to these lines, and what it leaves in the audit log.
    ``answers`` is how many to wait for, one for each line unless given: the SDK drops
    what it has not answered when its input ends."""
    state = folder / "state.sqlite"
    process = subprocess.Popen(
        [sys.executable, "-m", "ticketmcp", "serve"],
        env={**os.environ, "TICKET_MCP_USER": "alice", "TICKET_MCP_STATE": str(state)},
        cwd=root,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    too_long = threading.Timer(60, process.kill)
    too_long.start()
    try:
        assert process.stdin is not None
        assert process.stdout is not None
        process.stdin.write("".join(f"{line}\n" for line in lines).encode())
        process.stdin.flush()
        wanted = len(lines) if answers is None else answers
        got = [process.stdout.readline() for _ in range(wanted)]
        rest, _ = process.communicate()
    finally:
        too_long.cancel()
        process.kill()
    assert process.returncode == 0
    with SqliteState(state) as opened:
        replies = [json.loads(line) for line in [*got, *rest.splitlines()]]
        return replies, opened.audit_entries()


def test_a_call_cannot_hide_behind_carriage_returns_in_another_message(
    root: Path, tmp_path: Path
) -> None:
    hidden = request("hidden", "tools/call", READ)
    line = f'{{"jsonrpc":"2.0","id":"seen","method":"ping","params":{{"x":[\r{hidden}\r]}}}}'
    replies, entries = serve(root, tmp_path, f"{HANDSHAKE}\r", line, f"{line}\r{hidden}", answers=2)
    assert [reply["id"] for reply in replies] == ["open", "seen"]
    assert entries == []


@pytest.mark.parametrize(
    ("opening", "sent", "tool", "said"),
    [
        (HANDSHAKE, {"name": "get_ticket", "arguments": ["SECRET"]}, "get_ticket", "parameters"),
        (HANDSHAKE, {"name": "get_ticket", "arguments": "SECRET"}, "get_ticket", "parameters"),
        (HANDSHAKE, {"arguments": {"number": "SECRET"}}, "(no name)", "parameters"),
        (HANDSHAKE, {"name": ["SECRET"]}, "(no name)", "parameters"),
        (HANDSHAKE, {**READ, "requestState": "SECRET"}, "get_ticket", "requestState"),
        (HANDSHAKE, {**READ, "task": "SECRET"}, "get_ticket", "parameters"),
        (HANDSHAKE, {**READ, "_meta": "SECRET"}, "get_ticket", "parameters"),
        (HANDSHAKE, {**READ, "_meta": ENVELOPE}, "get_ticket", "handshake protocol era"),
        (HANDSHAKE, ["SECRET"], "(no name)", "Invalid request"),
        (HANDSHAKE, {"name": "get_ticket", "arguments": {"x": "\ud800"}}, "get_ticket", "Parse"),
        (HANDSHAKE, {"name": "\ud800", "arguments": {}}, "(no name)", "Parse"),
        (request("open", "ping"), READ, "get_ticket", "before initialization"),
        (request("open", "tools/list", {"_meta": ENVELOPE}), READ, "get_ticket", "_meta"),
        (
            request("open", "tools/list", {"_meta": ENVELOPE}),
            {**READ, "_meta": {**ENVELOPE, VERSION: "SECRET"}},
            "get_ticket",
            "Unsupported protocol version",
        ),
    ],
)
def test_a_call_refused_for_its_shape_is_logged_once(
    root: Path, tmp_path: Path, opening: str, sent: Any, tool: str, said: str
) -> None:
    replies, entries = serve(root, tmp_path, opening, request("bad", "tools/call", sent))
    (reply,) = [reply for reply in replies if reply["id"] == "bad"]
    assert said in reply["error"]["message"]
    (entry,) = entries
    assert (entry.user, entry.tool, entry.outcome) == ("alice", tool, "denied")
    assert entry.detail == REFUSED + reply["error"]["message"]
    assert "SECRET" not in entry.detail


def test_a_call_nested_too_deeply_is_logged(root: Path, tmp_path: Path) -> None:
    deep = "[" * 300 + "]" * 300
    line = request("deep", "tools/call", {"name": "get_ticket", "arguments": {"x": 0}})
    _, (entry,) = serve(root, tmp_path, HANDSHAKE, line.replace("0}", deep + "}", 1))
    assert (entry.tool, entry.detail) == ("get_ticket", f"{REFUSED}Parse error")


def test_a_refused_call_is_logged_with_the_hash_of_its_arguments_but_the_token(
    root: Path, tmp_path: Path
) -> None:
    arguments = {"mode": "commit", "approval_token": "secret"}
    sent = {"name": "update_ticket", "arguments": arguments, "requestState": "x"}
    _, (entry,) = serve(root, tmp_path, HANDSHAKE, request(1, "tools/call", sent))
    assert entry.args_hash == hash_arguments({"mode": "commit"})


def test_a_client_may_end_its_lines_as_windows_does(root: Path, tmp_path: Path) -> None:
    lines = [HANDSHAKE, request("read", "tools/call", READ), request("bad", "tools/call", {})]
    replies, entries = serve(root, tmp_path, *(f"{line}\r" for line in lines))
    assert sorted(reply["id"] for reply in replies) == ["bad", "open", "read"]
    assert sorted(entry.outcome for entry in entries) == ["allowed", "denied"]


def test_a_call_with_no_id_to_answer_is_not_logged(root: Path, tmp_path: Path) -> None:
    call = {"jsonrpc": "2.0", "method": "tools/call", "params": READ}
    lines = [json.dumps(call), json.dumps({**call, "id": 1.5}), json.dumps({**call, "id": None})]
    replies, entries = serve(root, tmp_path, HANDSHAKE, *lines, answers=3)
    assert [reply["id"] for reply in replies] == ["open", None, None]
    assert entries == []


def test_calls_refused_for_their_shape_count_against_the_rate_limit(
    root: Path, tmp_path: Path
) -> None:
    # The clock is real, so this may straddle two windows, but cannot fit in them.
    limit = 60
    bad = [request(n, "tools/call", {"name": n}) for n in range(2 * limit + 1)]
    replies, entries = serve(root, tmp_path, HANDSHAKE, *bad)
    assert {r["error"]["code"] for r in replies if r["id"] != "open"} == {-32602}
    assert len(entries) == len(bad)
    over = [entry for entry in entries if entry.detail == "rate limit exceeded"]
    assert 0 < len(over) <= limit + 1


def test_standard_input_is_taken_over_and_given_back_however_it_ends() -> None:
    program = """
import os
from contextlib import suppress
from ticketmcp.stdio import take_over_stdin
wire = os.fstat(0).st_ino
with take_over_stdin() as lines:
    assert os.read(0, 1) == b"", "anything else reads nothing"
    assert list(lines) == ["a\\rb\\r\\n", "\\ufffd"]
assert os.fstat(0).st_ino == wire
for stop in (RuntimeError, KeyboardInterrupt):
    with suppress(stop), take_over_stdin():
        assert os.fstat(0).st_ino != wire
        raise stop
    assert os.fstat(0).st_ino == wire
"""
    subprocess.run([sys.executable, "-c", program], input=b"a\rb\r\n\xff", timeout=60, check=True)
