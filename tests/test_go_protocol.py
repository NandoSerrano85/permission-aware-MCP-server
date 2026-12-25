"""The Go server and the Python server, sent the same raw lines over stdio.

Each session below goes to both, and every reply must be the same JSON: results, error
codes, messages and data. The audit log each leaves must match too, argument hashes
included. Runs when ``TICKET_MCP_TEST_GO_SERVER`` names the Go test build;
``make go-check`` builds it and runs this.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import re
import sqlite3
import subprocess
import sys
import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT

from evals.process import parse_command

GO = os.environ.get("TICKET_MCP_TEST_GO_SERVER", "")
pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

WAIT_SECONDS = 30
INITIALIZE = {
    "protocolVersion": "2025-11-25",
    "capabilities": {},
    "clientInfo": {"name": "test", "version": "0"},
}
ENVELOPE = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0"},
    "io.modelcontextprotocol/clientCapabilities": {},
}


def request(ident: Any, method: str, params: Any = None) -> str:
    message = {"jsonrpc": "2.0", "id": ident, "method": method}
    return json.dumps(message if params is None else {**message, "params": params})


def tool(ident: Any, name: str, arguments: str, meta: Any = None) -> str:
    """A tool call with its arguments as raw text, so that they can be odd."""
    extra = "" if meta is None else f',"_meta":{json.dumps(meta)}'
    return (
        f'{{"jsonrpc":"2.0","id":{json.dumps(ident)},"method":"tools/call",'
        f'"params":{{"name":{json.dumps(name)},"arguments":{arguments}{extra}}}}}'
    )


READY = '{"jsonrpc":"2.0","method":"notifications/initialized"}'
OPENED = (request("open", "initialize", INITIALIZE), READY)

METHODS: tuple[tuple[str, Any], ...] = (
    ("ping", None),
    ("ping", {}),
    ("tools/list", None),
    ("tools/list", {}),
    ("tools/list", {"cursor": "zz"}),
    ("tools/list", {"cursor": None}),
    ("tools/list", {"cursor": 5}),
    ("resources/list", None),
    ("resources/list", {"cursor": "zz"}),
    ("resources/templates/list", {"cursor": "zz"}),
    ("prompts/list", {"cursor": "zz"}),
    ("resources/read", {"uri": "file:///etc/passwd"}),
    ("resources/read", {"uri": "not a uri"}),
    ("resources/read", {}),
    ("resources/read", None),
    ("prompts/get", {"name": "x"}),
    ("prompts/get", {"name": "it's"}),
    ("prompts/get", {"name": "x", "arguments": {"a": "b"}}),
    ("prompts/get", {"name": "x", "arguments": {"a": 1}}),
    ("prompts/get", {}),
    ("prompts/get", {"name": 5, "requestState": 5}),
    ("prompts/get", {"name": "x", "requestState": None}),
    ("resources/read", {"uri": "x:y", "requestState": "made up"}),
    ("tools/call", {"name": "get_ticket", "arguments": {}, "requestState": "made up"}),
    ("tools/list", {"requestState": "made up"}),
    ("completion/complete", {}),
    (
        "completion/complete",
        {"ref": {"type": "ref/prompt", "name": "x"}, "argument": {"name": "a", "value": "b"}},
    ),
    ("logging/setLevel", {"level": "info"}),
    ("logging/setLevel", {"level": "loud"}),
    ("logging/setLevel", {}),
    ("resources/subscribe", {"uri": "x:y"}),
    ("resources/subscribe", {}),
    ("resources/unsubscribe", {"uri": "x:y"}),
    ("server/discover", None),
    ("subscriptions/listen", {}),
    ("subscriptions/listen", {"notifications": {}}),
    ("tasks/list", None),
    ("sampling/createMessage", {}),
    ("no/such", {"a": 1}),
    ("no/such", None),
    ("", None),
    ("notifications/initialized", None),
    ("notifications/cancelled", {"requestId": "nobody"}),
    ("tools/call", None),
    ("tools/call", {}),
    ("tools/call", {"name": 5}),
    ("tools/call", {"name": None}),
    ("tools/call", {"name": {}}),
    ("tools/call", {"name": ["get_ticket"]}),
    ("tools/call", {"name": "get_ticket", "arguments": {}, "inputResponses": {"x": {}}}),
    ("tools/call", {"name": "get_ticket"}),
    ("tools/call", {"name": "get_ticket", "arguments": None}),
    ("tools/call", {"name": "get_ticket", "arguments": []}),
    ("tools/call", {"name": "get_ticket", "arguments": "x"}),
    ("tools/call", {"name": "get_ticket", "arguments": {"number": "INC0010001"}, "x": 1}),
)

ARGUMENTS: tuple[tuple[str, str], ...] = (
    *(
        ("search_tickets", f'{{"text":"laptop","limit":{value}}}')
        for value in (
            "5",
            "5.0",
            "5.5",
            "true",
            "null",
            '"5"',
            '" 5 "',
            '"5.0"',
            '"5.5"',
            '"five"',
            '""',
            '"1_0"',
            '"1__0"',
            '"_1"',
            '"1e3"',
            '"+5"',
            '"--5"',
            '"\\u0663"',
            '"NaN"',
            "[]",
            "{}",
            "1e30",
            "-1e30",
            "1e400",
            "-1e400",
            "9.3e18",
            "9223372036854775807.0",
            "9223372036854775808",
            "NaN",
            "Infinity",
            "-Infinity",
            "0",
            "21",
            "9" * 400,
            "9" * 4301,
            '"' + "1" * 4300 + '"',
            '"' + "1" * 4301 + '"',
            '"-' + "1" * 4301 + '"',
            '"' + "0" * 4301 + '1"',
            '"5.' + "0" * 5000 + '"',
        )
    ),
    *(
        ("search_tickets", f'{{"text":{value},"cursor":{value}}}')
        for value in ("null", "5", "5.5", "true", "[]", "{}", "NaN", '"x"')
    ),
    ("search_tickets", "{}"),
    ("search_tickets", '{"limit":"x","cursor":5}'),
    ("search_tickets", '{"text":"wi-fi","x":NaN,"y":[Infinity,-Infinity,1e400,{"z":NaN}]}'),
    ("search_tickets", '{"text":"NaN \\" Infinity","x":"NaN"}'),
    ("get_ticket", '{"number":"INC0010001","number":5}'),
    ("get_ticket", '{"number":["INC0010001"],"Number":1}'),
    ("search_knowledge", '{"text":"vpn","limit":[]}'),
    ("update_ticket", "{}"),
    *(
        ("update_ticket", f'{{"mode":{value},"number":5,"state":[]}}')
        for value in ("null", "5", '"DRY_RUN"', "true", "[]")
    ),
    ("update_ticket", '{"mode":"commit"}'),
    ("update_ticket", '{"mode":"dry_run"}'),
    ("no_such_tool", '{"x":NaN}'),
    ("<b>&\\n", "{}"),
)

IDS = (
    0,
    -1,
    2**53 + 1,
    2**63 - 1,
    2**63,
    2**64,
    -(2**63) - 1,
    10**40,
    "",
    "7",
    'a"b\\é\n😀',
    "<&>",
)
RAW = (
    '{"jsonrpc":"2.0","id":1.0,"method":"ping"}',
    '{"jsonrpc":"2.0","id":1.5,"method":"ping"}',
    '{"jsonrpc":"2.0","id":1e3,"method":"ping"}',
    '{"jsonrpc":"2.0","id":true,"method":"ping"}',
    '{"jsonrpc":"2.0","id":null,"method":"ping"}',
    '{"jsonrpc":"2.0","id":NaN,"method":"ping"}',
    '{"jsonrpc":"2.0","id":[],"method":"ping"}',
    '{"jsonrpc":"2.0","id":"esc\\u0061ped\\/","method":"ping"}',
    '{"jsonrpc":"2.0","id":-0,"method":"ping"}',
    '{"jsonrpc":"1.0","id":"v1","method":"ping"}',
    '{"id":"no version","method":"ping"}',
    '{"jsonrpc":"2.0","id":"no method"}',
    '{"jsonrpc":"2.0","id":"method 5","method":5}',
    '{"jsonrpc":"2.0","id":"list params","method":"ping","params":[]}',
    '{"jsonrpc":"2.0","id":"null params","method":"ping","params":null}',
    '{"jsonrpc":"2.0","id":"error","method":"ping","error":1}',
    '{"jsonrpc":"2.0","id":"result","method":"ping","result":{}}',
    '{"jsonrpc":5,"jsonrpc":"2.0","id":"twice","id":"last","method":"ping"} \t',
    '{"jsonrpc":"2.0","id":"half","method":"ping","params":{"x":"\\ud800"}}',
    '{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}',
    '{"jsonrpc":"2.0","id":"\\ud800","method":"notifications/cancelled"}',
    '{"jsonrpc":"2.0","id":null,"method":"notifications/cancelled","params":{"x":"\\ud800"}}',
    '{"jsonrpc":"2.0","id":"huge number","method":"ping","params":{"x":1e400}}',
    "not json",
    "[]",
    "5",
    '{"jsonrpc":"2.0","id":"cut","method":"ping"',
    '{"jsonrpc":"2.0","id":"after","method":"ping"} x',
    *(
        f'{{"jsonrpc":"2.0","id":"deep {depth}","method":"ping","params":{{"x":'
        + "[" * depth
        + "]" * depth
        + "}}"
        # Python before 3.14 cannot find the id much deeper than this.
        for depth in (197, 198, 199, 200, 201, 5000)
    ),
    '{"jsonrpc":"2.0","id":"deep and broken","method":"ping","params":{"x":'
    + "[" * 5000
    + "}" * 5000
    + "}}",
    *(
        '{"jsonrpc":"2.0","id":"long number","method":"ping","params":{"x":'
        + f"{before}{value}{after}}}}}"
        for value in (
            "9" * 4300,
            "9" * 4301,
            "-" + "9" * 4301,
            "9" * 4300 + ".5",
            "9" * 4301 + ".5",
            "9" * 4301 + "e1",
            "0." + "9" * 4301,
            '"' + "9" * 4301 + '"',
        )
        for before, after in (("", ""), ("[" * 300, "]" * 300), ("", ",,"), ("[,", "]"))
    ),
    '{"jsonrpc":"2.0","id":' + "9" * 4300 + ',"method":"ping"}',
    '{"jsonrpc":"2.0","id":' + "9" * 4301 + ',"method":"ping"}',
    '{"jsonrpc":"2.0","method":"notifications/initialized","x":' + "9" * 4301 + "}",
    # Far past the 16 MiB at which the Go SDK stops reading.
    '{"jsonrpc":"2.0","id":"long","method":"ping","params":{"x":"' + "a" * 4_000_000 + '"}}',
    '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"get_ticket","arguments":{}}}',
    '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"nobody"}}',
    '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}',
    '{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1}}',
    '{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}',
    '{"jsonrpc":"2.0","method":"no/such"}',
    READY,
)


# Tool calls refused before they reach a tool. Each that has an id and can be read as a call
# is audited; the ids of the others say why they are not.
CALLS: tuple[Any, ...] = (
    None,
    [],
    {},
    {"name": 5},
    {"name": ""},
    {"name": "\x1b[2J" + "y" * 100, "arguments": []},
    {"name": "get_ticket", "arguments": ["INC0010001"]},
    {"name": "get_ticket", "arguments": "INC0010001"},
    {"name": "get_ticket", "arguments": {"number": "\ud800"}},
    {"name": "\ud800", "arguments": {}},
    {"name": "update_ticket", "arguments": {"approval_token": "t", "n": 1.0}, "requestState": 5},
    {"name": "get_ticket", "arguments": {}, "requestState": ""},
    {"name": "get_ticket", "arguments": {}, "task": 5},
    {"name": "get_ticket", "arguments": {}, "task": {"ttl": "x"}},
    {"name": "get_ticket", "arguments": {}, "_meta": 5},
    {"name": "get_ticket", "arguments": {}, "_meta": {"progressToken": {}}},
    {"name": "get_ticket", "arguments": {}, "_meta": {**ENVELOPE, "progressToken": []}},
    {"name": "get_ticket", "arguments": {}, "_meta": ENVELOPE},
)
CALL = '"method":"tools/call","params":{"name":"get_ticket","arguments":{'
REFUSED_CALLS = (
    *(request(f"call {n}", "tools/call", params) for n, params in enumerate(CALLS)),
    f'{{"jsonrpc":"1.0","id":"old",{CALL}}}}}}}',
    f'{{"id":"no version",{CALL}}}}}}}',
    f'{{"jsonrpc":"2.0","id":7,{CALL}"x":{"[" * 300}{"]" * 300}}}}}}}',
    f'{{"jsonrpc":"2.0","id":"long number",{CALL}"x":{"9" * 4301}.5}}}}}}',
    f'{{"jsonrpc":"2.0","id":"longer than any id is read",{CALL}"x":{"9" * 4301}}}}}}}',
    '{"jsonrpc":"2.0","id":"escaped","method":"tools\\/call","params":[]}',
    f'{{"jsonrpc":"2.0",{CALL}}}}}}}',
    *(
        f'{{"jsonrpc":"2.0","id":{ident},{CALL}}}}}}}'
        for ident in ("1.5", "null", "[]", '"\\ud800"')
    ),
)
HIDDEN = tool("hidden", "get_ticket", '{"number":"INC0010001"}')
CARRIAGE_RETURNS = (
    f'{{"jsonrpc":"2.0","id":"inside","method":"ping","params":{{"x":[\r{HIDDEN}\r]}}}}',
    f"{request('beside', 'ping')}\r{HIDDEN}",
    f"{request('at the end', 'ping')}\r",
    f"\r{request('at the start', 'ping')}\r\r",
    '{"jsonrpc":"2.0",\r"id":"between",\r"method":"ping"}',
    '{"jsonrpc":"2.0","id":"in text","method":"ping","params":{"x":"a\rb"}}',
    "\r",
    "",
)


def numbered(prefix: str = "m", meta: Any = None) -> list[str]:
    def with_meta(params: Any) -> Any:
        return params if meta is None else {**(params or {}), "_meta": meta}

    return [
        request(f"{prefix}{n}", method, with_meta(params))
        for n, (method, params) in enumerate(METHODS)
    ]


SESSIONS: dict[str, Sequence[str]] = {
    "methods": (*OPENED, *numbered()),
    "methods before the handshake": (request("p", "ping"), *numbered()),
    "arguments": (*OPENED, *(tool(n, *call) for n, call in enumerate(ARGUMENTS))),
    "ids and lines": (*OPENED, *(request(i, "ping") for i in IDS), *RAW),
    "one id for every call": (
        *OPENED,
        "\n".join(tool("same", "get_ticket", '{"number":"INC0010001"}') for _ in range(20)),
        "\n".join([request(7, "ping"), request("7", "ping"), request(7, "tools/list")]),
    ),
    "a second handshake": (
        *OPENED,
        request(1, "initialize", INITIALIZE),
        request(2, "initialize", {**INITIALIZE, "protocolVersion": "2025-06-18"}),
        request(3, "initialize", {}),
        request(4, "initialize"),
        READY,
        request(5, "tools/list"),
    ),
    **{
        f"version {version}": (
            request("open", "initialize", {**INITIALIZE, "protocolVersion": version}),
            READY,
            *numbered(),
        )
        for version in ("2024-11-05", "2025-03-26", "2025-06-18", "1999-01-01", "2026-07-28")
    },
    "odd handshakes": (
        request(1, "initialize"),
        request(2, "initialize", {}),
        request(3, "initialize", {**INITIALIZE, "protocolVersion": 5}),
        request(4, "initialize", {**INITIALIZE, "capabilities": []}),
        request(5, "initialize", {**INITIALIZE, "clientInfo": {"name": "x"}}),
        request(6, "initialize", {**INITIALIZE, "x": 1}),
        request(7, "tools/list"),
    ),
    "carriage returns": (*OPENED, *CARRIAGE_RETURNS),
    "refused calls": (*OPENED, *REFUSED_CALLS),
    "refused calls before the handshake": (request("p", "ping"), *REFUSED_CALLS),
    "2026 refused calls": (
        request("first", "tools/list", {"_meta": ENVELOPE}),
        *REFUSED_CALLS,
        *(
            request(f"call {n}", "tools/call", {**params, "_meta": {**ENVELOPE, **meta}})
            for n, params in enumerate(CALLS)
            if isinstance(params, dict)
            for meta in ({}, {"io.modelcontextprotocol/protocolVersion": 5})
        ),
    ),
    "2026 methods": numbered(meta=ENVELOPE),
    "2026 arguments": [
        tool(n, *call, meta=ENVELOPE) for n, call in enumerate(ARGUMENTS) if n % 4 == 0
    ],
    "2026 envelopes": (
        request("first", "tools/list", {"_meta": ENVELOPE}),
        request(1, "tools/list"),
        request(2, "tools/list", {"_meta": {}}),
        *(
            request(f"without {n}", "tools/list", {"_meta": {**ENVELOPE, key: value}})
            for n, (key, value) in enumerate(
                [(key, value) for key in ENVELOPE for value in (None, 5, "2025-11-25", {})]
            )
        ),
        *(
            request(
                f"no {n}", "tools/list", {"_meta": {k: v for k, v in ENVELOPE.items() if k != key}}
            )
            for n, key in enumerate(ENVELOPE)
        ),
        request("handshake", "initialize", INITIALIZE),
        request("handshake 2", "initialize", {**INITIALIZE, "_meta": ENVELOPE}),
        request("handshake 3", "initialize"),
        READY,
        *RAW,
    ),
    "2026 envelopes on a 2025 connection": (*OPENED, *numbered(meta=ENVELOPE)),
}


def launch(language: str, folder: Path, stderr: int) -> subprocess.Popen[bytes]:
    folder.mkdir()
    (folder / "clock").write_text("1000000.0")
    command = parse_command(GO) if language == "go" else [sys.executable, "-m", "evals.testserver"]
    return subprocess.Popen(
        [*command, "serve"],
        env={
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": str(ROOT),
            "TICKET_MCP_USER": "alice",
            "TICKET_MCP_SCOPES": str(ROOT / "config/scopes.toml"),
            "TICKET_MCP_STATE": str(folder / "state.sqlite"),
            "TICKET_MCP_TEST_CLOCK_FILE": str(folder / "clock"),
        },
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=stderr,
    )


def audited(folder: Path) -> list[tuple[str, ...]]:
    with closing(sqlite3.connect(folder / "state.sqlite")) as db:
        rows = db.execute("SELECT user, tool, args_hash, outcome, detail FROM audit").fetchall()
    return sorted(tuple(map(str, scrub(row))) for row in rows)


class Session:
    """One server, sent a line at a time with a ping after each."""

    def __init__(self, language: str, folder: Path) -> None:
        self.process = launch(language, folder, subprocess.DEVNULL)
        self.lines: queue.Queue[bytes] = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(b"")

    def close(self) -> None:
        self.process.kill()
        self.process.wait()
        self.reader.join()
        for pipe in (self.process.stdin, self.process.stdout):
            assert pipe is not None
            with contextlib.suppress(BrokenPipeError):  # what it never read
                pipe.close()

    def replies(self, sent: Sequence[str]) -> list[str]:
        """Every reply, in an order that does not depend on timing."""
        assert self.process.stdin is not None
        got: list[Any] = []
        for n, line in enumerate(sent):
            last = f"-- {n}"
            self.process.stdin.write(f"{line}\n{self._last(line, last)}\n".encode())
            self.process.stdin.flush()
            expected = [
                last,
                *(ident for part in line.split("\n") for ident in self._answered(part)),
            ]
            while expected:
                text = self.lines.get(timeout=WAIT_SECONDS)
                assert text, f"the server ended at {line[:200]!r}"
                reply = json.loads(text)
                ident = reply.get("id")
                if ident in expected:
                    expected.remove(ident)
                if ident != last:
                    got.append(reply)
        self.process.stdin.close()
        while text := self.lines.get(timeout=WAIT_SECONDS):
            got.append(json.loads(text))
        self.process.wait(WAIT_SECONDS)
        assert self.process.returncode == 0
        return sorted(json.dumps(scrub(reply), sort_keys=True) for reply in got)

    @staticmethod
    def _last(line: str, ident: str) -> str:
        """A request both servers answer, in the era of the line before it."""
        if "2026-07-28" in line and '"_meta"' in line:
            return request(ident, "tools/list", {"_meta": ENVELOPE})
        return request(ident, "ping")

    @staticmethod
    def _answered(line: str) -> list[str | int]:
        """Tool calls take longer than a ping, so the answers to them are waited for."""
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):  # not one well-formed message
            return []
        if isinstance(message, dict) and message.get("method") == "tools/call":
            ident = message.get("id")
            # Any other id is answered with null.
            if type(ident) is int or (isinstance(ident, str) and ident.isprintable()):
                return [ident]
        return []


def scrub(value: Any) -> Any:
    """Without what is random, or follows the installed version of pydantic."""
    text = re.sub(r"chg_[\w-]+", "chg", json.dumps(value))
    return json.loads(re.sub(r"errors\.pydantic\.dev/[\d.]+/", "errors.pydantic.dev/", text))


@pytest.mark.parametrize("name", SESSIONS)
def test_both_servers_answer_alike(name: str, tmp_path: Path) -> None:
    def ask(language: str) -> tuple[list[str], list[tuple[str, ...]]]:
        session = Session(language, tmp_path / language)
        try:
            return session.replies(SESSIONS[name]), audited(tmp_path / language)
        finally:
            session.close()

    with ThreadPoolExecutor(2) as pool:
        (go, go_audit), (python, python_audit) = pool.map(ask, ("go", "python"))
    assert go == python
    assert go_audit == python_audit


def test_the_go_server_ends_quietly_when_nobody_listens(tmp_path: Path) -> None:
    """A client that closes the server's output, but not its input, while calls are running.
    Left to itself, Go ends the program there and then, with what it was doing half done."""
    process = launch("go", tmp_path / "go", subprocess.PIPE)
    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None
    calls = [tool(n, "get_ticket", '{"number":"INC0010001"}') for n in range(30)]
    try:
        process.stdin.write("".join(f"{line}\n" for line in OPENED).encode())
        process.stdin.flush()
        assert process.stdout.readline()
        process.stdout.close()
        process.stdin.write("".join(f"{line}\n" for line in calls).encode())
        process.stdin.flush()
        assert process.wait(WAIT_SECONDS) == 0
        assert process.stderr.read() == b""
    finally:
        process.kill()
        process.wait()
        process.stderr.close()
        with contextlib.suppress(BrokenPipeError):  # what it never read
            process.stdin.close()
    outcomes = {row[3] for row in audited(tmp_path / "go")}
    assert outcomes == {"allowed"}
