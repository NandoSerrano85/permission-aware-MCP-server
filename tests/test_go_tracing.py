"""The Go server and the Python server with tracing on, each sending to a collector.

Both are the release builds, sent the same HTTP requests, and a stand-in for an OpenTelemetry
collector takes what each exports over OTLP. The spans must be the same: their names, kinds,
attributes, events and status, and which is under which. Nothing the caller, the ticket or
the operator wrote may be in what was sent. Runs when ``TICKET_MCP_TEST_GO_SERVER`` names
the Go test build, as ``make go-check`` does.

Two things differ on purpose. When a request ends with a JSON-RPC error the Go server gives
its code as ``error.type``, and the Python server the name of the exception it was raised as.
And the Go server records a request whose ``traceparent`` says that its caller does not.
What the Go server records of names and ids that are the caller's own is tested in
``internal/mcpserver/trace_test.go``.
"""

from __future__ import annotations

import gzip
import json
import os
import subprocess
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from test_go_approval_page import approval, call, operator, preview, start
from test_go_protocol import ENVELOPE
from test_go_remote import (
    COMMANDS,
    GO,
    METADATA,
    WAIT_SECONDS,
    Post,
    Remote,
    answers,
    ordinary,
    routed,
    scopes,
)
from test_go_remote import keys_url as keys_url  # a fixture

pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")


class Collector:
    """Takes spans over OTLP/HTTP, and keeps each request as it came."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, Mapping[str, str], bytes]] = []
        kept = self.requests

        class Receive(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                kept.append((self.path, dict(self.headers), body))
                self.send_response(200)
                self.send_header("Content-Type", "application/x-protobuf")
                self.send_header("Content-Length", "0")
                self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Receive)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self._server.server_port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def spans(self) -> list[dict[str, Any]]:
        found = []
        for _, _, body in self.requests:
            for resource in ExportTraceServiceRequest.FromString(body).resource_spans:
                for scope in resource.scope_spans:
                    found += [
                        {
                            "name": span.name,
                            "kind": span.kind,
                            "attributes": values(span.attributes),
                            "events": [(e.name, values(e.attributes)) for e in span.events],
                            "status": (span.status.code, span.status.message),
                            "scope": (scope.scope.name, scope.scope.version),
                            "resource": values(resource.resource.attributes),
                            "trace": span.trace_id.hex(),
                            "id": span.span_id.hex(),
                            "parent": span.parent_span_id.hex(),
                            "state": span.trace_state,
                            "start": span.start_time_unix_nano,
                        }
                        for span in scope.spans
                    ]
        return sorted(found, key=lambda span: span["start"])


def values(attributes: Any) -> dict[str, Any]:
    return {a.key: getattr(a.value, a.value.WhichOneof("value")) for a in attributes}


LANGUAGES = ("go", "python")
OF_ITSELF = {
    "service.instance.id",
    "service.name",
    "service.version",
    "telemetry.sdk.language",
    "telemetry.sdk.name",
    "telemetry.sdk.version",
}
CANARY = "CANARY7731"
CALL = {"name": "get_ticket", "arguments": {"number": "INC0010001"}}
SPAN_ID = "00f067aa0ba902b7"
LAST = 0xF1A1
OWN, UNSAMPLED = 0xFACE, 0xFADE  # traces that callers name in _meta


def tracing(language: str, collector: Collector) -> dict[str, str]:
    settings = {"TICKET_MCP_TRACING": "otlp", "OTEL_EXPORTER_OTLP_ENDPOINT": collector.url}
    if language == "python":
        settings["OTEL_BSP_SCHEDULE_DELAY"] = "100"  # see finish
    return settings


def finish(server: Remote, collector: Collector) -> list[dict[str, Any]]:
    """Stops a server, and returns every span it sent. The Go server sends the last ones as
    it stops. The Python server, stopped by a signal, does not: one more request is made of it
    first, and once that one's span has come so have those before it."""
    if server.language == "python":
        last = ("traceparent", traceparent(LAST))
        assert answers(server, [Post(b"", [*ordinary(), last], "GET", METADATA)])
        deadline = time.monotonic() + WAIT_SECONDS
        while not any(int(span["trace"], 16) == LAST for span in collector.spans()):
            assert time.monotonic() < deadline
            time.sleep(0.05)
    server.stop()
    return [span for span in collector.spans() if int(span["trace"], 16) != LAST]


@pytest.fixture
def collectors() -> Iterator[dict[str, Collector]]:
    made = {language: Collector() for language in LANGUAGES}
    yield made
    for collector in made.values():
        collector.close()


def told(spans: Sequence[Mapping[str, Any]], *changes: str) -> list[Any]:
    """The spans without what is random: ids, times, the session, the ids of changes."""
    names = {span["id"]: span["name"] for span in spans}
    out = []
    for span in spans:
        attributes = dict(span["attributes"])
        if "ticketmcp.session" in attributes:
            assert len(attributes["ticketmcp.session"]) == 12
            attributes["ticketmcp.session"] = "a session"
        if "ticketmcp.change_id" in attributes:
            attributes["ticketmcp.change_id"] = changes.index(attributes["ticketmcp.change_id"])
        if "ticketmcp.decision_seconds" in attributes:
            assert 0 <= attributes["ticketmcp.decision_seconds"] < WAIT_SECONDS
            attributes["ticketmcp.decision_seconds"] = "some"
        if "rpc.response.status_code" in attributes:
            assert attributes.pop("error.type")  # the one that differs
        above = names.get(span["parent"], span["parent"])
        out.append([span["name"], span["kind"], attributes, span["events"], span["status"], above])
    return out


def message(method: str, params: Any = None, enveloped: bool = True, number: int | None = 1) -> str:
    params = dict(params or {})
    if enveloped:
        params["_meta"] = {**ENVELOPE, **params.get("_meta", {})}
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    return json.dumps(body if number is None else {**body, "id": number})


def traceparent(trace: int, flags: str = "01") -> str:
    return f"00-{trace:032x}-{SPAN_ID}-{flags}"


# Requests whose method and id both servers record as they came.
REQUESTS: dict[str, tuple[str, Any]] = {
    "a call": ("tools/call", CALL),
    "a call out of scope": ("tools/call", {"name": "get_ticket", "arguments": {"number": CANARY}}),
    "a tool that is not there": ("tools/call", {"name": CANARY, "arguments": {"x": CANARY}}),
    "a name that is no text": ("tools/call", {"name": [CANARY], "arguments": {}}),
    "arguments that are no object": ("tools/call", {**CALL, "arguments": [CANARY]}),
    "an argument of the wrong kind": ("tools/call", {**CALL, "arguments": {"number": 7}}),
    "a state that was never asked for": ("tools/call", {**CALL, "requestState": CANARY}),
    "a commit of nothing": (
        "tools/call",
        {
            "name": "update_ticket",
            "arguments": {"mode": "commit", "change_id": CANARY, "approval_token": CANARY},
        },
    ),
    "the tools": ("tools/list", {}),
    "a resource": ("resources/read", {"uri": CANARY}),
    "a prompt": ("prompts/get", {"name": CANARY}),
    "a completion": (
        "completion/complete",
        {
            "ref": {"type": "ref/prompt", "name": CANARY},
            "argument": {"name": CANARY, "value": CANARY},
        },
    ),
    "a ping": ("ping", {}),
    "a first message": (
        "initialize",
        {
            "protocolVersion": CANARY,
            "capabilities": {},
            "clientInfo": {"name": CANARY, "version": CANARY},
        },
    ),
}


def http_cases() -> dict[str, Post]:
    cases: dict[str, Post] = {}
    for version in ("2026-07-28", "2025-11-25"):
        new = version == "2026-07-28"

        def post(body: str, version: str = version, new: bool = new) -> Post:
            return routed(body) if new else Post(body, ordinary(version))

        for name, (method, params) in REQUESTS.items():
            enveloped = new and method != "initialize"
            cases[f"{version}: {name}"] = post(message(method, params, enveloped))
        cases[f"{version}: a notification"] = post(
            message("notifications/initialized", {}, new, None)
        )
        cases[f"{version}: not JSON"] = post("{" + CANARY)
        for flags in ("01", "00"):
            meta = {
                "traceparent": traceparent(OWN if flags == "01" else UNSAMPLED, flags),
                "tracestate": CANARY,
                "baggage": CANARY,
            }
            cases[f"{version}: a trace of its own, {flags}"] = post(
                message("tools/call", {**CALL, "_meta": meta}, new)
            )
        cases[f"{version}: a trace that is none"] = post(
            message("tools/list", {"_meta": {"traceparent": CANARY}}, new)
        )
    usual = routed(message("tools/call", CALL))
    cases["another tool in the header"] = Post(
        usual.body, [(k, CANARY if k == "Mcp-Name" else v) for k, v in usual.headers]
    )
    cases["another version"] = Post(
        usual.body, [(k, CANARY if k == "MCP-Protocol-Version" else v) for k, v in usual.headers]
    )
    cases["no token"] = Post(usual.body, [h for h in usual.headers if h[0] != "Authorization"])
    cases["no right to write"] = Post(
        message("tools/call", {"name": "update_ticket", "arguments": {}}),
        routed(
            message("tools/call", {"name": "update_ticket"}), operator(scope="tickets:read")
        ).headers,
    )
    for method, path in (
        ("GET", f"/{CANARY}"),
        ("GET", f"/{CANARY}?q={CANARY}"),
        ("GET", "/mcp"),
        ("GET", f"/mcp?q={CANARY}"),
        ("POST", "/mcp/"),
        ("GET", "//mcp"),
        ("GET", METADATA),
        ("OPTIONS", METADATA),
        (CANARY, "/mcp"),
    ):
        cases[f"{method} {path}"] = Post(b"", ordinary(), method, path)
    return cases


def test_every_http_request_makes_the_same_spans(
    tmp_path: Path, keys_url: str, collectors: dict[str, Collector]
) -> None:
    cases = http_cases()
    got: dict[str, dict[str, Any]] = {}
    for language, collector in collectors.items():
        server = Remote(language, tmp_path / language, keys_url, tracing(language, collector))
        try:
            posts = [
                Post(
                    post.body,
                    [*post.headers, ("traceparent", traceparent(number)), ("baggage", CANARY)],
                    post.method,
                    post.path,
                )
                for number, post in enumerate(cases.values(), 1)
            ]
            assert not [a for a in answers(server, posts) if isinstance(a, str)]
            spans = finish(server, collector)
        finally:
            server.close()
        got[language] = {
            name: told([s for s in spans if int(s["trace"], 16) == number])
            for number, name in enumerate(cases, 1)
        }
        got[language]["the callers' own trace"] = told(
            [s for s in spans if int(s["trace"], 16) == OWN]
        )
        unsampled = [s for s in spans if int(s["trace"], 16) == UNSAMPLED]
        assert sum(map(len, got[language].values())) + len(unsampled) == len(spans)
        # Whether its caller records the trace is the caller's affair: see README.md.
        assert len(unsampled) == (2 if language == "go" else 0)
        assert {s["scope"][0] for s in spans} == {"ticketmcp"}
        assert {s["resource"]["service.name"] for s in spans} == {"ticket-mcp"}
        # Of itself each says this and no more: no host, user or command line.
        assert {name for s in spans for name in s["resource"]} == OF_ITSELF
        assert CANARY.encode() not in b"".join(body for _, _, body in collector.requests)
        assert {path for path, _, _ in collector.requests} == {"/v1/traces"}
    for name in got["go"]:
        assert got["go"][name] == got["python"][name], name
    # And they are what they should be, not merely alike.
    assert all(got["go"].values())
    http, tool = got["go"]["2026-07-28: a call"]
    assert http[0] == "POST /mcp"
    assert http[-1] == SPAN_ID
    assert (tool[0], tool[-1]) == ("tools/call get_ticket", "POST /mcp")
    assert tool[2]["ticketmcp.outcome"] == "allowed"
    assert [name for name, _ in tool[3]] == ["ticketmcp.audit"]
    assert len(got["go"]["the callers' own trace"]) == 2


# Lines of a session of an older client, and of one of 2026-07-28.
def sessions() -> dict[str, list[str]]:
    first = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": CANARY, "version": CANARY},
    }
    bare = [message(m, p, False) for m, p in REQUESTS.values() if m != "initialize"]
    return {
        "older": [
            message("tools/list", {}, False),
            message("initialize", first, False),
            message("notifications/initialized", {}, False, None),
            *bare,
            message("notifications/cancelled", {"requestId": 99, "reason": CANARY}, False, None),
            "{" + CANARY,
            message("tools/call", CALL),
            message("ping", {}, False),
        ],
        "newer": [
            *(message(m, p) for m, p in REQUESTS.values() if m != "initialize"),
            message("tools/list", {}, False),
            message("initialize", first, False),
            message("notifications/initialized", {}, True, None),
            message("tools/list", {}),
        ],
    }


@pytest.mark.parametrize("client", ["older", "newer"])
def test_every_message_on_stdio_makes_the_same_spans(
    client: str, tmp_path: Path, collectors: dict[str, Collector]
) -> None:
    got = {}
    for language, collector in collectors.items():
        folder = tmp_path / language
        folder.mkdir()
        with subprocess.Popen(
            [*COMMANDS[language], "serve"],
            cwd=folder,
            env={
                "PATH": os.environ.get("PATH", ""),
                "TICKET_MCP_USER": "alice",
                "TICKET_MCP_SCOPES": str(scopes(folder)),
                "TICKET_MCP_STATE": str(folder / "state.sqlite"),
                **tracing(language, collector),
            },
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as server:
            assert server.stdin
            assert server.stdout
            watchdog = threading.Timer(WAIT_SECONDS, server.kill)
            watchdog.start()
            for line in sessions()[client]:
                server.stdin.write(line.encode() + b"\n")
                server.stdin.flush()
                if '"id"' in line:
                    assert server.stdout.readline(), line
            server.stdin.close()
            assert server.wait(WAIT_SECONDS) == 0
            watchdog.cancel()
        got[language] = told(collector.spans())
        assert CANARY.encode() not in b"".join(body for _, _, body in collector.requests)
    assert got["go"] == got["python"]
    assert len(got["go"]) > 10
    assert {span[-1] for span in got["go"]} == {""}  # each a trace of its own


def test_a_change_can_be_followed_from_its_preview_to_its_write(
    tmp_path: Path, keys_url: str, collectors: dict[str, Collector]
) -> None:
    got = {}
    for language, collector in collectors.items():
        server = start(language, tmp_path / language, keys_url, **tracing(language, collector))
        try:
            change = preview(server, f"Rebooted the AP. {CANARY}")
            approved = approval(server, change)
            assert approved["status"] == 200, approved
            token = approved["body"]["token"]
            done = call(
                server,
                "update_ticket",
                {"mode": "commit", "change_id": change, "approval_token": token},
            )
            assert done
            spans = finish(server, collector)
        finally:
            server.close()
        got[language] = told(spans, change)
        sent = b"".join(body for _, _, body in collector.requests)
        for hidden in (CANARY, token, "alice", "carol", "INC0010001"):
            assert hidden.encode() not in sent
    assert got["go"] == got["python"]
    about = [span[0] for span in got["go"] if span[2].get("ticketmcp.change_id") == 0]
    assert about == ["tools/call update_ticket", "ticketmcp approve", "tools/call update_ticket"]


@pytest.mark.parametrize("mode", ["http", "stdio"])
def test_a_setting_that_is_none_stops_both_servers_alike(
    mode: str, tmp_path: Path, keys_url: str
) -> None:
    said = []
    for language in LANGUAGES:
        done = subprocess.run(
            [*COMMANDS[language], "serve", *(["--http"] if mode == "http" else [])],
            cwd=tmp_path,
            env={
                "PATH": os.environ.get("PATH", ""),
                "TICKET_MCP_USER": "alice",
                "TICKET_MCP_PUBLIC_URL": "http://127.0.0.1:8000/mcp",
                "TICKET_MCP_ISSUER": "https://idp.example.test",
                "TICKET_MCP_JWKS_URL": keys_url,
                "TICKET_MCP_SCOPES": str(scopes(tmp_path)),
                "TICKET_MCP_STATE": str(tmp_path / f"{language}.sqlite"),
                "TICKET_MCP_TRACING": "jaeger",
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=WAIT_SECONDS,
            check=False,
        )
        said.append((done.returncode, done.stdout, done.stderr))
    assert said[0] == said[1]
    assert said[0] == (2, "", "error: TICKET_MCP_TRACING must be one of: off, otlp, console\n")
