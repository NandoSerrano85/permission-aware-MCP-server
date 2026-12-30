"""The Go server and the Python server in remote mode, sent the same HTTP requests.

Both are the release builds, each a process of its own with its own state, and an identity
provider stands beside them that publishes the keys. Every answer must be the same: the
status, the headers a client acts on and the JSON. So must the audit log each leaves,
argument hashes included. Runs when ``TICKET_MCP_TEST_GO_SERVER`` names the Go test build;
``make go-check`` builds it, with the release build beside it, and runs this.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import json
import os
import re
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx2
import jwt
import pytest
from conftest import ROOT
from jwt.algorithms import RSAAlgorithm
from mcp.client import Client
from mcp.client.oauth import ClientCredentialsAuth
from mcp.client.streamable_http import streamable_http_client
from mcp.types import TextContent
from test_go_protocol import (
    ARGUMENTS,
    CALLS,
    ENVELOPE,
    GO,
    IDS,
    INITIALIZE,
    METHODS,
    RAW,
    REFUSED_CALLS,
    request,
    scrub,
    tool,
)
from test_machine_clients import ROBOT, _authorization_server
from test_remote import (
    ALICE,
    BOB,
    ISSUER,
    KEY,
    OTHER_KEY,
    PUBLIC_URL,
    _hs256_with_public_key,
    token,
)
from test_state_contract import PG_URL, needs_postgres
from test_state_contract import _connect as connect

pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

COMMANDS = {
    "go": [str(Path(GO).parent / "ticket-mcp")],
    "python": [sys.executable, "-m", "ticketmcp.cli"],
}
WAIT_SECONDS = 30
METADATA = "/.well-known/oauth-protected-resource/mcp"
# What a client acts on. The rest, such as Date and Server, differ and do not matter.
COMPARED = (
    "www-authenticate",
    "allow",
    "cache-control",
    "access-control-allow-origin",
    "mcp-session-id",
)
ERAS = (None, "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28")

Headers = Sequence[tuple[str, str]]


@pytest.fixture(scope="module")
def keys_url() -> Iterator[str]:
    """An identity provider's key endpoint."""
    key = {**RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True), "kid": "k1", "use": "sig"}
    published = json.dumps({"keys": [key]}).encode()

    class Keys(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(published)))
            self.end_headers()
            self.wfile.write(published)

    with ThreadingHTTPServer(("127.0.0.1", 0), Keys) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}/keys"
        server.shutdown()


def scopes(folder: Path) -> Path:
    text = (ROOT / "config/scopes.toml").read_text(encoding="utf-8")
    for name, subject in (("alice", ALICE), ("bob", BOB)):
        assert f"[users.{name}]\n" in text
        text = text.replace(f"[users.{name}]\n", f'[users.{name}]\nsubject = "{subject}"\n')
    for limit in ("calls_per_minute", "all_users_calls_per_minute"):
        text, changed = re.subn(rf"(?m)^{limit} = \d+", f"{limit} = 10000", text)
        assert changed == 1, limit
    text += (
        f'\n[users.robot]\nsubject = "{ROBOT}"\nservice = true\nmay_add_work_notes = true\n'
        'tools = ["get_ticket", "update_ticket"]\nassignment_groups = ["Service Desk"]\n'
    )
    path = folder / "scopes.toml"
    path.write_text(text, encoding="utf-8")
    return path


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


class Remote:
    """One server, started as an operator would start it."""

    def __init__(
        self, language: str, folder: Path, keys: str, settings: Mapping[str, str] | None = None
    ) -> None:
        folder.mkdir(exist_ok=True)
        self.language, self.folder, self.port = language, folder, free_port()
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "LOGNAME": "operator",
            "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
            "TICKET_MCP_ISSUER": ISSUER,
            "TICKET_MCP_JWKS_URL": keys,
            "TICKET_MCP_SCOPES": str(scopes(folder)),
            "TICKET_MCP_STATE": str(folder / "state.sqlite"),
            **(settings or {}),
        }
        self.log = folder / f"{language}-{self.port}.log"
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(
                [*COMMANDS[language], "serve", "--http", "--port", str(self.port)],
                env=self.env,
                cwd=folder,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
            )
        deadline = time.monotonic() + WAIT_SECONDS
        while True:
            assert self.process.poll() is None, self.log.read_text()
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                break
            assert time.monotonic() < deadline, self.log.read_text()
            time.sleep(0.05)

    def stop(self) -> int:
        self.process.send_signal(signal.SIGTERM)
        return self.process.wait(WAIT_SECONDS)

    def close(self) -> None:
        self.process.kill()
        self.process.wait()

    def rows(self) -> list[tuple[str, ...]]:
        """The audit log, oldest first."""
        with contextlib.closing(sqlite3.connect(self.folder / "state.sqlite")) as db:
            rows = db.execute(
                "SELECT user, tool, args_hash, outcome, detail FROM audit ORDER BY seq"
            ).fetchall()
        return [tuple(map(str, scrub(row))) for row in rows]

    def connect(self) -> http.client.HTTPConnection:
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=WAIT_SECONDS)

    def run(self, *arguments: str) -> tuple[int, str]:
        done = subprocess.run(
            [*COMMANDS[self.language], *arguments],
            env=self.env,
            capture_output=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        return done.returncode, done.stdout + done.stderr


@pytest.fixture(scope="module")
def pair(tmp_path_factory: pytest.TempPathFactory, keys_url: str) -> Iterator[list[Remote]]:
    folder = tmp_path_factory.mktemp("remote")
    servers = [Remote(language, folder / language, keys_url) for language in ("go", "python")]
    yield servers
    for server in servers:
        server.close()


class Post:
    """One HTTP request, sent with these headers and no others."""

    def __init__(
        self,
        body: str | bytes = b"",
        headers: Headers = (),
        method: str = "POST",
        path: str = "/mcp",
    ) -> None:
        self.body = body if isinstance(body, bytes) else body.encode("utf-8", "surrogatepass")
        self.headers, self.method, self.path = headers, method, path

    def __repr__(self) -> str:
        shown = [(k, v[:60]) for k, v in self.headers]
        return f"{self.method} {self.path} {shown} {self.body[:300]!r}"

    def send(self, connection: http.client.HTTPConnection) -> Any:
        connection.putrequest(self.method, self.path, skip_host=True, skip_accept_encoding=True)
        for name, value in self.headers:
            connection.putheader(name, value.encode("latin-1"))
        connection.putheader("Content-Length", str(len(self.body)))
        connection.endheaders(self.body)
        response = connection.getresponse()
        text = response.read().decode()
        kind = (response.getheader("content-type") or "").partition(";")[0]
        return {
            "status": response.status,
            "body": scrub(json.loads(text)) if kind == "application/json" and text else text,
            "headers": {name: response.getheader(name) for name in COMPARED}
            | {"allow": sorted((response.getheader("allow") or "").split(", "))},
        }


HOST = ("Host", "127.0.0.1:8000")
JSON = ("Content-Type", "application/json")
ACCEPT = ("Accept", "application/json")


def ordinary(version: str | None = None, bearer: str | None = None) -> list[tuple[str, str]]:
    bearer = token(ALICE, "tickets:read tickets:write") if bearer is None else bearer
    headers = [HOST, JSON, ACCEPT, ("Authorization", f"Bearer {bearer}")]
    return headers if version is None else [*headers, ("MCP-Protocol-Version", version)]


def routed(body: str, bearer: str | None = None) -> Post:
    """A body with the headers that a client of 2026-07-28 would send with it."""
    headers = ordinary("2026-07-28", bearer)
    try:
        message = json.loads(body)
        method, params = message["method"], message.get("params") or {}
        name = params.get("uri" if method == "resources/read" else "name")
    except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
        method, name = "tools/call", "get_ticket"
    for key, value in (("Mcp-Method", method), ("Mcp-Name", name)):
        if isinstance(value, str) and value.isascii() and value.isprintable():
            headers.append((key, value))
    return Post(body, headers)


def unlike(post: Post) -> bool:
    """A request of 2026-07-28 that only the Go server refuses as unreadable: one that holds
    half of a surrogate pair, which Go cannot hold as text, or that is nested deeper than
    either server reads on stdio or from older clients, or has a number of thousands of digits
    with a fraction or an exponent."""
    if ("MCP-Protocol-Version", "2026-07-28") not in post.headers:
        return False
    if re.search(rb"\d{4301}[.e]", post.body):
        return True
    try:
        json.dumps(json.loads(post.body), ensure_ascii=False).encode()
    except UnicodeEncodeError:
        return True
    except (ValueError, RecursionError):
        pass
    depth = deepest = 0
    for byte in post.body:
        depth += (byte in b"[{") - (byte in b"]}")
        deepest = max(deepest, depth)
    return deepest > 201


def answers(server: Remote, posts: Sequence[Post]) -> list[Any]:
    got = []
    with contextlib.closing(server.connect()) as connection:
        for post in posts:
            try:
                got.append(post.send(connection))
            except (OSError, http.client.HTTPException) as exc:
                got.append(type(exc).__name__)
                connection.close()
    return got


def compare(pair: Sequence[Remote], posts: Sequence[Post]) -> None:
    """Send every request to both servers. Report every difference, not only the first."""
    posts = [post for post in posts if not unlike(post)]
    before = [server.rows() for server in pair]
    with ThreadPoolExecutor() as pool:
        go, python = pool.map(lambda server: answers(server, posts), pair)
    differ = [
        f"{post!r}\n  go:     {json.dumps(a)[:700]}\n  python: {json.dumps(b)[:700]}"
        for post, a, b in zip(posts, go, python, strict=True)
        if a != b
    ]
    logged = [server.rows()[len(old) :] for server, old in zip(pair, before, strict=True)]
    only = [
        f"{name}: {row}"
        for name, rows, others in (("go", *logged), ("python", *reversed(logged)))
        for row in (Counter(rows) - Counter(others)).elements()
    ]
    said = [f"{len(differ)} of {len(posts)} differ:", *differ, "logged by one only:", *only]
    assert not differ + only, "\n".join(said)


@pytest.mark.parametrize("version", ERAS)
def test_every_method_is_answered_alike(pair: list[Remote], version: str | None) -> None:
    posts = []
    for n, (method, params) in enumerate(METHODS):
        if version == "2026-07-28":
            if method == "subscriptions/listen" and params:
                continue  # answered with a stream: tested by itself
            posts.append(routed(request(n, method, {**(params or {}), "_meta": ENVELOPE})))
        else:
            posts.append(Post(request(n, method, params), ordinary(version)))
            enveloped = {**(params or {}), "_meta": ENVELOPE}
            posts.append(Post(request(n, method, enveloped), ordinary(version)))
    posts += [
        Post(request("open", "initialize", INITIALIZE), ordinary(version)),
        Post(request("open", "initialize", {}), ordinary(version)),
        routed(request("open", "initialize", {**INITIALIZE, "_meta": ENVELOPE})),
    ]
    compare(pair, posts)


def test_every_argument_is_read_alike(pair: list[Remote]) -> None:
    before = [Post(tool(n, *call), ordinary()) for n, call in enumerate(ARGUMENTS)]
    after = [routed(tool(n, *call, meta=ENVELOPE)) for n, call in enumerate(ARGUMENTS)]
    compare(pair, [*before, *after])


def test_every_body_is_read_alike(pair: list[Remote]) -> None:
    bodies = [
        *(request(ident, "ping") for ident in IDS),
        *RAW,
        "",
        " ",
        "{}",
        "null",
        '{"jsonrpc":"2.0","id":1,"result":{}}',
        '{"jsonrpc":"2.0","id":1,"result":5}',
        '{"jsonrpc":"2.0","result":{}}',
        '{"jsonrpc":"2.0","id":null,"error":{"code":1,"message":"x"}}',
        '{"jsonrpc":"2.0","id":1,"error":{"code":"x","message":"x"}}',
        f"[{request(1, 'ping')}]",
    ]
    posts = [Post(body, ordinary()) for body in bodies]
    posts += [routed(body) for body in bodies]
    # A body in another encoding is refused, with the id of its request.
    posts += [
        Post(text.encode(encoding), ordinary())
        for text in (
            request("p", "ping"),
            tool(7, "get_ticket", '{"number":"INC0010001"}'),
            '{"jsonrpc":"2.0","method":"notifications/initialized"}',
            "[]",
        )
        for encoding in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-be")
    ]
    posts += [
        Post(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"\xff"}}', ordinary(version))
        for version in (None, "2026-07-28")
    ]
    compare(pair, posts)


def test_every_refused_call_is_answered_and_logged_alike(pair: list[Remote]) -> None:
    enveloped = [
        request(n, "tools/call", {**params, "_meta": {**ENVELOPE, **meta}})
        for n, params in enumerate(CALLS)
        if isinstance(params, dict)
        for meta in ({}, {"io.modelcontextprotocol/clientCapabilities": 5}, {"progressToken": []})
    ]
    posts = [Post(body, ordinary()) for body in (*REFUSED_CALLS, *enveloped)]
    posts += [routed(body) for body in (*REFUSED_CALLS, *enveloped)]
    compare(pair, posts)


def test_what_only_the_go_server_cannot_read_is_refused_and_logged(pair: list[Remote]) -> None:
    """A difference on purpose, in the safe direction."""
    call = {"name": "get_ticket", "arguments": {"number": "\ud800"}, "_meta": ENVELOPE}
    deep = json.dumps({"number": "x", "x": 0}).replace("0", "[" * 250 + "]" * 250)
    posts = [
        routed(request(1, "tools/call", call)),
        routed(tool(2, "get_ticket", deep, meta=ENVELOPE)),
        *(post for post in map(routed, RAW) if unlike(post)),
    ]
    assert len(posts) > 5
    assert all(map(unlike, posts))
    go, before = pair[0], len(pair[0].rows())
    for post, got in zip(posts, answers(go, posts), strict=True):
        assert (got["status"], got["body"]["error"]["code"]) == (400, -32700), post
    calls = sum(b'"tools/call"' in post.body for post in posts)
    logged = go.rows()[before:]
    assert [row[3] for row in logged] == ["denied"] * calls
    assert all(row[4] == "refused before reaching a tool: Parse error" for row in logged)


def test_every_header_is_checked_alike(pair: list[Remote]) -> None:
    call = tool(1, "get_ticket", '{"number":"INC0010001"}', meta=ENVELOPE)
    listing = request(1, "tools/list", {"_meta": ENVELOPE})
    usual = routed(call).headers
    old = tool(1, "get_ticket", '{"number":"INC0010001"}')

    def but(name: str, *values: str) -> list[tuple[str, str]]:
        """The usual headers with these values for one of them, or without it."""
        rest = [(k, v) for k, v in usual if k.lower() != name.lower()]
        return [*rest, *((name, value) for value in values)]

    changed = [
        but(name, *values)
        for name, choices in {
            "Mcp-Method": ((), ("tools/list",), ("TOOLS/CALL",), ("tools/call", "tools/call")),
            "Mcp-Name": (
                (),
                ("",),
                ("search_tickets",),
                ("get_ticket", "get_ticket"),
                ("=?base64?Z2V0X3RpY2tldA==?=",),
                ("=?base64?Z2V0X3RpY2tldA?=",),
                ("=?base64?Z2V0X3RpY2tldB==?=",),
                ("=?base64??=",),
                ("=?base64?/w==?=",),
                ("=?BASE64?Z2V0X3RpY2tldA==?=",),
            ),
            "MCP-Protocol-Version": (
                (),
                ("",),
                ("2025-11-25",),
                ("2027-01-01",),
                ("2026-07-28", "2026-07-28"),
                ("2025-11-25", "2026-07-28"),
            ),
            "Accept": (
                (),
                ("",),
                ("*/*",),
                ("application/*",),
                ("text/event-stream",),
                ("text/html, Application/JSON;q=0.5",),
            ),
            "Content-Type": (
                (),
                ("text/plain",),
                ("application/json; charset=utf-8",),
                ("application/jsonx",),
                ("APPLICATION/JSON",),
            ),
            "Host": (
                ("evil.example.test",),
                ("127.0.0.1",),
                ("localhost:1",),
                ("LOCALHOST:1",),
                ("[::1]:5",),
                ("127.0.0.1:x",),
                ("127.0.0.1.evil.example.test:8000",),
            ),
            "Origin": (
                ("",),
                ("null",),
                ("http://127.0.0.1:8000",),
                ("http://localhost:3000",),
                ("HTTP://LOCALHOST:3000",),
                ("https://localhost:3000",),
                ("http://localhost",),
                ("https://evil.example.test",),
                ("http://localhost:3000", "http://localhost:3000"),
            ),
        }.items()
        for values in choices
    ]
    posts = [Post(body, headers) for headers in changed for body in (call, listing, old)]
    posts += [
        Post(body, [h for h in headers if h[0] != "MCP-Protocol-Version"])
        for headers in changed
        for body in (old, call)
    ]
    # Headers that name a version nobody serves, with a body that agrees, or a notification.
    future = {**ENVELOPE, "io.modelcontextprotocol/protocolVersion": "2027-01-01"}
    posts += [
        Post(tool(1, "get_ticket", "{}", meta=future), but("MCP-Protocol-Version", "2027-01-01")),
        Post('{"jsonrpc":"2.0","method":"x"}', but("MCP-Protocol-Version", "2027-01-01")),
        Post(request(1, "subscriptions/listen", {"notifications": {}, "_meta": ENVELOPE}), usual),
    ]
    compare(pair, posts)


def test_every_token_is_checked_alike(pair: list[Remote]) -> None:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": PUBLIC_URL, "sub": ALICE, "iat": now, "exp": now + 300}
    claims |= {"scope": "tickets:read", "client_id": "test-client"}

    def with_(headers: Mapping[str, Any] | None = None, **changes: Any) -> str:
        changed = {k: v for k, v in {**claims, **changes}.items() if v is not ...}
        return jwt.api_jws.encode(
            json.dumps(changed).encode(), KEY, "RS256", {"kid": "k1", **(headers or {})}
        )

    good = with_()
    tokens = [
        good,
        "",
        " ",
        good + "x",
        f" {good}",
        good.rsplit(".", 1)[0] + ".",
        "not-a-jwt",
        "a.b.c",
        _hs256_with_public_key(),
        jwt.encode(claims, None, algorithm="none"),
        token(key=OTHER_KEY),
        token(kid="k9"),
        with_({"kid": ""}),
        with_({"crit": ["exp"], "exp": 1}),
        with_({"crit": []}),
        *(with_(aud=v) for v in (..., None, "", 5, [], [PUBLIC_URL], [PUBLIC_URL, 5], {})),
        *(with_(aud=v) for v in (f"{PUBLIC_URL}/", PUBLIC_URL.upper(), ["x", PUBLIC_URL])),
        *(with_(iss=v) for v in (..., None, "", 5, f"{ISSUER}/", [ISSUER])),
        *(with_(exp=v) for v in (..., None, now - 1000, now - 5, now + 60.7, "soon", [], 1e300)),
        *(with_(iat=v) for v in (..., None, now + 20, now + 60, now - 10**6, "now", {}, -1)),
        *(with_(nbf=v) for v in (None, now + 20, now + 60, now - 60, "now")),
        *(with_(jti=v) for v in (None, 5, "x")),
        *(
            with_(sub=v)
            for v in (..., None, "", 5, "alice", ALICE.upper(), "00u-stranger", "é" * 80)
        ),
        *(with_(scope=v) for v in (..., None, "", "profile", "tickets:write", 5, ["tickets:read"])),
        with_(scope="tickets:read\u2003x"),
        with_(scope=" \ttickets:read\n"),
        *(with_(scope=..., scp=v) for v in ("tickets:read", ["tickets:read", 5], [], {}, None)),
        with_(scope="profile", scp=["tickets:read"]),
        *(with_(sub=ALICE, client_id=c) for c in (ALICE, "", 5, ...)),
        *(with_(client_id=..., **{name: ALICE}) for name in ("azp", "cid", "appid")),
        with_(client_id="other", azp=ALICE),
        *(with_(idtyp=v) for v in ("app", "user")),
        *(with_(gty=v) for v in ("client-credentials", "password")),
        *(with_(sub=ROBOT, client_id=c) for c in (ROBOT, "other")),
        with_(sub=BOB),
    ]
    read = tool(1, "get_ticket", '{"number":"INC0010002"}')
    write = tool(2, "update_ticket", '{"mode":"dry_run","number":"INC0010001","work_note":"x"}')
    listing = request(3, "tools/list", {"_meta": ENVELOPE})
    posts = []
    for bearer in tokens:
        posts.append(Post(read, ordinary(bearer=bearer)))
        posts.append(Post(write, ordinary(bearer=bearer)))
        posts.append(routed(listing, bearer))
        posts.append(
            routed(
                write.replace('"arguments"', f'"_meta":{json.dumps(ENVELOPE)},"arguments"'), bearer
            )
        )
    for value in (
        f"bearer {good}",
        f"BEARER {good}",
        good,
        f"Basic {good}",
        "Bearer",
        f"Bearer\t{good}",
    ):
        posts.append(Post(read, [HOST, JSON, ACCEPT, ("Authorization", value)]))
    posts.append(Post(read, [HOST, JSON, ACCEPT]))
    compare(pair, posts)


def test_every_path_and_http_method_is_answered_alike(pair: list[Remote]) -> None:
    posts = [
        Post(b"", [*ordinary(version), ("Origin", origin)], method, path)
        for method in ("GET", "PUT", "DELETE", "OPTIONS", "PATCH")
        for path in ("/mcp", "/", "/nothing", "/mcp/x", "/MCP", "/approve")
        for version in (None, "2026-07-28")
        for origin in ("http://localhost:5", "https://evil.example.test")
    ]
    posts += [
        Post(b"", [HOST], "GET", path)
        for path in (METADATA, "/.well-known/oauth-protected-resource", "/mcp", "/x")
    ]
    posts += [
        Post(b"", [HOST, ("Origin", "https://app.example.test")], "GET", METADATA),
        Post(b"x", ordinary(), "POST", METADATA),
    ]
    compare(pair, posts)


def test_a_body_that_is_too_long_is_refused_alike(pair: list[Remote]) -> None:
    longest = 4 * 1024 * 1024
    for length, status in ((longest, 400), (longest + 1, 413)):
        for server in pair:
            (got,) = answers(server, [Post(b" " * length, ordinary())])
            assert got["status"] == status, server.language


def test_a_subscription_opens_alike(pair: list[Remote]) -> None:
    wanted = {"notifications": {"toolsListChanged": True, "resourceSubscriptions": ["a:b"]}}
    post = routed(request("s", "subscriptions/listen", {**wanted, "_meta": ENVELOPE}))
    seen = []
    for server in pair:
        connection = server.connect()
        headers = {**dict(post.headers), "Accept": "application/json, text/event-stream"}
        connection.request("POST", "/mcp", post.body, headers)
        response = connection.getresponse()
        first = b"".join(response.readline() for _ in range(3))
        assert first.startswith(b"event: message\r\ndata: ")
        kept = ("content-type", "cache-control", "x-accel-buffering")
        event = json.loads(first.split(b"data: ")[1])
        seen.append((response.status, {k: response.getheader(k) for k in kept}, event))
        response.close()  # which holds the socket too
        connection.close()
    assert seen[0] == seen[1]


# --- the Go server by itself ----------------------------------------------------------------


def _grow(folder: Path, keys: str, settings: Mapping[str, str]) -> Iterator[Remote]:
    server = Remote("go", folder, keys, settings)
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def pg_settings() -> Iterator[dict[str, str]]:
    schema = f"t_{secrets.token_hex(6)}"
    yield {"TICKET_MCP_STATE_URL": PG_URL, "TICKET_MCP_STATE_SCHEMA": schema}
    with connect() as conn:
        conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=needs_postgres)])
def go(request: pytest.FixtureRequest, tmp_path: Path, keys_url: str) -> Iterator[Remote]:
    settings: dict[str, str] = {}
    if request.param == "postgres":
        settings = request.getfixturevalue("pg_settings")
        done = subprocess.run(
            [*COMMANDS["go"], "state", "migrate"], env={**os.environ, **settings}, check=False
        )
        assert done.returncode == 0
    yield from _grow(tmp_path / "go", keys_url, settings)


def test_sixteen_sessions_at_once_leave_one_unbroken_audit_chain(go: Remote) -> None:
    """The gate of slice 2. Each session is the SDK's own client; the calls also write."""
    calls = 12

    async def session(n: int) -> None:
        bearer = token((ALICE, BOB)[n % 2], "tickets:read tickets:write")
        headers = {"Authorization": f"Bearer {bearer}"}
        url = f"http://127.0.0.1:{go.port}/mcp"
        async with (
            httpx2.AsyncClient(headers=headers, timeout=WAIT_SECONDS) as http_client,
            Client(streamable_http_client(url, http_client=http_client)) as client,
        ):
            for call in range(calls):
                name, arguments = "search_tickets", {"text": "vpn"}
                if n % 2 == 0 and call % 3 == 0:
                    name = "update_ticket"
                    arguments = {
                        "mode": "dry_run",
                        "number": "INC0010001",
                        "work_note": f"session {n}, call {call}",
                    }
                result = await client.call_tool(name, arguments)
                assert not result.is_error, result.content

    async def everyone() -> None:
        async with asyncio.TaskGroup() as group:
            for n in range(16):
                group.create_task(session(n))

    asyncio.run(everyone())
    code, said = go.run("audit", "verify")
    assert (code, f"{16 * calls} entries" in said) == (0, True), said
    go.language = "python"  # and the other server's command says the same of it
    assert go.run("audit", "verify") == (code, said)


def test_a_program_signs_in_with_its_own_credentials(go: Remote) -> None:
    """The SDK's client signs in with client credentials at a stand-in authorization server,
    asks the Go server, and is taken for the program the scope file names."""
    granted: list[str] = []
    authorization = httpx2.ASGITransport(app=_authorization_server(granted))
    direct = httpx2.AsyncHTTPTransport()

    class Network(httpx2.AsyncBaseTransport):
        async def handle_async_request(self, sent: httpx2.Request) -> httpx2.Response:
            if sent.url.host != "127.0.0.1":
                return await authorization.handle_async_request(sent)
            sent.url = sent.url.copy_with(port=go.port)
            return await direct.handle_async_request(sent)

    async def work() -> str:
        auth = ClientCredentialsAuth(
            PUBLIC_URL,
            issuer=ISSUER,
            client_id=ROBOT,
            client_secret="not-a-secret",
            scopes=["tickets:read", "tickets:write"],
            http_client_factory=lambda: httpx2.AsyncClient(transport=Network()),
        )
        async with (
            direct,
            httpx2.AsyncClient(transport=Network(), auth=auth) as http_client,
            Client(streamable_http_client(PUBLIC_URL, http_client=http_client)) as client,
        ):
            assert [t.name for t in (await client.list_tools()).tools] == [
                "get_ticket",
                "update_ticket",
            ]
            result = await client.call_tool("get_ticket", {"number": "INC0010001"})
            assert not result.is_error, result.content
            block = result.content[0]
            assert isinstance(block, TextContent)
            return block.text

    assert "INC0010001" in asyncio.run(work())
    assert granted == ["client_credentials"]
    assert "robot" in go.run("audit", "show")[1]


def test_it_answers_what_is_under_way_and_then_stops(tmp_path: Path, keys_url: str) -> None:
    server = Remote("go", tmp_path / "go", keys_url)
    try:
        listen = {"notifications": {}, "_meta": ENVELOPE}
        post = routed(request("s", "subscriptions/listen", listen))
        stream = server.connect()
        headers = {**dict(post.headers), "Accept": "application/json, text/event-stream"}
        stream.request("POST", "/mcp", post.body, headers)
        response = stream.getresponse()
        assert response.readline() == b"event: message\r\n"
        assert server.stop() == 0  # though a subscription was open
        response.read()
        response.close()
        stream.close()
    finally:
        server.close()


SETTINGS: dict[str, tuple[dict[str, str | None], list[str]]] = {
    "nothing set": (
        dict.fromkeys(("TICKET_MCP_PUBLIC_URL", "TICKET_MCP_ISSUER", "TICKET_MCP_JWKS_URL")),
        [],
    ),
    "one missing": ({"TICKET_MCP_ISSUER": ""}, []),
    "a user": ({"TICKET_MCP_USER": "alice"}, []),
    "no subjects": ({"TICKET_MCP_SCOPES": str(ROOT / "config/scopes.toml")}, []),
    "plain http": ({"TICKET_MCP_PUBLIC_URL": "http://mcp.example.test/mcp"}, []),
    "ftp": ({"TICKET_MCP_PUBLIC_URL": "ftp://mcp.example.test/mcp"}, []),
    "other path": ({"TICKET_MCP_PUBLIC_URL": "https://mcp.example.test/api"}, []),
    "query": ({"TICKET_MCP_PUBLIC_URL": "https://mcp.example.test/mcp?x=1"}, []),
    "issuer": ({"TICKET_MCP_ISSUER": "http://idp.example.test"}, []),
    "keys": ({"TICKET_MCP_JWKS_URL": "http://idp.example.test/keys"}, []),
    "algorithms": ({"TICKET_MCP_ALGORITHMS": "RS256, none,HS256"}, []),
    "origin": ({"TICKET_MCP_ALLOWED_ORIGINS": "https://a.example.test/x"}, []),
    "origin's quotes": ({"TICKET_MCP_ALLOWED_ORIGINS": "it's"}, []),
    "port": ({}, ["--port", "70000"]),
    "tools": ({"TICKET_MCP_TOOLS": "no_such_tool"}, []),
    "read only": ({"TICKET_MCP_READ_ONLY": "maybe"}, []),
    "page's client": ({"TICKET_MCP_APPROVAL_CLIENT_ID": " "}, []),
    "page's client, unreadable": ({"TICKET_MCP_APPROVAL_CLIENT_ID": "page\x1b[2J"}, []),
    "page's origin, http": (
        {
            "TICKET_MCP_APPROVAL_CLIENT_ID": "approval-page",
            "TICKET_MCP_APPROVAL_CONNECT_ORIGINS": "https://a.example.test, http://b.example.test",
        },
        [],
    ),
    "page's origin, a path": (
        {
            "TICKET_MCP_APPROVAL_CLIENT_ID": "approval-page",
            "TICKET_MCP_APPROVAL_CONNECT_ORIGINS": "https://a.example.test/token",
        },
        [],
    ),
    "page's origin, no host": (
        {
            "TICKET_MCP_APPROVAL_CLIENT_ID": "approval-page",
            "TICKET_MCP_APPROVAL_CONNECT_ORIGINS": "https://",
        },
        [],
    ),
    "page's origin and no page": (
        {"TICKET_MCP_APPROVAL_CONNECT_ORIGINS": "http://b.example.test"},
        [],
    ),
}


@pytest.mark.parametrize("name", SETTINGS)
def test_unsafe_settings_stop_both_servers_with_the_same_words(
    name: str, tmp_path: Path, keys_url: str
) -> None:
    changes, arguments = SETTINGS[name]
    settings: dict[str, str | None] = {
        "PATH": os.environ.get("PATH", ""),
        "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
        "TICKET_MCP_ISSUER": ISSUER,
        "TICKET_MCP_JWKS_URL": keys_url,
        "TICKET_MCP_SCOPES": str(scopes(tmp_path)),
        "TICKET_MCP_STATE": str(tmp_path / "state.sqlite"),
        **changes,
    }
    env = {key: value for key, value in settings.items() if value is not None}
    said = []
    for language in ("go", "python"):
        done = subprocess.run(
            [*COMMANDS[language], "serve", "--http", *arguments],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            encoding="utf-8",
            timeout=WAIT_SECONDS,
            check=False,
        )
        said.append((done.returncode, done.stdout, done.stderr))
    assert said[0] == said[1]
    assert said[0][0] == 2


# Every setting the Python server reads is in one of these three. The Go server serves
# with these:
SERVED = {
    "TICKET_MCP_PUBLIC_URL",
    "TICKET_MCP_ISSUER",
    "TICKET_MCP_JWKS_URL",
    "TICKET_MCP_ALGORITHMS",
    "TICKET_MCP_ALLOWED_ORIGINS",
    "TICKET_MCP_APPROVAL_CLIENT_ID",
    "TICKET_MCP_APPROVAL_CONNECT_ORIGINS",
    "SLACK_BOT_TOKEN",  # all four or none: see tests/test_go_slack.py
    "SLACK_SIGNING_SECRET",
    "TICKET_MCP_SLACK_CHANNEL",
    "TICKET_MCP_SLACK_TEAM_ID",
    "TICKET_MCP_SCOPES",
    "TICKET_MCP_STATE",
    "TICKET_MCP_STATE_URL",
    "TICKET_MCP_STATE_OWNER_URL",
    "TICKET_MCP_STATE_SCHEMA",
    "TICKET_MCP_TOOLS",
    "TICKET_MCP_READ_ONLY",
    "TICKET_MCP_USER",  # over stdio; refused in remote mode, as by the Python server
    "TICKET_MCP_BACKEND",
    "SERVICENOW_INSTANCE_URL",
    "SERVICENOW_USER",
    "SERVICENOW_PASSWORD",
    "SERVICENOW_AUTH",
    "SERVICENOW_CLIENT_ID",
    "SERVICENOW_CLIENT_SECRET",
    "SERVICENOW_JWT_KEY_FILE",
    "SERVICENOW_JWT_KEY_ID",
    "JIRA_SITE_URL",
    "JIRA_EMAIL",
    "JIRA_API_TOKEN",
    "JIRA_CLOUD_ID",
    "JIRA_TRANSITIONS",
    "ZENDESK_URL",
    "ZENDESK_OAUTH_TOKEN",
    "ZENDESK_CLIENT_ID",
    "ZENDESK_CLIENT_SECRET",
}
# It does not start with one of these, each of a part that it does not have yet:
NOT_PORTED = [
    "TICKET_MCP_TENANTS",
    "TICKET_MCP_TENANT",
    "TICKET_MCP_CIBA_CLIENT_ID",
    "TICKET_MCP_CIBA_CLIENT_SECRET",
    "TICKET_MCP_CIBA_SHOWS_DETAILS",
    "TICKET_MCP_CEDAR_POLICIES",
    "TICKET_MCP_POLICY_ENGINE",
    "TICKET_MCP_TRACING",
]
# And these are read only by a part that one of those above turns on, or by a command.
READ_ONLY_BY = {
    "TICKET_MCP_TRACING": ("OTEL_SERVICE_NAME",),
    "audit checkpoint": ("TICKET_MCP_AUDIT_SIGNING_KEY", "TICKET_MCP_AUDIT_LOG_NAME"),
}


def test_no_setting_of_the_python_server_is_unknown_to_the_go_server() -> None:
    """A setting that was ignored would leave off a protection its operator asked for."""
    setting = re.compile(r'"((?:TICKET_MCP|SLACK|OTEL|SERVICENOW|JIRA|ZENDESK)_[A-Z0-9_]+)"')
    read: set[str] = set()
    for path in (ROOT / "src/ticketmcp").rglob("*.py"):
        read.update(setting.findall(path.read_text(encoding="utf-8")))
    assert len(read) > 40
    part_of_another = tuple(prefix for prefixes in READ_ONLY_BY.values() for prefix in prefixes)
    assert not {
        name for name in read - SERVED - set(NOT_PORTED) if not name.startswith(part_of_another)
    }
    for gate in READ_ONLY_BY:
        assert gate in NOT_PORTED or gate == "audit checkpoint"
    # And each one it serves with, it reads.
    go = "".join(
        path.read_text(encoding="utf-8")
        for path in (ROOT / "internal").rglob("*.go")
        if not path.name.endswith("_test.go")
    )
    assert not {name for name in SERVED if f'"{name}"' not in go}
    done = subprocess.run(
        [*COMMANDS["go"], "audit", "checkpoint"],
        capture_output=True,
        encoding="utf-8",
        timeout=WAIT_SECONDS,
        check=False,
    )
    assert done.returncode == 2
    assert "does not export or sign the log yet" in done.stderr


def test_the_go_server_says_at_startup_what_it_lacks(tmp_path: Path, keys_url: str) -> None:
    """Nobody should take it for the whole server: it says so each time it starts."""
    lacks = [
        "approval by push (CIBA)",
        "tenants",
        "Cedar policies",
        "tracing",
        "signed audit checkpoints",
    ]
    server = Remote("go", tmp_path, keys_url)
    try:
        said = server.log.read_text(encoding="utf-8")
    finally:
        server.close()
    notice = [line for line in said.splitlines() if "not the whole server yet" in line]
    assert len(notice) == 1, said
    assert "level=WARN" in notice[0]
    assert f'lacks="{", ".join(lacks)}"' in notice[0]
    # The README says the same, and each of them is a setting that stops it: see NOT_PORTED.
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert (
        "It does not have these yet: approval by push (CIBA), tenants, Cedar, tracing and "
        "signed checkpoints." in readme
    )
    assert "says so in its log each time it starts" in readme


@pytest.mark.parametrize("name", NOT_PORTED)
def test_a_part_that_is_not_ported_yet_is_refused_not_ignored(
    name: str, tmp_path: Path, keys_url: str
) -> None:
    done = subprocess.run(
        [*COMMANDS["go"], "serve", "--http"],
        env={
            "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
            "TICKET_MCP_ISSUER": ISSUER,
            "TICKET_MCP_JWKS_URL": keys_url,
            "TICKET_MCP_SCOPES": str(scopes(tmp_path)),
            "TICKET_MCP_STATE": str(tmp_path / "state.sqlite"),
            name: "https://x.example.test",
        },
        capture_output=True,
        encoding="utf-8",
        timeout=WAIT_SECONDS,
        check=False,
    )
    assert done.returncode == 2
    assert name in done.stderr
