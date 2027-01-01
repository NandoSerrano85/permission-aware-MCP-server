"""The program as it is released, used as people use it: a process of its own, and the
official MCP client at the other end. What it answers in every case is tested in Go."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import signal
import socket
import sqlite3
import subprocess
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx2
import jwt
import pytest
from conftest import RELEASE_BUILD, ROOT, needs_server
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from mcp.client import Client
from mcp.client.oauth import ClientCredentialsAuth
from mcp.client.streamable_http import streamable_http_client
from mcp.types import TextContent
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

pytestmark = needs_server

WAIT_SECONDS = 30
PUBLIC_URL = "http://127.0.0.1:8000/mcp"
ISSUER = "https://idp.example.test"
ALICE, BOB, ROBOT = "00u-alice-7f3a", "00u-bob-91c2", "nightly-triage"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(subject: str, scope: str, client: str = "test-client") -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": PUBLIC_URL,
        "sub": subject,
        "iat": now,
        "exp": now + 300,
        "scope": scope,
        "client_id": client,
    }
    return jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "k1"})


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
    """The repository's scope file, with a subject for each user, room for many calls and a
    program among the users."""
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


class Remote:
    """The server in remote mode, started as an operator would start it."""

    def __init__(self, folder: Path, keys: str) -> None:
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port: int = free.getsockname()[1]
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "LOGNAME": "operator",
            "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
            "TICKET_MCP_ISSUER": ISSUER,
            "TICKET_MCP_JWKS_URL": keys,
            "TICKET_MCP_SCOPES": str(scopes(folder)),
            "TICKET_MCP_STATE": str(folder / "state.sqlite"),
        }
        log = folder / "server.log"
        with log.open("wb") as said:
            self.process = subprocess.Popen(
                [RELEASE_BUILD, "serve", "--http", "--port", str(self.port)],
                env=self.env,
                cwd=folder,
                stdin=subprocess.DEVNULL,
                stdout=said,
                stderr=said,
            )
        deadline = time.monotonic() + WAIT_SECONDS
        while True:
            assert self.process.poll() is None, log.read_text()
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                break
            assert time.monotonic() < deadline, log.read_text()
            time.sleep(0.05)

    def close(self) -> None:
        self.process.kill()
        self.process.wait()

    def run(self, *arguments: str) -> tuple[int, str]:
        done = subprocess.run(
            [RELEASE_BUILD, *arguments],
            env=self.env,
            capture_output=True,
            encoding="utf-8",
            timeout=WAIT_SECONDS,
            check=False,
        )
        return done.returncode, done.stdout + done.stderr


@pytest.fixture
def remote(tmp_path: Path, keys_url: str) -> Iterator[Remote]:
    server = Remote(tmp_path, keys_url)
    try:
        yield server
    finally:
        server.close()


def test_sixteen_sessions_at_once_leave_one_unbroken_audit_chain(remote: Remote) -> None:
    calls = 12

    async def session(n: int) -> None:
        bearer = token((ALICE, BOB)[n % 2], "tickets:read tickets:write")
        headers = {"Authorization": f"Bearer {bearer}"}
        url = f"http://127.0.0.1:{remote.port}/mcp"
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
    code, said = remote.run("audit", "verify")
    assert (code, f"{16 * calls} entries" in said) == (0, True), said


def authorization_server(granted: list[str]) -> Starlette:
    """Gives the robot a token for its client credentials, and notes each grant."""

    async def metadata(_: Request) -> JSONResponse:
        return JSONResponse(
            {
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token",
                "response_types_supported": ["code"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                ],
            }
        )

    async def issue(request: Request) -> JSONResponse:
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        granted.append(form["grant_type"])
        scope = form.get("scope", "tickets:read")
        return JSONResponse(
            {
                "access_token": token(ROBOT, scope, client=ROBOT),
                "token_type": "Bearer",
                "expires_in": 300,
                "scope": scope,
            }
        )

    return Starlette(
        routes=[
            Route("/.well-known/oauth-authorization-server", metadata),
            Route("/token", issue, methods=["POST"]),
        ]
    )


def test_a_program_signs_in_with_its_own_credentials(remote: Remote) -> None:
    """The client finds the authorization server from the server's answer, signs in there, and
    is taken for the program that the scope file names."""
    granted: list[str] = []
    authorization = httpx2.ASGITransport(app=authorization_server(granted))
    direct = httpx2.AsyncHTTPTransport()

    class Network(httpx2.AsyncBaseTransport):
        async def handle_async_request(self, sent: httpx2.Request) -> httpx2.Response:
            if sent.url.host != "127.0.0.1":
                return await authorization.handle_async_request(sent)
            sent.url = sent.url.copy_with(port=remote.port)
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
            tools = [tool.name for tool in (await client.list_tools()).tools]
            assert tools == ["get_ticket", "update_ticket"]
            result = await client.call_tool("get_ticket", {"number": "INC0010001"})
            assert not result.is_error, result.content
            block = result.content[0]
            assert isinstance(block, TextContent)
            return block.text

    assert "INC0010001" in asyncio.run(work())
    assert granted == ["client_credentials"]
    assert "robot" in remote.run("audit", "show")[1]


def test_it_stops_when_told_to_though_a_subscription_is_open(remote: Remote) -> None:
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    method = "subscriptions/listen"
    body = {"jsonrpc": "2.0", "id": "s", "method": method}
    headers = {
        "Host": "127.0.0.1:8000",
        "Authorization": f"Bearer {token(ALICE, 'tickets:read')}",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": method,
    }
    with httpx2.stream(
        "POST",
        f"http://127.0.0.1:{remote.port}/mcp",
        json={**body, "params": {"notifications": {}, "_meta": meta}},
        headers=headers,
        timeout=WAIT_SECONDS,
    ) as response:
        lines = response.iter_lines()
        assert next(lines) == "event: message"
        remote.process.send_signal(signal.SIGTERM)
        assert remote.process.wait(WAIT_SECONDS) == 0
        list(lines)  # which ends


def test_it_ends_quietly_when_nobody_listens(tmp_path: Path) -> None:
    """A client that closes the server's output, but not its input, while calls are running.
    Left to itself, Go ends a program there and then, with what it was doing half done."""
    process = subprocess.Popen(
        [RELEASE_BUILD, "serve"],
        env={
            "PATH": os.environ.get("PATH", ""),
            "TICKET_MCP_USER": "alice",
            "TICKET_MCP_SCOPES": str(ROOT / "config/scopes.toml"),
            "TICKET_MCP_STATE": str(tmp_path / "state.sqlite"),
        },
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None

    def send(*messages: dict[str, Any]) -> None:
        assert process.stdin is not None
        process.stdin.write(
            b"".join(json.dumps({"jsonrpc": "2.0", **m}).encode() + b"\n" for m in messages)
        )
        process.stdin.flush()

    hello = {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    }
    call = {"name": "get_ticket", "arguments": {"number": "INC0010001"}}
    try:
        send(
            {"id": 0, "method": "initialize", "params": hello},
            {"method": "notifications/initialized"},
        )
        assert process.stdout.readline()
        process.stdout.close()
        send(*({"id": n, "method": "tools/call", "params": call} for n in range(1, 31)))
        assert process.wait(WAIT_SECONDS) == 0
        assert process.stderr.read() == b""
    finally:
        process.kill()
        process.wait()
        process.stderr.close()
        with contextlib.suppress(BrokenPipeError):  # what it never read
            process.stdin.close()
    with contextlib.closing(sqlite3.connect(tmp_path / "state.sqlite")) as db:
        assert db.execute("SELECT DISTINCT outcome FROM audit").fetchall() == [("allowed",)]
