"""Programs and unattended sign-ins: the client credentials and enterprise-managed
authorization extensions.

Both are the authorization server's work. These tests cover what the resource server
must still hold to: a program is only what the scope file says is a program, it approves
nothing and nothing it proposes is approved unseen, and only the approval page's own
sign-in approves, whoever else can get a token for the same person.

The SDK's client signs in for real, against a stand-in authorization server. Nothing
leaves the process.
"""

from __future__ import annotations

import asyncio
import json
import time
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx2
import jwt
import pytest
from mcp.client import Client
from mcp.client.oauth import (
    ClientCredentialsAuth,
    GrantContext,
    InMemoryOAuthStore,
    OAuthApp,
    RegisteredClient,
    ServerSettings,
    jwt_bearer,
)
from mcp.client.streamable_http import streamable_http_client
from mcp.types import TextContent
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient
from test_remote import ALICE, ISSUER, KEY, PUBLIC_URL, ROOT, _key_source, token

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import PerThreadState
from ticketmcp.domain.scopes import ScopeConfigError, ScopePolicy, parse_policy
from ticketmcp.operator import set_auto_approval
from ticketmcp.remote import (
    JwtVerifier,
    RemoteConfig,
    ServiceDirectory,
    build_http_app,
)

CAROL = "00u-carol-5b1e"
# The program's client id, which its tokens carry as their subject too (RFC 9068).
ROBOT = "nightly-triage"
PAGE = "approval-page"
EVERYTHING = "tickets:read tickets:write tickets:approve"
LOW_RISK = {"low_risk_priorities": ["1 - Critical", "2 - High", "3 - Moderate", "4 - Low"]}


def _policy(*, service: bool = True) -> ScopePolicy:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    raw["users"]["alice"].update(subject=ALICE, may_approve=True)
    raw["users"]["robot"] = {**raw["users"]["alice"], "subject": ROBOT, "may_approve": False}
    raw["users"]["robot"]["service"] = service
    raw["users"]["carol"] = {"subject": CAROL, "may_approve": True}
    raw["approvals"] = LOW_RISK
    return parse_policy(raw)


class Server:
    def __init__(self, tmp_path: Path, *, service: bool = True) -> None:
        self.policy = _policy(service=service)
        self.state = PerThreadState(tmp_path / "state.sqlite")
        directory = ServiceDirectory(
            FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json"),
            self.policy,
            self.state,  # type: ignore[arg-type]
        )
        config = RemoteConfig(
            public_url=PUBLIC_URL,
            issuer=ISSUER,
            jwks_url=f"{ISSUER}/jwks",
            approval_client_id=PAGE,
        )
        verifier = JwtVerifier(
            issuer=ISSUER,
            audience=config.resource,
            key_source=_key_source,
            algorithms=config.algorithms,
        )
        self.verifier = verifier
        self.app = build_http_app(config, directory, verifier)
        self.directory = directory

    def audit(self) -> list[tuple[str, str, str, str]]:
        return [(e.user, e.tool, e.outcome, e.detail) for e in self.state.audit_entries()]


@pytest.fixture
def server(tmp_path: Path) -> Iterator[Server]:
    s = Server(tmp_path)
    yield s
    s.state.close()


# --- a stand-in authorization server, and the SDK's client --------------------------------


def _authorization_server(granted: list[str]) -> Starlette:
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
        grant = form["grant_type"]
        granted.append(grant)
        if grant == "client_credentials":
            subject = client = ROBOT
        else:
            # An identity provider's assertion for alice, presented by an agent's client.
            assert grant == "urn:ietf:params:oauth:grant-type:jwt-bearer"
            assert form["assertion"] == "assertion-for-alice"
            subject, client = ALICE, "agent-client"
        scope = form.get("scope", "tickets:read")
        return JSONResponse(
            {
                "access_token": token(subject, scope, client=client),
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


class _Network(httpx2.AsyncBaseTransport):
    """The MCP server and the authorization server, each at its own address."""

    def __init__(self, resource: Any, authorization: Any) -> None:
        self._resource = httpx2.ASGITransport(app=resource)
        self._authorization = httpx2.ASGITransport(app=authorization)
        self.bearers: list[str] = []

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        if request.url.host == "127.0.0.1":
            scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
            if scheme == "Bearer":
                self.bearers.append(bearer)
            return await self._resource.handle_async_request(request)
        return await self._authorization.handle_async_request(request)


async def _work(server: Server, network: _Network, auth: httpx2.Auth) -> list[dict[str, Any]]:
    """Read a ticket and preview a change, signed in as ``auth`` signs in."""
    async with (
        server.app.router.lifespan_context(server.app),
        httpx2.AsyncClient(transport=network, auth=auth) as http,
        Client(streamable_http_client(PUBLIC_URL, http_client=http)) as client,
    ):
        results = []
        for tool, arguments in (
            ("get_ticket", {"number": "INC0010001"}),
            (
                "update_ticket",
                {"number": "INC0010001", "mode": "dry_run", "work_note": "Restarted it."},
            ),
        ):
            result = await client.call_tool(tool, arguments)
            assert not result.is_error, result.content
            block = result.content[0]
            assert isinstance(block, TextContent)
            results.append(json.loads(block.text))
        return results


def _robot_auth(network: _Network) -> ClientCredentialsAuth:
    return ClientCredentialsAuth(
        PUBLIC_URL,
        issuer=ISSUER,
        client_id=ROBOT,
        client_secret="not-a-secret",
        scopes=["tickets:read", "tickets:write"],
        http_client_factory=lambda: httpx2.AsyncClient(transport=network),
    )


def test_a_program_signs_in_with_its_own_credentials_and_waits_for_a_person(
    server: Server,
) -> None:
    """Client credentials, end to end. Automatic approval is on and the change is low
    risk, so a person's agent would be given a token; a program is not."""
    set_auto_approval(server.state, True, "carol", time.time)
    granted: list[str] = []
    network = _Network(server.app, _authorization_server(granted))

    ticket, preview = asyncio.run(_work(server, network, _robot_auth(network)))

    assert granted == ["client_credentials"]
    assert ticket["ticket"]["number"] == "INC0010001"
    assert preview["risk"] == "low"
    assert preview["written"] is False
    assert "approval_token" not in preview
    assert [(u, t, o) for u, t, o, _ in server.audit() if t == "update_ticket"] == [
        ("robot", "update_ticket", "previewed")
    ]


def test_an_enterprise_sign_in_uses_the_tools_but_cannot_approve(server: Server) -> None:
    """Enterprise-managed authorization, end to end: the client gets alice's token with
    nobody clicking anything, here even with the approval scope. It reads and proposes as
    alice, and the approval endpoints refuse it."""
    granted: list[str] = []
    network = _Network(server.app, _authorization_server(granted))

    async def assertion(_: GrantContext) -> str:
        return "assertion-for-alice"

    agent = OAuthApp(
        "agent",
        store=InMemoryOAuthStore(),
        server_settings={
            PUBLIC_URL: ServerSettings(
                client=RegisteredClient(
                    issuer=ISSUER, client_id="agent-client", client_secret="not-a-secret"
                ),
                issuer=ISSUER,
                grant=jwt_bearer(assertion),
                scopes=EVERYTHING.split(),
            )
        },
        http_client_factory=lambda: httpx2.AsyncClient(transport=network),
    )

    _ticket, preview = asyncio.run(_work(server, network, agent.auth(PUBLIC_URL, user_id="a")))

    assert granted == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    change_id = preview["change_id"]
    pending = server.state.get_pending(change_id)
    assert pending is not None
    assert pending.user == "alice"
    headers = {"authorization": f"Bearer {network.bearers[-1]}"}
    # Not as a context manager: the transport's lifespan runs only once.
    browser = TestClient(server.app, base_url="http://127.0.0.1:8000")
    path = f"/approve/api/changes/{change_id}"
    for response in (
        browser.get(path, headers=headers),
        browser.post(path, headers=headers, json={"fingerprint": pending.fingerprint}),
        browser.get("/approve/api/overview", headers=headers),
    ):
        assert response.status_code == 403, response.text
        assert "not made by the approval page" in response.json()["error"]
    assert not server.state.approvals(change_id)
    assert any(
        user == "alice" and tool == "approve" and "another client (agent-client)" in detail
        for user, tool, _, detail in server.audit()
    )


# --- which tokens are a program's, and whose approvals count ------------------------------


@pytest.mark.parametrize(
    ("claims", "machine"),
    [
        ({"sub": ROBOT, "client_id": ROBOT}, True),  # RFC 9068
        ({"sub": "abc", "azp": "app-1", "idtyp": "app"}, True),  # Entra
        ({"sub": "c1@clients", "azp": "c1", "gty": "client-credentials"}, True),  # Auth0
        ({"sub": "0oa1", "cid": "0oa1"}, True),  # Okta
        ({"sub": ALICE, "client_id": "agent-client"}, False),
        ({"sub": ALICE}, False),
    ],
)
def test_a_token_issued_to_a_program_is_recognised(
    server: Server, claims: dict[str, Any], machine: bool
) -> None:
    now = int(time.time())
    access = server.verifier.verify_now(_signed({**claims, "iat": now, "exp": now + 60}))
    assert access is not None
    assert access.claims is not None
    assert access.claims["machine"] is machine


@pytest.mark.parametrize("name", ["client_id", "azp", "cid", "appid"])
def test_the_client_is_read_from_the_claim_each_server_uses(server: Server, name: str) -> None:
    now = int(time.time())
    access = server.verifier.verify_now(
        _signed({"sub": CAROL, name: PAGE, "iat": now, "exp": now + 60})
    )
    assert access is not None
    assert access.client_id == PAGE


def _signed(claims: dict[str, Any]) -> str:
    full = {"iss": ISSUER, "aud": PUBLIC_URL, "scope": "tickets:read", **claims}
    return jwt.encode(full, KEY, algorithm="RS256", headers={"kid": "k1"})


def test_a_program_the_scope_file_takes_for_a_person_can_do_nothing(tmp_path: Path) -> None:
    server = Server(tmp_path, service=False)
    access = server.verifier.verify_now(token(ROBOT, "tickets:read tickets:write", client=ROBOT))
    name = server.directory.user_for(access)
    assert name == "unmarked-service:robot"
    with TestClient(server.app, base_url="http://127.0.0.1:8000") as http:
        response = http.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "get_ticket",
                    "arguments": {"number": "INC0010001"},
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                },
            },
            headers={
                "accept": "application/json, text/event-stream",
                "mcp-protocol-version": "2026-07-28",
                "mcp-method": "tools/call",
                "mcp-name": "get_ticket",
                "authorization": f"Bearer {token(ROBOT, client=ROBOT)}",
            },
        )
    assert response.json()["result"]["isError"] is True
    assert [(u, t, o) for u, t, o, _ in server.audit()] == [
        ("unmarked-service:robot", "get_ticket", "denied")
    ]
    server.state.close()


@pytest.mark.parametrize(
    "bearer",
    [
        token(CAROL, "tickets:approve", client="some-agent"),
        token(CAROL, "tickets:approve", client=""),
        # A program cannot approve, even one that claims the page's client id.
        token(PAGE, "tickets:approve", client=PAGE),
    ],
)
def test_only_the_approval_pages_own_sign_in_approves(server: Server, bearer: str) -> None:
    with TestClient(server.app, base_url="http://127.0.0.1:8000") as browser:
        response = browser.get(
            "/approve/api/overview", headers={"authorization": f"Bearer {bearer}"}
        )
        page = token(CAROL, "tickets:approve", client=PAGE)
        allowed = browser.get("/approve/api/overview", headers={"authorization": f"Bearer {page}"})
    assert response.status_code == 403, response.text
    assert allowed.status_code == 200, allowed.text


def test_a_program_cannot_approve_in_an_operators_name(server: Server) -> None:
    """Even with the page's client id and an operator's subject: the token says it is a
    program's."""
    now = int(time.time())
    claims = {"sub": CAROL, "client_id": PAGE, "idtyp": "app", "scope": "tickets:approve"}
    bearer = _signed({**claims, "iat": now, "exp": now + 60})
    with TestClient(server.app, base_url="http://127.0.0.1:8000") as browser:
        response = browser.get(
            "/approve/api/overview", headers={"authorization": f"Bearer {bearer}"}
        )
    assert response.status_code == 403, response.text


@pytest.mark.parametrize(
    ("section", "message"),
    [
        ({"service": "yes"}, "service must be true or false"),
        ({"service": True, "may_approve": True}, "approves nothing"),
        ({"service": True, "slack_user": "U0123ABCD"}, "approves nothing"),
    ],
)
def test_a_service_cannot_be_made_an_operator(section: dict[str, Any], message: str) -> None:
    with pytest.raises(ScopeConfigError, match=message):
        parse_policy({"users": {"robot": section}})
