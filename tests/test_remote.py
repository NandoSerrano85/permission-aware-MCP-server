"""Remote mode: Streamable HTTP with OAuth access tokens.

Requests are sent as a 2026-07-28 client sends them, to the real ASGI app, with tokens
signed by a key made for the test. Nothing leaves the process.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import tomllib
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import RSAAlgorithm
from starlette.testclient import TestClient

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import PerThreadState, SqliteState
from ticketmcp.cli import main
from ticketmcp.domain.audit import first_problem
from ticketmcp.domain.scopes import ScopeConfigError, ScopePolicy, parse_policy
from ticketmcp.operator import approve
from ticketmcp.remote import (
    JwtVerifier,
    RemoteConfig,
    RemoteConfigError,
    ServiceDirectory,
    build_http_app,
    jwks_key_source,
)

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_URL = "http://127.0.0.1:8000/mcp"
ISSUER = "https://idp.example.test"
ALICE, BOB = "00u-alice-7f3a", "00u-bob-91c2"
META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _policy() -> ScopePolicy:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    raw["users"]["alice"]["subject"] = ALICE
    raw["users"]["bob"]["subject"] = BOB
    return parse_policy(raw)


def _key_source(token: str) -> Any:
    if jwt.get_unverified_header(token).get("kid") != "k1":
        raise jwt.PyJWKClientError("unknown key")
    return KEY.public_key()


def token(
    sub: str | None = ALICE,
    scope: str = "tickets:read",
    *,
    aud: str = PUBLIC_URL,
    iss: str = ISSUER,
    exp_in: int = 300,
    key: Any = KEY,
    alg: str = "RS256",
    kid: str = "k1",
    drop: tuple[str, ...] = (),
    client: str = "test-client",
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": iss,
        "aud": aud,
        "sub": sub,
        "iat": now,
        "exp": now + exp_in,
        "scope": scope,
        "client_id": client,
    }
    for name in drop:
        claims.pop(name)
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


def _hs256_with_public_key() -> str:
    """The classic confusion attack, built by hand: PyJWT will not sign it."""

    def part(data: dict[str, Any]) -> bytes:
        raw = json.dumps(data, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=")

    now = int(time.time())
    signing_input = (
        part({"alg": "HS256", "typ": "JWT", "kid": "k1"})
        + b"."
        + part(
            {
                "iss": ISSUER,
                "aud": PUBLIC_URL,
                "sub": ALICE,
                "iat": now,
                "exp": now + 300,
                "scope": "tickets:read",
            }
        )
    )
    secret = KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    mac = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return (signing_input + b"." + base64.urlsafe_b64encode(mac).rstrip(b"=")).decode()


class Remote:
    def __init__(self, tmp_path: Path, state: Any = None) -> None:
        self.policy = _policy()
        self.state = state if state is not None else PerThreadState(tmp_path / "state.sqlite")
        self.directory = ServiceDirectory(
            FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json"),
            self.policy,
            self.state,  # type: ignore[arg-type]
        )
        config = RemoteConfig(public_url=PUBLIC_URL, issuer=ISSUER, jwks_url=f"{ISSUER}/jwks")
        verifier = JwtVerifier(
            issuer=ISSUER,
            audience=config.resource,
            key_source=_key_source,
            algorithms=config.algorithms,
        )
        self.app = build_http_app(config, self.directory, verifier)
        self.client = TestClient(self.app, base_url="http://127.0.0.1:8000")
        self._ids = iter(range(1, 10_000))

    def post(
        self,
        method: str,
        params: dict[str, Any],
        bearer: str | None,
        name: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> Any:
        headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": "2026-07-28",
            "mcp-method": method,
            **({"mcp-name": name} if name else {}),
            **({"authorization": f"Bearer {bearer}"} if bearer else {}),
            **(extra or {}),
        }
        body = {
            "jsonrpc": "2.0",
            "id": next(self._ids),
            "method": method,
            "params": {**params, "_meta": META},
        }
        return self.client.post("/mcp", json=body, headers=headers)

    def tools(self, bearer: str) -> list[str]:
        response = self.post("tools/list", {}, bearer)
        assert response.status_code == 200, response.text
        return sorted(tool["name"] for tool in response.json()["result"]["tools"])

    def call(self, bearer: str, tool: str, arguments: dict[str, Any]) -> tuple[bool, Any]:
        response = self.post(
            "tools/call", {"name": tool, "arguments": arguments}, bearer, name=tool
        )
        assert response.status_code == 200, response.text
        result = response.json()["result"]
        text = "".join(block["text"] for block in result["content"])
        return result["isError"], text if result["isError"] else json.loads(text)

    def audit(self) -> list[tuple[str, str, str, str]]:
        return [(e.user, e.tool, e.outcome, e.detail) for e in self.state.audit_entries()]


@pytest.fixture
def remote(tmp_path: Path) -> Iterator[Remote]:
    r = Remote(tmp_path)
    with r.client:
        yield r
    r.state.close()


# --- tokens ---------------------------------------------------------------------------


def test_a_request_without_a_token_gets_a_challenge_naming_the_metadata(remote: Remote) -> None:
    response = remote.post("tools/list", {}, None)
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert "resource_metadata=" in challenge
    assert "oauth-protected-resource" in challenge


def test_the_metadata_names_this_resource_and_its_authorization_server(remote: Remote) -> None:
    response = remote.client.get("/.well-known/oauth-protected-resource/mcp")
    assert response.status_code == 200
    metadata = response.json()
    assert metadata["resource"] == PUBLIC_URL
    assert [url.rstrip("/") for url in metadata["authorization_servers"]] == [ISSUER]
    assert set(metadata["scopes_supported"]) == {"tickets:read", "tickets:write"}


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(token(aud="https://other.example.test/mcp"), id="other audience"),
        pytest.param(token(iss="https://evil.example.test"), id="other issuer"),
        pytest.param(token(exp_in=-3600), id="expired"),
        pytest.param(token(key=OTHER_KEY), id="wrong key"),
        pytest.param(token(kid="k9"), id="unknown key id"),
        pytest.param(token(drop=("sub",)), id="no subject"),
        pytest.param(token(drop=("exp",)), id="no expiry"),
        pytest.param(token(drop=("aud",)), id="no audience"),
        pytest.param(token(sub=""), id="empty subject"),
        pytest.param(_hs256_with_public_key(), id="HS256 signed with the public key"),
        pytest.param(
            jwt.encode(
                {"iss": ISSUER, "aud": PUBLIC_URL, "sub": ALICE, "exp": 2**40, "iat": 1},
                None,
                algorithm="none",
            ),
            id="unsigned",
        ),
        pytest.param(
            token(key=ec.generate_private_key(ec.SECP256R1()), alg="ES256"), id="ES256 other key"
        ),
        pytest.param("not-a-jwt", id="garbage"),
    ],
)
def test_a_bad_token_is_refused(remote: Remote, bad: str) -> None:
    response = remote.post("tools/list", {}, bad)
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


def test_a_token_without_the_read_scope_is_refused(remote: Remote) -> None:
    response = remote.post("tools/list", {}, token(scope="profile"))
    assert response.status_code == 403
    assert "insufficient_scope" in response.headers["www-authenticate"]


def test_scopes_may_come_as_a_list(remote: Remote) -> None:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": PUBLIC_URL, "sub": BOB, "iat": now, "exp": now + 60}
    bearer = jwt.encode({**claims, "scp": ["tickets:read"]}, KEY, "RS256", {"kid": "k1"})
    assert remote.tools(bearer) == ["get_ticket", "search_knowledge", "search_tickets"]


def test_a_key_the_issuer_withdraws_is_not_trusted_for_long(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    served = {"old": KEY}

    class Issuer(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            keys = [
                {**RSAAlgorithm.to_jwk(k.public_key(), as_dict=True), "kid": kid, "use": "sig"}
                for kid, k in served.items()
            ]
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"keys": keys}).encode())

    now = [1000.0]
    clock = SimpleNamespace(monotonic=lambda: now[0])
    for module in ("jwks_client", "jwk_set_cache", "api_jwk"):
        monkeypatch.setattr(f"jwt.{module}.time", clock)
    with HTTPServer(("127.0.0.1", 0), Issuer) as issuer:
        threading.Thread(target=issuer.serve_forever, daemon=True).start()
        verifier = JwtVerifier(
            issuer=ISSUER,
            audience=PUBLIC_URL,
            key_source=jwks_key_source(f"http://127.0.0.1:{issuer.server_port}/keys"),
            algorithms=["RS256"],
        )
        assert verifier.verify_now(token(kid="old")) is not None
        served.clear()
        served["new"] = OTHER_KEY
        now[0] += 301
        assert verifier.verify_now(token(kid="old")) is None
        assert verifier.verify_now(token(kid="new", key=OTHER_KEY)) is not None
        issuer.shutdown()


# --- identity -------------------------------------------------------------------------


def test_each_token_sees_its_own_users_tools(remote: Remote) -> None:
    assert remote.tools(token(ALICE)) == [
        "get_ticket",
        "search_knowledge",
        "search_tickets",
        "update_ticket",
    ]
    assert remote.tools(token(BOB)) == ["get_ticket", "search_knowledge", "search_tickets"]


def test_calls_are_scoped_and_audited_as_the_tokens_user(remote: Remote) -> None:
    is_error, ticket = remote.call(token(BOB), "get_ticket", {"number": "INC0010002"})
    assert not is_error
    assert ticket["ticket"]["number"] == "INC0010002"
    assert remote.audit()[-1][:3] == ("bob", "get_ticket", "allowed")


def test_a_call_refused_for_its_shape_is_audited_as_the_tokens_user(remote: Remote) -> None:
    sent = {"name": "get_ticket", "arguments": ["SECRET"]}
    response = remote.post("tools/call", sent, token(BOB), name="get_ticket")
    assert response.json()["error"]["code"] == -32602
    detail = "refused before reaching a tool: Invalid request parameters"
    assert remote.audit() == [("bob", "get_ticket", "denied", detail)]


def test_a_subject_that_names_no_user_gets_nothing_and_is_audited(remote: Remote) -> None:
    stranger = token("00u-stranger")
    assert remote.tools(stranger) == []
    is_error, message = remote.call(stranger, "get_ticket", {"number": "INC0010001"})
    assert is_error
    user, tool, outcome, _ = remote.audit()[-1]
    assert (user, tool, outcome) == ("unmapped:00u-stranger", "get_ticket", "denied")
    assert "INC0010001" not in message


def test_a_subject_equal_to_a_user_name_is_not_that_user(remote: Remote) -> None:
    assert remote.tools(token("alice")) == []


# --- writes ---------------------------------------------------------------------------

DRY_RUN = {"mode": "dry_run", "number": "INC0010001", "work_note": "checked the VPN logs"}


def test_a_write_without_the_write_scope_gets_a_step_up_challenge(remote: Remote) -> None:
    response = remote.post(
        "tools/call",
        {"name": "update_ticket", "arguments": DRY_RUN},
        token(ALICE),
        name="update_ticket",
    )
    assert response.status_code == 403
    challenge = response.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in challenge
    assert 'scope="tickets:read tickets:write"' in challenge
    assert "resource_metadata=" in challenge
    assert remote.audit()[-1][:3] == ("alice", "update_ticket", "denied")


def test_no_step_up_for_a_user_whose_scope_forbids_writing(remote: Remote) -> None:
    """Asking bob to sign in again for more access would only lead to a refusal."""
    is_error, _ = remote.call(token(BOB), "update_ticket", DRY_RUN)
    assert is_error
    assert remote.audit()[-1][:3] == ("bob", "update_ticket", "denied")


def test_the_service_refuses_a_write_even_without_the_tool_header(remote: Remote) -> None:
    """The challenge relies on Mcp-Name. The refusal does not."""
    response = remote.post(
        "tools/call", {"name": "update_ticket", "arguments": DRY_RUN}, token(ALICE)
    )
    if response.status_code == 200:
        assert response.json()["result"]["isError"]
        assert "tickets:write" in remote.audit()[-1][3]
    else:
        assert response.status_code == 400  # the SDK requires the header
    assert not any(row[2] == "previewed" for row in remote.audit())


def test_a_change_is_bound_to_the_user_whose_token_proposed_it(remote: Remote) -> None:
    writer = token(ALICE, "tickets:read tickets:write")
    is_error, preview = remote.call(writer, "update_ticket", DRY_RUN)
    assert not is_error, preview
    change_id = preview["change_id"]
    approval = approve(remote.state, change_id, "operator", remote.policy.limits, time.time)  # type: ignore[arg-type]

    commit = {"mode": "commit", "change_id": change_id, "approval_token": approval}
    bob_writer = token(BOB, "tickets:read tickets:write")
    is_error, _ = remote.call(bob_writer, "update_ticket", commit)
    assert is_error
    is_error, _ = remote.call(
        token("00u-stranger", "tickets:read tickets:write"), "update_ticket", commit
    )
    assert is_error

    is_error, result = remote.call(writer, "update_ticket", commit)
    assert not is_error, result
    assert remote.audit()[-1][:3] == ("alice", "update_ticket", "committed")


# --- transport ------------------------------------------------------------------------


def test_a_foreign_origin_is_refused(remote: Remote) -> None:
    response = remote.post("tools/list", {}, token(), extra={"origin": "https://evil.example.test"})
    assert response.status_code == 403


def test_a_foreign_host_is_refused(remote: Remote) -> None:
    response = remote.post("tools/list", {}, token(), extra={"host": "evil.example.test"})
    assert response.status_code == 421


CALL = {"name": "get_ticket", "arguments": {"number": "INC0010001"}}


@pytest.mark.parametrize(
    ("change", "headers", "said"),
    [
        ({}, {"mcp-name": "search_tickets"}, "mcp-name header does not match"),
        ({}, {"mcp-method": "tools/list"}, "mcp-method header does not match"),
        ({"params": CALL}, {}, "params._meta must be an object"),
        ({"jsonrpc": "1.0"}, {}, "Body must be a single JSON-RPC request"),
        ({"params": ["SECRET"]}, {}, "Body must be a single JSON-RPC request"),
        ({"params": {**CALL, "_meta": {**META, "progressToken": []}}}, {}, "Invalid request par"),
        ({"jsonrpc": "1.0"}, {"mcp-protocol-version": "2025-11-25"}, "Body must be a single JSON"),
    ],
)
def test_a_call_refused_by_the_transport_is_logged_once(
    remote: Remote, change: dict[str, Any], headers: dict[str, str], said: str
) -> None:
    """Over HTTP the SDK refuses some calls before the server's middleware sees them."""
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {**CALL, "_meta": META},
        **change,
    }
    usual = {
        "accept": "application/json",
        "authorization": f"Bearer {token(BOB)}",
        "mcp-protocol-version": "2026-07-28",
        "mcp-method": "tools/call",
        "mcp-name": "get_ticket",
    }
    response = remote.client.post("/mcp", json=body, headers={**usual, **headers})
    assert response.status_code == 400
    assert response.json()["error"]["message"].startswith(said)
    ((user, tool, outcome, detail),) = remote.audit()
    named = isinstance(body["params"], dict)
    assert (user, tool, outcome) == ("bob", "get_ticket" if named else "(no name)", "denied")
    assert detail.startswith(f"refused before reaching a tool: {said}")


def test_get_is_not_served(remote: Remote) -> None:
    response = remote.client.get("/mcp", headers={"authorization": f"Bearer {token()}"})
    assert response.status_code == 405


def test_headers_that_disagree_with_the_body_are_refused(remote: Remote) -> None:
    response = remote.post(
        "tools/call",
        {"name": "update_ticket", "arguments": DRY_RUN},
        token(ALICE, "tickets:read tickets:write"),
        name="get_ticket",
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020
    assert not any(row[2] == "previewed" for row in remote.audit())


def test_concurrent_users_keep_one_unbroken_audit_chain(remote: Remote) -> None:
    bearers = [token(ALICE), token(BOB)]
    errors: list[BaseException] = []

    def work(bearer: str) -> None:
        try:
            for _ in range(10):
                remote.call(bearer, "search_tickets", {"text": "vpn"})
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(bearers[i % 2],)) for i in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    entries, head = remote.state.audit_snapshot()
    assert len(entries) == 60
    assert first_problem(entries, head) is None


# --- configuration --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"public_url": "http://mcp.example.test/mcp"}, "https"),
        ({"public_url": "https://mcp.example.test/api"}, "end in /mcp"),
        ({"public_url": "https://mcp.example.test/mcp?x=1"}, "query"),
        ({"issuer": "http://idp.example.test"}, "issuer must use https"),
        ({"jwks_url": "http://idp.example.test/keys"}, "JWKS URL must use https"),
        ({"algorithms": ("HS256",)}, "asymmetric"),
        ({"algorithms": ("none",)}, "asymmetric"),
        ({"algorithms": ()}, "at least one"),
        ({"allowed_origins": ("https://app.example.test/path",)}, "scheme and host"),
        ({"port": 0}, "port"),
    ],
)
def test_unsafe_configuration_is_refused(changes: dict[str, Any], message: str) -> None:
    settings: dict[str, Any] = {
        "public_url": "https://mcp.example.test/mcp",
        "issuer": ISSUER,
        "jwks_url": f"{ISSUER}/keys",
        **changes,
    }
    with pytest.raises(RemoteConfigError, match=message):
        RemoteConfig(**settings)


def test_a_public_deployment_checks_its_own_host_and_origin() -> None:
    config = RemoteConfig(
        public_url="https://mcp.example.test/mcp",
        issuer=ISSUER,
        jwks_url=f"{ISSUER}/keys",
        allowed_origins=("https://app.example.test",),
        bind_host="0.0.0.0",  # noqa: S104 - the point of the test
    )
    security = config.transport_security()
    assert security.enable_dns_rebinding_protection
    assert "mcp.example.test" in security.allowed_hosts
    assert "localhost:*" not in security.allowed_hosts
    assert set(security.allowed_origins) == {
        "https://mcp.example.test",
        "https://app.example.test",
    }
    assert config.auth_settings().validate_token_resource is True


def test_the_verifier_refuses_symmetric_algorithms() -> None:
    with pytest.raises(RemoteConfigError):
        JwtVerifier(
            issuer=ISSUER, audience=PUBLIC_URL, key_source=_key_source, algorithms=["HS256"]
        )


def test_subjects_must_be_unique_and_non_empty() -> None:
    base = {"tools": ["get_ticket"], "assignment_groups": ["Service Desk"]}
    with pytest.raises(ScopeConfigError, match="already another user's"):
        parse_policy({"users": {"a": {**base, "subject": "x"}, "b": {**base, "subject": "x"}}})
    with pytest.raises(ScopeConfigError, match="non-empty"):
        parse_policy({"users": {"a": {**base, "subject": " "}}})


def test_serving_over_http_needs_its_settings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("TICKET_MCP_PUBLIC_URL", "TICKET_MCP_ISSUER", "TICKET_MCP_JWKS_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("TICKET_MCP_USER", raising=False)
    assert main(["serve", "--http"]) == 2
    assert "TICKET_MCP_PUBLIC_URL" in capsys.readouterr().err

    monkeypatch.setenv("TICKET_MCP_USER", "alice")
    assert main(["serve", "--http"]) == 2
    assert "not used in remote mode" in capsys.readouterr().err


def test_serving_over_http_needs_a_user_with_a_subject(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("TICKET_MCP_USER", raising=False)
    monkeypatch.setenv("TICKET_MCP_PUBLIC_URL", PUBLIC_URL)
    monkeypatch.setenv("TICKET_MCP_ISSUER", ISSUER)
    monkeypatch.setenv("TICKET_MCP_JWKS_URL", f"{ISSUER}/keys")
    assert main(["serve", "--http"]) == 2
    assert "no user in the scope file has a subject" in capsys.readouterr().err


def test_each_thread_gets_its_own_connection(tmp_path: Path) -> None:
    state = PerThreadState(tmp_path / "s.sqlite")
    seen: list[int] = []

    def grab() -> None:
        seen.append(id(state._current()))

    threads = [threading.Thread(target=grab) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(set(seen)) == 3
    assert isinstance(state._current(), SqliteState)
    state.close()
