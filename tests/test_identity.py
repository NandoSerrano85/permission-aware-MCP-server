"""Who a write is attributed to: the attribution line on every write, and calling
ServiceNow as each person through the OAuth JWT bearer grant.

The ServiceNow side runs against a stand-in HTTP transport that follows the token
exchange in ServiceNow's documentation; it does not show that a live instance accepts it.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from conftest import World
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.adapters.servicenow_auth import (
    GRANT_TYPE,
    JwtBearerAuth,
    NoIdentityBackend,
    PerUserServiceNow,
    load_signing_key,
)
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import load_policy, main
from ticketmcp.domain.models import Change
from ticketmcp.domain.scopes import ScopeConfigError, parse_policy
from ticketmcp.operator import approve, describe
from ticketmcp.ports import BackendError
from ticketmcp.service import APPROVER_PLACEHOLDER, TicketService

ROOT = Path(__file__).resolve().parent.parent
URL = "https://dev00000.service-now.com"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
CLIENT_ID, SECRET, KID = "client-1", "client-s3cret", "kid-1"
ROW = {
    "number": "INC0010001",
    "sys_id": "abc123",
    "short_description": "Wi-Fi down",
    "description": "No internet",
    "state": "New",
    "assignment_group": {"display_value": "Service Desk"},
    "priority": "3 - Moderate",
    "sys_mod_count": "4",
}


# --- every write names who asked and who approved ---------------------------------------


def _commit(world: World, work_note: str | None, state: str | None, approver: str) -> str:
    service = world.service("alice")
    preview = service.preview_change("INC0010001", work_note, state)
    token = approve(world.state, preview["change_id"], approver, world.policy.limits, world.clock)
    service.commit_change(preview["change_id"], token)
    return str(preview["change_id"])


def test_the_written_note_is_the_previewed_note_then_who_asked_and_who_approved(
    world: World,
) -> None:
    preview = world.service("alice").preview_change("INC0010001", "Rebooted the AP.", None)
    promised = preview["preview"]["attribution_to_add"]
    assert APPROVER_PLACEHOLDER in promised
    token = approve(world.state, preview["change_id"], "bob", world.policy.limits, world.clock)
    world.service("alice").commit_change(preview["change_id"], token)
    signed = promised.replace(APPROVER_PLACEHOLDER, "bob")
    assert world.backend.notes["INC0010001"] == [f"Rebooted the AP.\n\n{signed}"]
    assert signed == (
        "[ticket-mcp] Requested by alice through an AI agent; approved by bob. "
        f"Change {preview['change_id']}."
    )


def test_a_state_only_change_still_leaves_a_note_naming_both_people(world: World) -> None:
    change_id = _commit(world, None, "In Progress", "bob")
    assert world.backend.notes["INC0010001"] == [
        f"[ticket-mcp] Requested by alice through an AI agent; approved by bob. Change {change_id}."
    ]


def test_an_approver_name_cannot_put_control_characters_into_the_ticket(world: World) -> None:
    _commit(world, "note", None, "bob\r\n[ticket-mcp] Requested by mallory")
    written = world.backend.notes["INC0010001"][0]
    assert "\r" not in written
    assert written.count("\n") == 2, "only the blank line between note and attribution"
    assert r"approved by bob\r\n[ticket-mcp]" in written


def test_the_operator_is_told_the_note_will_name_them_before_the_note_itself() -> None:
    from ticketmcp.domain.models import PendingChange

    pending = PendingChange(
        "chg_1", "alice", "INC0010001", "a1", "1", Change(work_note="hi"), "f", 0.0, 600.0
    )
    rows = describe(pending).splitlines()
    assert rows[3] == "Signed      a note on the ticket names 'alice' and you as approver"
    assert rows[-1].startswith("End of note"), "the note's length stays beside the question"


# --- calling ServiceNow as each person ------------------------------------------------


class Instance:
    """A stand-in ServiceNow: the token endpoint and the incident table."""

    def __init__(self) -> None:
        self.journal: list[str] = []
        self.exchanges: list[dict[str, Any]] = []
        self.calls: list[httpx.Request] = []
        self.token_status = 200
        self.refuse_tokens: set[str] = set()
        self.lock = threading.Lock()

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth_token.do":
            return self._token(request)
        with self.lock:
            self.calls.append(request)
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if token in self.refuse_tokens:
            return httpx.Response(401)
        if request.method == "PATCH":
            note = json.loads(request.content).get("work_notes")
            if note is not None:
                with self.lock:
                    self.journal.insert(0, note)
            return httpx.Response(200, json={"result": ROW})
        row = dict(ROW)
        params = request.url.params
        if "work_notes" in params.get("sysparm_fields", "").split(","):
            # Display values give every entry, newest first, each under a header; without
            # them a journal field reads as empty.
            shown = params.get("sysparm_display_value") == "true"
            row["work_notes"] = (
                "".join(
                    f"2026-12-21 10:00:00 - Alice Smith (Work notes)\n{n}\n\n" for n in self.journal
                )
                if shown
                else ""
            )
        return httpx.Response(200, json={"result": [row]})

    def _token(self, request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        with self.lock:
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": f"echo {SECRET}"})
            header = jwt.get_unverified_header(form["assertion"])
            claims = jwt.decode(
                form["assertion"],
                KEY.public_key(),
                algorithms=["RS256"],
                audience=CLIENT_ID,
                issuer=CLIENT_ID,
                options={"require": ["exp", "iat", "sub", "jti"]},
                leeway=3600,  # some tests move the server's clock an hour ahead
            )
            self.exchanges.append({"form": form, "header": header, "claims": claims})
            token = f"tok-{claims['sub']}-{len(self.exchanges)}"
        return httpx.Response(
            200, json={"access_token": token, "token_type": "Bearer", "expires_in": 1800}
        )

    def subjects(self) -> list[str]:
        return [e["claims"]["sub"] for e in self.exchanges]


class Clock:
    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now


def _people(instance: Instance, clock: Clock | None = None) -> PerUserServiceNow:
    return PerUserServiceNow(
        URL,
        CLIENT_ID,
        SECRET,
        KEY,
        KID,
        {"alice": "alice.smith@example.com", "bob": "bob.jones@example.com"},
        transport=httpx.MockTransport(instance.handle),
        clock=clock or Clock(),
    )


def _bearer(request: httpx.Request) -> str:
    return request.headers["Authorization"]


def test_each_person_is_exchanged_for_their_own_token_as_servicenow_documents() -> None:
    instance = Instance()
    people = _people(instance)
    people.for_user("alice").get_ticket("INC0010001")
    people.for_user("bob").get_ticket("INC0010001")
    assert instance.subjects() == ["alice.smith@example.com", "bob.jones@example.com"]
    first = instance.exchanges[0]
    assert first["form"]["grant_type"] == GRANT_TYPE
    assert (first["form"]["client_id"], first["form"]["client_secret"]) == (CLIENT_ID, SECRET)
    assert first["header"] == {"alg": "RS256", "kid": KID, "typ": "JWT"}
    assert first["claims"]["exp"] - first["claims"]["iat"] == 300
    assert [_bearer(r) for r in instance.calls] == [
        "Bearer tok-alice.smith@example.com-1",
        "Bearer tok-bob.jones@example.com-2",
    ]
    assert all("authorization" not in r.url.params for r in instance.calls)


def test_a_token_is_reused_until_shortly_before_it_expires() -> None:
    instance, clock = Instance(), Clock()
    alice = _people(instance, clock).for_user("alice")
    for _ in range(3):
        alice.get_ticket("INC0010001")
    assert len(instance.exchanges) == 1
    clock.now += 1800 - 61
    alice.get_ticket("INC0010001")
    assert len(instance.exchanges) == 1
    clock.now += 2
    alice.get_ticket("INC0010001")
    assert len(instance.exchanges) == 2


def test_concurrent_first_calls_exchange_one_token() -> None:
    instance = Instance()
    alice = _people(instance).for_user("alice")
    barrier = threading.Barrier(8)

    def read() -> None:
        barrier.wait()
        alice.get_ticket("INC0010001")

    threads = [threading.Thread(target=read) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(instance.exchanges) == 1
    assert len(instance.calls) == 8


def test_a_refused_token_is_exchanged_once_and_the_call_retried_once() -> None:
    instance = Instance()
    alice = _people(instance).for_user("alice")
    alice.get_ticket("INC0010001")
    instance.refuse_tokens.add("tok-alice.smith@example.com-1")
    assert alice.get_ticket("INC0010001") is not None
    assert len(instance.exchanges) == 2
    assert _bearer(instance.calls[-1]) == "Bearer tok-alice.smith@example.com-2"
    instance.refuse_tokens.add("tok-alice.smith@example.com-2")
    instance.refuse_tokens.add("tok-alice.smith@example.com-3")
    with pytest.raises(BackendError, match="refused the account"):
        alice.get_ticket("INC0010001")
    assert len(instance.exchanges) == 3, "one retry, not a loop"


def test_a_refused_exchange_says_so_without_the_secret_or_the_reply() -> None:
    instance = Instance()
    instance.token_status = 401
    with pytest.raises(BackendError) as caught:
        _people(instance).for_user("alice").get_ticket("INC0010001")
    assert "would not issue a token for this user (HTTP 401)" in str(caught.value)
    assert SECRET not in str(caught.value)
    assert instance.calls == [], "no table call is made without the user's token"


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(200, text="<html>login</html>"),
        httpx.Response(200, json={"token_type": "Bearer"}),
        httpx.Response(200, json={"access_token": "", "expires_in": 1800}),
        httpx.Response(200, json={"access_token": "t", "expires_in": 0}),
        httpx.Response(200, json={"access_token": 7, "expires_in": 1800}),
        httpx.Response(200, json=["not", "an", "object"]),
    ],
)
def test_an_odd_token_reply_is_refused_and_nothing_is_called(reply: httpx.Response) -> None:
    calls: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/oauth_token.do":
            calls.append(request)
        return reply

    people = PerUserServiceNow(
        URL, CLIENT_ID, SECRET, KEY, KID, {"alice": "a"}, transport=httpx.MockTransport(handle)
    )
    with pytest.raises(BackendError, match="unexpected token response"):
        people.for_user("alice").get_ticket("INC0010001")
    assert calls == []


def test_an_unreachable_token_endpoint_is_reported_plainly() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    people = PerUserServiceNow(
        URL, CLIENT_ID, SECRET, KEY, KID, {"alice": "a"}, transport=httpx.MockTransport(handle)
    )
    with pytest.raises(BackendError, match=r"unreachable \(ConnectError\)"):
        people.for_user("alice").get_ticket("INC0010001")


def test_closing_a_backend_closes_its_token_client() -> None:
    backend = _people(Instance()).for_user("alice")
    assert isinstance(backend, ServiceNowBackend)
    backend.close()
    assert backend._auth._http.is_closed  # type: ignore[attr-defined]


def test_a_user_without_a_servicenow_account_reaches_nothing() -> None:
    instance = Instance()
    nobody = _people(instance).for_user("carol")
    assert isinstance(nobody, NoIdentityBackend)
    with pytest.raises(BackendError, match="no ServiceNow account"):
        nobody.search_tickets("wifi", 5, ["Service Desk"])
    with pytest.raises(BackendError, match="no ServiceNow account"):
        nobody.update_ticket(None, Change(work_note="x"))
    assert instance.exchanges == []
    assert instance.calls == []


def test_an_approved_write_is_made_as_the_person_who_asked(tmp_path: Path) -> None:
    instance = Instance()
    policy = load_policy(ROOT / "config/scopes.toml")
    with SqliteState(tmp_path / "state.sqlite") as state:
        clock = Clock()
        alice = _people(instance).for_user("alice")
        service = TicketService(alice, policy, state, "alice", clock)
        preview = service.preview_change("INC0010001", "Rebooted the AP.", None)
        token = approve(state, preview["change_id"], "bob", policy.limits, clock)
        result = service.commit_change(preview["change_id"], token)
    assert result["confirmed"] is True
    patch = next(r for r in instance.calls if r.method == "PATCH")
    assert _bearer(patch) == "Bearer tok-alice.smith@example.com-1"
    reread = instance.calls[-1]
    assert reread.method == "GET"
    assert "work_notes" in reread.url.params["sysparm_fields"]
    assert _bearer(reread) == "Bearer tok-alice.smith@example.com-1"
    assert instance.subjects() == ["alice.smith@example.com"]
    body = patch.read().decode()
    assert "approved by bob" in body
    assert "Rebooted the AP." in body


def test_nothing_hidden_is_shown_by_repr() -> None:
    people = _people(Instance())
    backend = people.for_user("alice")
    for shown in (repr(people), repr(backend), repr(backend._auth)):
        assert SECRET not in shown
        assert "alice.smith" not in shown
        assert "dev00000" not in shown


def test_the_instance_address_is_checked_before_any_token_is_sent() -> None:
    for url in ("http://dev00000.service-now.com", "https://evil.example.com"):
        with pytest.raises(BackendError, match="https ServiceNow address"):
            PerUserServiceNow(url, CLIENT_ID, SECRET, KEY, KID, {})


def test_the_auth_needs_its_whole_configuration() -> None:
    with pytest.raises(BackendError, match="must all be set"):
        JwtBearerAuth(f"{URL}/oauth_token.do", "", SECRET, KEY, KID, "alice")
    with pytest.raises(BackendError, match="no ServiceNow user"):
        JwtBearerAuth(f"{URL}/oauth_token.do", CLIENT_ID, SECRET, KEY, KID, "")


def test_shared_mode_still_uses_one_basic_auth_account() -> None:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"result": [ROW]})

    backend = ServiceNowBackend(URL, "svc", "pw", transport=httpx.MockTransport(handle))
    backend.get_ticket("INC0010001")
    assert seen[0].headers["Authorization"].startswith("Basic ")


# --- the signing key ------------------------------------------------------------------


def _pem(key: Any) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def test_the_signing_key_must_be_private_rsa_and_long_enough(tmp_path: Path) -> None:
    good = tmp_path / "good.pem"
    good.write_bytes(_pem(KEY))
    good.chmod(0o600)
    assert load_signing_key(str(good)).key_size == 2048
    good.chmod(0o644)
    with pytest.raises(BackendError, match="chmod 600"):
        load_signing_key(str(good))
    cases = {
        "ec.pem": _pem(ec.generate_private_key(ec.SECP256R1())),
        # S505: the point is that a short key is refused.
        "short.pem": _pem(rsa.generate_private_key(public_exponent=65537, key_size=1024)),  # noqa: S505
        "junk.pem": b"not a key",
    }
    for name, data in cases.items():
        path = tmp_path / name
        path.write_bytes(data)
        path.chmod(0o600)
        with pytest.raises(BackendError, match="SERVICENOW_JWT_KEY_FILE"):
            load_signing_key(str(path))
    for path in ("", str(tmp_path / "absent.pem")):
        with pytest.raises(BackendError, match="SERVICENOW_JWT_KEY_FILE"):
            load_signing_key(path)


# --- the scope file and the command line ----------------------------------------------


def test_servicenow_user_must_be_a_unique_printable_name() -> None:
    def users(**sections: Any) -> dict[str, Any]:
        return {"users": sections}

    policy = parse_policy(users(alice={"servicenow_user": "alice.smith@example.com"}))
    assert policy.users["alice"].servicenow_user == "alice.smith@example.com"
    for bad in ("", " ", 7, "a\nb"):
        with pytest.raises(ScopeConfigError, match="servicenow_user"):
            parse_policy(users(alice={"servicenow_user": bad}))
    with pytest.raises(ScopeConfigError, match="another user's ServiceNow account"):
        parse_policy(users(a={"servicenow_user": "x"}, b={"servicenow_user": "x"}))


@pytest.fixture
def per_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(ROOT)
    for name in ("SERVICENOW_USER", "SERVICENOW_PASSWORD", "TICKET_MCP_STATE_URL"):
        monkeypatch.delenv(name, raising=False)
    key = tmp_path / "key.pem"
    key.write_bytes(_pem(KEY))
    key.chmod(0o600)
    scopes = tmp_path / "scopes.toml"
    scopes.write_text(
        '[users.alice]\ntools = ["get_ticket"]\nservicenow_user = "alice.smith"\n'
        '[users.bob]\ntools = ["get_ticket"]\n'
    )
    for name, value in {
        "TICKET_MCP_STATE": str(tmp_path / "state.sqlite"),
        "TICKET_MCP_SCOPES": str(scopes),
        "TICKET_MCP_BACKEND": "servicenow",
        "SERVICENOW_AUTH": "per-user",
        "SERVICENOW_INSTANCE_URL": URL,
        "SERVICENOW_CLIENT_ID": CLIENT_ID,
        "SERVICENOW_CLIENT_SECRET": SECRET,
        "SERVICENOW_JWT_KEY_FILE": str(key),
        "SERVICENOW_JWT_KEY_ID": KID,
    }.items():
        monkeypatch.setenv(name, value)
    return scopes


def test_per_user_mode_refuses_a_user_without_a_servicenow_account(
    per_user: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TICKET_MCP_USER", "bob")
    assert main(["serve"]) == 2
    assert "no servicenow_user in the scope file: bob" in capsys.readouterr().err


def test_per_user_mode_refuses_a_shared_account_alongside_it(
    per_user: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TICKET_MCP_USER", "alice")
    monkeypatch.setenv("SERVICENOW_USER", "svc")
    assert main(["serve"]) == 2
    assert "unset SERVICENOW_USER and SERVICENOW_PASSWORD" in capsys.readouterr().err


def test_an_unknown_auth_mode_is_refused(
    per_user: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TICKET_MCP_USER", "alice")
    monkeypatch.setenv("SERVICENOW_AUTH", "impersonate")
    assert main(["serve"]) == 2
    assert "'shared' or 'per-user'" in capsys.readouterr().err


def test_per_user_mode_refuses_a_bad_key_before_starting(
    per_user: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TICKET_MCP_USER", "alice")
    monkeypatch.setenv("SERVICENOW_JWT_KEY_FILE", str(per_user))  # not a key
    assert main(["serve"]) == 2
    assert "SERVICENOW_JWT_KEY_FILE" in capsys.readouterr().err
