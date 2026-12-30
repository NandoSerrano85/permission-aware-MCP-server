"""Slack approvals: each change that awaits approval is posted to the operators' channel,
and an operator approves it with a signed button press. The token goes to them alone.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import anyio
import httpx
import pytest
from starlette.testclient import TestClient
from test_remote import ISSUER, PUBLIC_URL, ROOT, _key_source

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.slack import (
    APPROVE_ACTION,
    SlackClient,
    SlackError,
    SlackNotifier,
    SlackSettings,
    change_message,
    screen_chunks,
)
from ticketmcp.adapters.state_sqlite import PerThreadState
from ticketmcp.cli import EXIT_ERROR, main
from ticketmcp.domain.scopes import ScopeConfigError, parse_policy
from ticketmcp.operator import set_auto_approval
from ticketmcp.remote import JwtVerifier, RemoteConfig, ServiceDirectory, build_http_app
from ticketmcp.service import TicketService
from ticketmcp.slack_actions import SlackActions, signature_is_valid

SECRET = "slack-signing-secret-for-tests"
TEAM = "T0TEAM001"
CAROL, DANA, ERIN = "U0CAROL01", "U0DANA001", "U0ERIN001"
RESPONSE_URL = "https://hooks.slack.com/actions/T0TEAM001/1/abc"
SETTINGS = SlackSettings(
    bot_token="xoxb-test-token",
    signing_secret=SECRET,
    channel="C0OPS0001",
    team_id=TEAM,
)


def _policy(**approvals: Any) -> Any:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    raw["users"]["alice"]["slack_user"] = "U0ALICE01"
    raw["users"]["alice"]["may_approve"] = True
    raw["users"]["carol"] = {"slack_user": CAROL, "may_approve": True}
    raw["users"]["dana"] = {"slack_user": DANA, "may_approve": True}
    raw["users"]["erin"] = {"slack_user": ERIN}
    if approvals:
        raw["approvals"] = approvals
    return parse_policy(raw)


class SlackStub:
    """Slack's side: records every call, answers as configured."""

    def __init__(self) -> None:
        self.posted: list[dict[str, Any]] = []
        self.responses: list[tuple[str, dict[str, Any]]] = []
        self.ok = True

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if request.url.host == "slack.com":
            assert request.headers["authorization"] == "Bearer xoxb-test-token"
            self.posted.append(body)
            return httpx.Response(200, json={"ok": self.ok, "error": "channel_not_found"})
        self.responses.append((str(request.url), body))
        return httpx.Response(200, text="ok")

    def client(self) -> SlackClient:
        return SlackClient("xoxb-test-token", transport=httpx.MockTransport(self.handler))


def _inline(job: Any) -> None:
    job()


class World:
    def __init__(self, tmp_path: Path, **rules: Any) -> None:
        self.slack = SlackStub()
        self.state = PerThreadState(tmp_path / "state.sqlite")
        self.policy = _policy(**rules)
        self.backend = FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json")
        client = self.slack.client()
        self.notifier = SlackNotifier(client, SETTINGS.channel, self.state, run=_inline)  # type: ignore[arg-type]
        config = RemoteConfig(public_url=PUBLIC_URL, issuer=ISSUER, jwks_url=f"{ISSUER}/jwks")
        verifier = JwtVerifier(
            issuer=ISSUER,
            audience=config.resource,
            key_source=_key_source,
            algorithms=config.algorithms,
        )
        directory = ServiceDirectory(self.backend, self.policy, self.state)  # type: ignore[arg-type]
        actions = SlackActions(SETTINGS, self.policy, self.state, client)  # type: ignore[arg-type]
        self.client = TestClient(
            build_http_app(config, directory, verifier, actions), base_url="http://127.0.0.1:8000"
        )

    def service(self, user: str = "alice") -> TicketService:
        return TicketService(
            self.backend,
            self.policy,
            self.state,  # type: ignore[arg-type]
            user,
            notifier=self.notifier,
        )

    def preview(self, state: str | None = None) -> str:
        result = self.service().preview_change("INC0010001", "Rebooted the AP.", state)
        return str(result["change_id"])

    def button_value(self) -> str:
        actions = next(b for b in self.slack.posted[-1]["blocks"] if b["type"] == "actions")
        return str(actions["elements"][0]["value"])

    def press(
        self,
        member: str,
        value: str | None = None,
        *,
        team: str = TEAM,
        response_url: str = RESPONSE_URL,
        secret: str = SECRET,
        sent_at: int | None = None,
        payload: dict[str, Any] | None = None,
    ) -> httpx.Response:
        if payload is None:
            payload = {
                "type": "block_actions",
                "team": {"id": team},
                "user": {"id": member},
                "response_url": response_url,
                "actions": [{"action_id": APPROVE_ACTION, "value": value or self.button_value()}],
            }
        return self.signed(urlencode({"payload": json.dumps(payload)}).encode(), secret, sent_at)

    def signed(self, body: bytes, secret: str = SECRET, sent_at: int | None = None) -> Any:
        stamp = str(int(time.time()) if sent_at is None else sent_at)
        digest = hmac.new(secret.encode(), b"v0:" + stamp.encode() + b":" + body, hashlib.sha256)
        return self.client.post(
            "/slack/actions",
            content=body,
            headers={
                "content-type": "application/x-www-form-urlencoded",
                "x-slack-request-timestamp": stamp,
                "x-slack-signature": "v0=" + digest.hexdigest(),
            },
        )

    def audit(self) -> list[tuple[str, str, str, str]]:
        return [(e.user, e.session, e.outcome, e.detail) for e in self.state.audit_entries()]


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    w = World(tmp_path)
    with w.client:
        yield w
    w.state.close()


def _texts(message: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") in {"plain_text", "mrkdwn"} and "text" in node:
                found.append(node)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(message["blocks"])
    return found


# --- the channel message ------------------------------------------------------------------


def test_each_change_awaiting_approval_is_posted_with_its_screen(world: World) -> None:
    change_id = world.preview()
    assert len(world.slack.posted) == 1
    message = world.slack.posted[0]
    assert message["channel"] == "C0OPS0001"
    assert message["unfurl_links"] is False
    screen = "\n".join(b["text"]["text"] for b in message["blocks"] if b["type"] == "section")
    assert f"Change      {change_id}" in screen
    assert "Add note    Rebooted the AP." in screen
    assert world.button_value() == f"{change_id}:{world.state.get_pending(change_id).fingerprint}"  # type: ignore[union-attr]


def test_text_the_agent_wrote_is_never_formatted_by_slack(world: World) -> None:
    note = "<!channel> *urgent* <https://evil.example|click here> :rotating_light:"
    world.service().preview_change("INC0010001", note, None)
    message = world.slack.posted[-1]
    texts = _texts(message)
    assert all(t["type"] == "plain_text" for t in texts), "no mrkdwn anywhere"
    assert all(t.get("emoji") is False for t in texts)
    # The screen wraps the note at 64 columns, so look for its start.
    assert any("<!channel> *urgent* <https://evil.example|click" in t["text"] for t in texts)
    assert "<" not in message["text"], "the fallback text is escaped"


def test_a_change_approved_automatically_is_not_posted(tmp_path: Path) -> None:
    w = World(tmp_path, low_risk_priorities=["3 - Moderate"])
    with w.client:
        set_auto_approval(w.state, True, "ops-lead", time.time)
        result = w.service().preview_change("INC0010001", "Rebooted the AP.", None)
        assert "approval_token" in result
        assert w.slack.posted == []
    w.state.close()


def test_a_slack_outage_costs_the_preview_nothing(world: World) -> None:
    world.slack.ok = False
    result = world.service().preview_change("INC0010001", "Rebooted the AP.", None)
    assert result["written"] is False
    assert world.state.get_pending(result["change_id"]) is not None


def test_a_notifier_that_raises_costs_the_preview_nothing(world: World) -> None:
    class Broken:
        def awaiting_approval(self, pending: Any) -> None:
            raise RuntimeError("boom")

    service = TicketService(
        world.backend,
        world.policy,
        world.state,  # type: ignore[arg-type]
        "alice",
        notifier=Broken(),
    )
    assert service.preview_change("INC0010001", "Rebooted the AP.", None)["written"] is False


def test_the_screen_is_split_between_lines_and_loses_nothing() -> None:
    screen = "\n".join(f"line {i:04d} " + "x" * 90 for i in range(100))
    chunks = screen_chunks(screen)
    assert len(chunks) > 1
    assert all(len(chunk) <= 2900 for chunk in chunks)
    assert "\n".join(chunks) == screen
    long_line = "y" * 7000
    assert "".join(screen_chunks(long_line)) == long_line


def test_a_change_too_long_for_slack_has_no_button(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ticketmcp.adapters.slack._MAX_SCREEN_BLOCKS", 0)
    change_id = world.preview()
    message = world.slack.posted[-1]
    assert not any(b["type"] == "actions" for b in message["blocks"])
    assert f"ticket-mcp approve {change_id}" in json.dumps(message)


# --- the signature ------------------------------------------------------------------------


def test_the_signature_must_match_and_be_recent() -> None:
    body, now = b"payload=x", 1_000_000.0
    stamp = "1000000"
    good = "v0=" + hmac.new(SECRET.encode(), b"v0:1000000:" + body, hashlib.sha256).hexdigest()
    assert signature_is_valid(SECRET, stamp, body, good, now)
    assert signature_is_valid(SECRET, stamp, body, good, now + 299)
    assert not signature_is_valid(SECRET, stamp, body, good, now + 301)
    assert not signature_is_valid(SECRET, stamp, body + b"y", good, now)
    assert not signature_is_valid("other", stamp, body, good, now)
    assert not signature_is_valid(SECRET, "soon", body, good, now)
    assert not signature_is_valid(SECRET, stamp, body, "", now)
    assert not signature_is_valid(SECRET, stamp, body, good[:-1] + "\u00e9", now)
    unkeyed = "v0=" + hmac.new(b"", b"v0:1000000:" + body, hashlib.sha256).hexdigest()
    assert not signature_is_valid("", stamp, body, unkeyed, now), "no secret signs nothing"


@pytest.mark.parametrize(
    "stamp",
    ["+1000000", "1_000_000", " 1000000", "1000000\n", "\uff11000000", "0" * 12 + "1000000", ""],
)
def test_a_timestamp_is_digits_and_nothing_else(stamp: str) -> None:
    body = b"payload=x"
    base = b"v0:" + stamp.encode() + b":" + body
    signed = "v0=" + hmac.new(SECRET.encode(), base, hashlib.sha256).hexdigest()
    assert not signature_is_valid(SECRET, stamp, body, signed, 1_000_000.0)


def test_an_unsigned_forged_or_replayed_press_approves_nothing(world: World) -> None:
    change_id = world.preview()
    assert world.press(CAROL, secret="guessed").status_code == 401
    assert world.press(CAROL, sent_at=int(time.time()) - 600).status_code == 401
    assert world.client.post("/slack/actions", content=b"payload={}").status_code == 401
    assert world.state.approvals(change_id) == []
    assert world.slack.responses == []


def test_a_malformed_or_oversized_body_is_refused(world: World) -> None:
    assert world.signed(b"no-payload-here").status_code == 400
    assert world.signed(b"payload=not-json").status_code == 400
    assert world.signed(b"payload=" + b"x" * 70_000).status_code == 413


def test_other_kinds_of_interaction_are_ignored(world: World) -> None:
    response = world.press(CAROL, payload={"type": "view_submission", "response_url": RESPONSE_URL})
    assert response.status_code == 200
    assert world.slack.responses == []


def _press_with(world: World, **parts: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "type": "block_actions",
        "team": {"id": TEAM},
        "user": {"id": CAROL},
        "response_url": RESPONSE_URL,
        "actions": [{"action_id": APPROVE_ACTION, "value": world.button_value()}],
    }
    return {**payload, **parts}


def test_a_press_of_another_button_is_answered_and_does_nothing(world: World) -> None:
    change_id = world.preview()
    other = _press_with(world, actions=[{"action_id": "another", "value": world.button_value()}])
    assert world.press(CAROL, payload=other).status_code == 200
    assert world.press(CAROL, payload=_press_with(world, actions=[])).status_code == 200
    assert world.slack.responses == []
    assert world.state.approvals(change_id) == []


@pytest.mark.parametrize(
    "parts",
    [
        {"type": None},
        {"type": 7},
        {"actions": None},
        {"actions": "ticketmcp_approve"},
        {"actions": {"action_id": APPROVE_ACTION}},
        {"actions": [APPROVE_ACTION]},
        {"response_url": None},
        {"response_url": [RESPONSE_URL]},
        {"team": TEAM},
        {"team": 7},
        {"user": CAROL},
        {"user": [CAROL]},
        {"user": ""},
    ],
)
def test_a_signed_request_of_another_shape_is_refused_and_logged(
    world: World, parts: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    change_id = world.preview()
    with caplog.at_level(logging.WARNING, logger="ticketmcp.slack_actions"):
        assert world.press(CAROL, payload=_press_with(world, **parts)).status_code == 400
    assert [r.getMessage() for r in caplog.records][-1].startswith("Slack action refused: ")
    assert world.button_value() not in caplog.text
    assert world.state.approvals(change_id) == []
    assert world.slack.responses == []
    assert [row for row in world.audit() if row[1] == "slack"] == []


@pytest.mark.parametrize("payload", ["[]", "5", "null", '"block_actions"', "{}"])
def test_a_payload_that_is_no_interaction_is_refused_and_logged(
    world: World, payload: str, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="ticketmcp.slack_actions"):
        assert world.signed(urlencode({"payload": payload}).encode()).status_code == 400
    assert caplog.records[-1].getMessage() == "Slack action refused: not an interaction"


def test_a_payload_nested_too_deeply_is_refused(world: World) -> None:
    def nested(levels: int) -> bytes:
        deep = '{"type": "view_submission", "in": ' + "[" * levels + "]" * levels + "}"
        return urlencode({"payload": deep}).encode()

    assert world.signed(nested(200)).status_code == 200
    assert world.signed(nested(201)).status_code == 400
    assert world.signed(b"payload=" + b"[" * 30_000).status_code == 400


# --- who may press ------------------------------------------------------------------------


@pytest.mark.parametrize(("member", "name"), [(ERIN, "erin"), ("U0STRANGER", "slack:U0STRANGER")])
def test_someone_who_is_not_an_operator_is_refused_privately_and_logged(
    world: World, member: str, name: str
) -> None:
    change_id = world.preview()
    assert world.press(member).status_code == 200
    assert world.state.approvals(change_id) == []
    url, reply = world.slack.responses[-1]
    assert url == RESPONSE_URL
    assert reply == {
        "response_type": "ephemeral",
        "replace_original": False,
        "text": "You are not an operator on this server.",
    }
    assert world.audit()[-1] == (name, "slack", "refused", "slack: not an operator")


def test_a_press_from_another_workspace_is_refused(world: World) -> None:
    change_id = world.preview()
    world.press(CAROL, team="T0OTHER01")
    assert world.state.approvals(change_id) == []
    assert world.audit()[-1][2:] == ("refused", "slack: a press from another Slack workspace")


# --- approving ------------------------------------------------------------------------------


def test_an_operators_press_sends_the_token_to_them_alone_and_updates_the_channel(
    world: World,
) -> None:
    change_id = world.preview()
    assert world.press(CAROL).status_code == 200
    (url, private), (same_url, public) = world.slack.responses
    assert url == same_url == RESPONSE_URL
    assert private["response_type"] == "ephemeral"
    assert private["replace_original"] is False
    token = private["text"].split("`")[1]
    assert "Approved by carol" in private["text"]
    assert public["replace_original"] is True
    assert token not in json.dumps(public), "the channel never sees the token"
    assert not any(b["type"] == "actions" for b in public["blocks"]), "no button once approved"
    assert "Approved by carol" in json.dumps(public)
    result = world.service().commit_change(change_id, token)
    assert result["written"] is True
    assert "approved by carol." in world.backend.notes["INC0010001"][-1]
    assert ("carol", "operator", "approved", f"{change_id} on INC0010001 for 'alice'") in (
        world.audit()
    )


def test_a_change_altered_since_it_was_posted_is_not_approved(world: World) -> None:
    change_id = world.preview()
    world.press(CAROL, f"{change_id}:{'0' * 64}")
    assert world.state.approvals(change_id) == []
    assert world.slack.responses[-1][1]["text"].startswith(
        "Not approved: this change differs from the one you were shown"
    )
    assert world.audit()[-1][1:3] == ("slack", "refused")


def test_a_press_on_an_unknown_change_is_answered(world: World) -> None:
    world.press(CAROL, "chg_gone:abc")
    assert world.slack.responses[-1][1]["text"] == "Not approved: no pending change with this id."
    assert [row for row in world.audit() if row[1] == "slack"] == []


def test_a_copy_of_a_real_press_approves_nothing_more_and_is_logged(world: World) -> None:
    change_id = world.preview()
    value = world.button_value()
    world.press(CAROL, value)
    token_hash = world.state.get_pending(change_id).token_hash
    world.slack.responses.clear()
    for member, name in ((CAROL, "carol"), (CAROL, "carol"), (DANA, "dana")):
        assert world.press(member, value).status_code == 200
        (_, answer) = world.slack.responses.pop()
        assert answer["text"] == "Not approved: this change was already approved or committed."
        assert world.audit()[-1] == (
            name,
            "slack",
            "refused",
            f"slack: {change_id} pressed again; nothing more was approved",
        )
    assert world.state.approvals(change_id) == ["carol"]
    assert world.state.get_pending(change_id).token_hash == token_hash, "no second token"
    # A press that names another change than the one shown is logged as that, and no more.
    world.press(DANA, f"{change_id}:{'0' * 64}")
    assert "differs from the change shown" in world.audit()[-1][3]
    assert sum(1 for row in world.audit() if "pressed again" in row[3]) == 3
    assert sum(1 for row in world.audit() if row[2] == "approved") == 1


def test_a_high_risk_change_takes_two_operators_in_slack(tmp_path: Path) -> None:
    w = World(tmp_path, high_risk_states=["On Hold"])
    with w.client:
        change_id = w.preview(state="On Hold")
        value = w.button_value()
        w.press("U0ALICE01", value)
        assert "you asked for this change" in w.slack.responses[-1][1]["text"]
        w.slack.responses.clear()
        w.press(CAROL, value)
        (_, private), (_, public) = w.slack.responses
        assert "Your approval is recorded (1 of 2)" in private["text"]
        assert any(b["type"] == "actions" for b in public["blocks"]), "still open to others"
        assert "Approved so far: carol." in json.dumps(public)
        w.slack.responses.clear()
        w.press(CAROL, value)
        assert "already approved this change" in w.slack.responses[-1][1]["text"]
        assert w.audit()[-1] == (
            "carol",
            "slack",
            "refused",
            f"slack: {change_id} pressed again; nothing more was approved",
        )
        w.slack.responses.clear()
        w.press(DANA, value)
        (_, private), (_, public) = w.slack.responses
        token = private["text"].split("`")[1]
        assert w.service().commit_change(change_id, token)["written"] is True
    w.state.close()


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.slack.com/actions/x",
        "https://hooks.slack.com.evil.example/x",
        "https://evil.example/x",
        "https://hooks.slack.com:8443/x",
        "https://hooks.slack.com:/x",
        "https://user@hooks.slack.com/x",
        "https://hooks.slack.com@evil.example/x",
        "https://hooks.slac\u212a.com/x",
        "https://hooks.slack.com\n/x",
        " https://hooks.slack.com/x",
        "https://hooks.slack.com/a b",
        "https://[hooks.slack.com/x",
        "https://hooks.slack.com./x",
        "https://hooksxslack.com/x",
        "https://hooks.slackxcom/x",
        "https://hooks.slack.com/x%zz",
        "https://hooks.slack.com/x%2",
        "//hooks.slack.com/x",
        "",
    ],
)
def test_a_press_to_be_answered_anywhere_but_slack_is_refused_before_it_approves(
    world: World, url: str, caplog: pytest.LogCaptureFixture
) -> None:
    change_id = world.preview()
    with caplog.at_level(logging.WARNING, logger="ticketmcp.slack_actions"):
        assert world.press(CAROL, response_url=url).status_code == 400
    assert caplog.records[-1].getMessage() == (
        "Slack action refused: a press to be answered somewhere that is not Slack's"
    )
    assert "evil" not in caplog.text
    assert world.slack.responses == [], "nothing is sent to a URL that is not Slack's"
    assert world.state.approvals(change_id) == [], "and nothing is approved for it"
    assert world.state.get_pending(change_id).token_hash is None
    assert [row for row in world.audit() if row[1] == "slack"] == []
    with pytest.raises(SlackError, match="not Slack's"):
        world.slack.client().respond(url, {"text": "x"})


@pytest.mark.parametrize(
    ("url", "called"),
    [
        ("https://hooks.slack.com/actions/T0TEAM001/1/abc", ""),
        ("HTTPS://HOOKS.SLACK.COM/actions/x", "https://hooks.slack.com/actions/x"),
        ("https://hooks.slack.com/actions/x?a=1&b=%2F", ""),
    ],
)
def test_a_press_is_answered_at_slacks_own_address(world: World, url: str, called: str) -> None:
    change_id = world.preview()
    assert world.press(CAROL, response_url=url).status_code == 200
    assert world.state.approvals(change_id) == ["carol"]
    assert [sent for sent, _ in world.slack.responses] == [called or url] * 2


def _asked(world: World, chunks: Iterator[bytes], headers: dict[str, str]) -> tuple[int, int]:
    """The status a request with this body is answered with, and how many pieces of the
    body were taken to answer it."""
    taken = 0

    async def receive() -> dict[str, Any]:
        nonlocal taken
        chunk = next(chunks, None)
        if chunk is None:
            await anyio.sleep_forever()
        taken += 1
        return {"type": "http.request", "body": chunk, "more_body": True}

    sent: list[dict[str, Any]] = []

    async def send(message: Any) -> None:
        sent.append(dict(message))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/slack/actions",
        "raw_path": b"/slack/actions",
        "root_path": "",
        "query_string": b"",
        "headers": [
            (k.encode(), v.encode()) for k, v in ({"host": "127.0.0.1:8000"} | headers).items()
        ],
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 50000),
    }

    async def ask() -> None:
        with anyio.fail_after(20):  # a server that waited for ever would fail here
            await world.client.app(scope, receive, send)

    anyio.run(ask)
    return next(m for m in sent if m["type"] == "http.response.start")["status"], taken


def test_no_more_of_a_request_is_read_than_a_press_may_be_long(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    megabyte = b"x" * (1 << 20)
    # Sent in pieces with no length given: reading stops at the first piece past the limit.
    assert _asked(world, iter([megabyte] * 200), {}) == (413, 1)
    assert _asked(world, iter([b"x" * 1024] * 200), {}) == (413, 65)
    # A length that is too long is refused without reading any of it.
    assert _asked(world, iter([megabyte] * 200), {"content-length": str(200 << 20)}) == (413, 0)
    said = [record.getMessage() for record in caplog.records if record.levelname == "WARNING"]
    assert said == ["Slack action refused: longer than a press is read"] * 3
    # A body that never ends, or never comes, is given up on.
    monkeypatch.setattr("ticketmcp.slack_actions._BODY_SECONDS", 0.05)
    assert _asked(world, iter([b"payload="]), {}) == (408, 1)
    assert _asked(world, iter([]), {}) == (408, 0)


# --- the client and the settings ------------------------------------------------------------


def test_a_failed_post_names_no_credential() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client = SlackClient("xoxb-secret-value", transport=httpx.MockTransport(down))
    with pytest.raises(SlackError) as raised:
        client.post("C1", {"text": "x"})
    assert "xoxb" not in str(raised.value)
    assert "xoxb" not in repr(SETTINGS)
    assert SECRET not in repr(SETTINGS)


def test_change_message_closes_with_a_line_instead_of_a_button(world: World) -> None:
    change_id = world.preview()
    pending = world.state.get_pending(change_id)
    assert pending is not None
    message = change_message(pending, ["carol"], done="Approved by carol.")
    assert not any(b["type"] == "actions" for b in message["blocks"])
    assert message["blocks"][-1]["elements"][0]["text"] == "Approved by carol."


@pytest.mark.parametrize("member", ["carol", "u0lower", "X0123", "U0", 7])
def test_a_slack_user_must_be_a_member_id(member: Any) -> None:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    raw["users"]["carol"] = {"slack_user": member, "may_approve": True}
    with pytest.raises(ScopeConfigError, match="Slack member id"):
        parse_policy(raw)


def test_two_users_cannot_share_a_slack_member_id() -> None:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    raw["users"]["carol"] = {"slack_user": CAROL}
    raw["users"]["dana"] = {"slack_user": CAROL}
    with pytest.raises(ScopeConfigError, match="already another user's"):
        parse_policy(raw)


def test_slack_settings_must_be_complete_and_need_remote_mode(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(root)
    monkeypatch.setenv("TICKET_MCP_USER", "alice")
    monkeypatch.setenv("TICKET_MCP_BACKEND", "fake")
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test-token")
    for name in ("SLACK_SIGNING_SECRET", "TICKET_MCP_SLACK_CHANNEL", "TICKET_MCP_SLACK_TEAM_ID"):
        monkeypatch.delenv(name, raising=False)
    assert main(["serve"]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "Slack approvals need SLACK_SIGNING_SECRET" in err
    assert "xoxb" not in err
    monkeypatch.setenv("SLACK_SIGNING_SECRET", SECRET)
    monkeypatch.setenv("TICKET_MCP_SLACK_CHANNEL", "C0OPS0001")
    monkeypatch.setenv("TICKET_MCP_SLACK_TEAM_ID", TEAM)
    assert main(["serve"]) == EXIT_ERROR
    assert "Slack approvals need remote mode" in capsys.readouterr().err
