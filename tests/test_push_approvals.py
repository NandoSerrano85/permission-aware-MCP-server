"""Approval by push (CIBA): the identity provider asks an operator on their own device.

The provider here is a stand-in answering on an in-process transport: it takes the
backchannel request, and answers the token polls as the test tells it to. Nothing leaves
the process, and no real provider is exercised.
"""

from __future__ import annotations

import asyncio
import json
import time
import tomllib
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from conftest import ROOT, Clock
from mcp import Client
from starlette.testclient import TestClient
from test_remote import ALICE, ISSUER, OTHER_KEY, PUBLIC_URL, _key_source, token

from ticketmcp import cli
from ticketmcp.adapters.ciba import GRANT_TYPE, CibaClient, CibaError, CibaSettings
from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import PerThreadState, SqliteState
from ticketmcp.cli import CliError, ciba_settings
from ticketmcp.domain.audit_export import to_ocsf
from ticketmcp.domain.outcomes import was_rejected
from ticketmcp.domain.scopes import ScopeConfigError, ScopePolicy, parse_policy
from ticketmcp.operator import approve
from ticketmcp.push import PushApprovals, push_message
from ticketmcp.remote import JwtVerifier, RemoteConfig, ServiceDirectory, build_http_app
from ticketmcp.server import build_server
from ticketmcp.service import Denied, TicketService

CAROL, DANA = "00u-carol-5b1e", "00u-dana-c4d0"
PUSH_CLIENT = "ticket-mcp-push"
SECRET = "test-client-secret"
NUMBER = "INC0010001"


def _policy(operators: tuple[str, ...] = ("carol",), **extra: Any) -> ScopePolicy:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    raw["users"]["alice"]["subject"] = ALICE
    subjects = {"alice": ALICE, "carol": CAROL, "dana": DANA}
    for name in operators:
        user = raw["users"].setdefault(name, {})
        user.update(subject=subjects[name], may_approve=True, push_approvals=True)
    for name, settings in extra.pop("users", {}).items():
        raw["users"].setdefault(name, {}).update(settings)
    raw.update(extra)
    return parse_policy(raw)


class Provider:
    """The identity provider's discovery, backchannel and token endpoints."""

    def __init__(self) -> None:
        self.started: list[dict[str, str]] = []
        # What each poll is answered with, in order; then "authorization_pending".
        self.answers: list[str | tuple[int, dict[str, Any]]] = []
        self.polls = 0
        self.subject: str | None = None  # None: whoever was asked
        self.id_token: dict[str, Any] = {}
        self.refuse_start: tuple[int, dict[str, Any]] | None = None
        self.discovery: dict[str, Any] = {
            "issuer": ISSUER,
            "backchannel_authentication_endpoint": f"{ISSUER}/bc-authorize",
            "token_endpoint": f"{ISSUER}/oauth/token",
            "backchannel_token_delivery_modes_supported": ["poll"],
        }
        self.asked: dict[str, str] = {}
        self.before_answer: Callable[[], None] | None = None

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json=self.discovery)
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        assert form.pop("client_id") == PUSH_CLIENT
        assert form.pop("client_secret") == SECRET
        if request.url.path == "/bc-authorize":
            if self.refuse_start:
                return httpx.Response(self.refuse_start[0], json=self.refuse_start[1])
            self.started.append(form)
            request_id = f"req-{len(self.started)}"
            hint = form["login_hint"]
            self.asked[request_id] = json.loads(hint)["sub"] if hint.startswith("{") else hint
            return httpx.Response(
                200, json={"auth_req_id": request_id, "expires_in": 300, "interval": 5}
            )
        assert request.url.path == "/oauth/token"
        assert form["grant_type"] == GRANT_TYPE
        self.polls += 1
        answer = self.answers.pop(0) if self.answers else "authorization_pending"
        if isinstance(answer, tuple):
            return httpx.Response(answer[0], json=answer[1])
        if self.before_answer is not None:
            self.before_answer()
        if answer != "approve":
            return httpx.Response(400, json={"error": answer})
        claims: dict[str, Any] = {
            "sub": self.subject or self.asked[form["auth_req_id"]],
            "aud": PUSH_CLIENT,
            **self.id_token,
        }
        return httpx.Response(200, json={"id_token": token(**claims), "access_token": "unused"})


@dataclass
class Push:
    state: SqliteState
    policy: ScopePolicy
    provider: Provider
    clock: Clock
    push: PushApprovals
    jobs: list[Callable[[], None]]
    waits: list[float]
    backend: FakeBackend

    def service(self, user: str = "alice") -> TicketService:
        return TicketService(
            self.backend, self.policy, self.state, user, self.clock, push=self.push
        )

    def preview(
        self, note: str | None = None, state: str | None = "In Progress", user: str = "alice"
    ) -> dict[str, Any]:
        return self.service(user).preview_change(NUMBER, note, state)

    def answer(self) -> None:
        """Run the threads that follow the pushes, to their end."""
        while self.jobs:
            self.jobs.pop(0)()

    def audit(self, outcome: str) -> list[str]:
        return [e.detail for e in self.state.audit_entries() if e.outcome == outcome]


Make = Callable[..., Push]


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Make]:
    states: list[SqliteState] = []

    def build(
        policy: ScopePolicy | None = None,
        *,
        details: bool = False,
        provider: Provider | None = None,
    ) -> Push:
        state = SqliteState(tmp_path / f"push-{len(states)}.sqlite")
        states.append(state)
        policy = policy or _policy()
        provider = provider or Provider()
        clock = Clock()
        clock.now = 1_000_020.0
        jobs: list[Callable[[], None]] = []
        waits: list[float] = []

        def wait(seconds: float) -> bool:
            waits.append(seconds)
            clock.now += seconds
            return False

        settings = CibaSettings(PUSH_CLIENT, SECRET, details)
        ids = JwtVerifier(
            issuer=ISSUER, audience=PUSH_CLIENT, key_source=_key_source, algorithms=["RS256"]
        )
        push = PushApprovals(
            settings,
            CibaClient(settings, ISSUER, PUBLIC_URL, provider.client()),
            policy,
            state,
            ISSUER,
            ids.verify_now,
            clock=clock,
            spawn=jobs.append,
            wait=wait,
        )
        backend = FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json")
        return Push(state, policy, provider, clock, push, jobs, waits, backend)

    yield build
    for state in states:
        state.close()


# --- the whole way through ---


def test_an_approved_push_releases_the_change_to_the_person_it_was_for(make: Make) -> None:
    world = make()
    preview = world.preview()
    change_id = preview["change_id"]
    assert preview["push_sent"] == 1
    assert "commit with the change_id alone" in preview["next_step"]
    assert "approval_token" not in preview
    with pytest.raises(Denied, match="no operator has approved this change yet"):
        world.service().commit_change(change_id, "")

    world.provider.answers = ["authorization_pending", "slow_down", "approve"]
    world.answer()

    assert world.waits == [5, 5, 10]
    pending = world.state.get_pending(change_id)
    assert pending is not None
    assert pending.approved_by == "carol"
    assert world.push.released(pending)
    [request] = world.provider.started
    assert request["binding_message"] == "INC0010001:set:In_Progress:for:alice"
    assert json.loads(request["login_hint"]) == {"format": "iss_sub", "iss": ISSUER, "sub": CAROL}
    assert request["requested_expiry"] == "300"
    assert "authorization_details" not in request
    assert "audience" not in request

    result = world.service().commit_change(change_id, "")
    assert result["written"] is True
    assert result["confirmed"] is True
    assert world.service().commit_change(change_id, "")["repeat"] is True
    assert len(world.audit("push-sent")) == 1


def test_an_old_release_is_said_to_have_expired(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    world.provider.answers = ["approve"]
    world.answer()
    world.clock.now += world.policy.limits.approval_token_minutes * 60
    with pytest.raises(Denied, match="the approval has expired; request a new preview"):
        world.service().commit_change(change_id, "")


def test_each_release_token_needs_the_secret_and_is_for_one_change(make: Make) -> None:
    world = make()
    first = world.push.release_token("chg_one")
    assert first != world.push.release_token("chg_two")
    world.push._settings = CibaSettings(PUSH_CLIENT, "another-secret")
    assert world.push.release_token("chg_one") != first


def test_nobody_else_can_commit_a_released_change(make: Make) -> None:
    erin = {
        "tools": ["update_ticket"],
        "assignment_groups": ["Service Desk"],
        "may_set_states": ["In Progress"],
    }
    world = make(_policy(users={"erin": erin}))
    change_id = world.preview()["change_id"]
    world.provider.answers = ["approve"]
    world.answer()
    with pytest.raises(Denied, match="unknown change id"):
        world.service("erin").commit_change(change_id, "")


def test_a_released_change_altered_in_the_store_is_not_written(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    world.provider.answers = ["approve"]
    world.answer()
    world.state._db.execute(
        "UPDATE pending SET work_note = 'slipped in' WHERE change_id = ?", (change_id,)
    )
    with pytest.raises(Denied):
        world.service().commit_change(change_id, "")
    assert world.backend.get_ticket(NUMBER).state != "In Progress"  # type: ignore[union-attr]


def test_a_change_approved_elsewhere_still_needs_its_token(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    typed = approve(world.state, change_id, "carol", world.policy.limits, world.clock)
    with pytest.raises(Denied, match="was not released by push"):
        world.service().commit_change(change_id, "")
    world.answer()  # the push finds the change decided and stops asking
    assert world.provider.polls == 0
    assert world.service().commit_change(change_id, typed)["written"] is True


def test_the_token_is_still_needed_without_push_approvals(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    world.provider.answers = ["approve"]
    world.answer()
    plain = TicketService(world.backend, world.policy, world.state, "alice", world.clock)
    assert not plain.releases_by_push
    with pytest.raises(Denied, match="approval token is missing"):
        plain.commit_change(change_id, "")


def test_the_tool_takes_a_commit_without_a_token_only_with_push(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    world.provider.answers = ["approve"]
    world.answer()

    async def commit(service: TicketService) -> tuple[bool, str]:
        async with Client(build_server(service)) as client:
            result = await client.call_tool(
                "update_ticket", {"mode": "commit", "change_id": change_id}
            )
            return result.is_error, result.content[0].text  # type: ignore[union-attr]

    plain = TicketService(world.backend, world.policy, world.state, "alice", world.clock)
    failed, text = asyncio.run(commit(plain))
    assert failed
    assert "a commit needs change_id and approval_token" in text
    failed, text = asyncio.run(commit(world.service()))
    assert not failed
    assert json.loads(text)["written"] is True


# --- who is believed ---


@pytest.mark.parametrize(
    "forged",
    [
        {"subject": DANA},
        {"id_token": {"aud": PUBLIC_URL}},
        {"id_token": {"iss": "https://other.example.test"}},
        {"id_token": {"key": OTHER_KEY}},
        {"id_token": {"exp_in": -600}},
    ],
    ids=["another person", "another audience", "another issuer", "another key", "expired"],
)
def test_only_a_valid_id_token_for_the_person_asked_approves(
    make: Make, forged: dict[str, Any]
) -> None:
    provider = Provider()
    provider.subject = forged.get("subject")
    provider.id_token = forged.get("id_token", {})
    provider.answers = ["approve"]
    world = make(provider=provider)
    change_id = world.preview()["change_id"]
    world.answer()
    assert world.state.approvals(change_id) == []
    assert any("ID token is not valid" in d for d in world.audit("refused"))


# --- what is pushed ---


def test_a_note_is_not_pushed_unless_the_app_shows_details(make: Make) -> None:
    world = make()
    result = world.preview("Rebooted the AP.", None)
    assert "push_sent" not in result
    assert world.provider.started == []


def test_the_app_that_shows_details_gets_the_whole_change(make: Make) -> None:
    world = make(details=True)
    note = "Rebooted the AP.\nSecond line."
    change_id = world.preview(note, None)["change_id"]
    [request] = world.provider.started
    assert request["binding_message"] == "INC0010001:see_details:for:alice"
    assert request["audience"] == PUBLIC_URL
    [detail] = json.loads(request["authorization_details"])
    assert detail["type"] == "ticket_change"
    assert detail["change_id"] == change_id
    assert detail["requested_by"] == "alice"
    assert detail["set_state"] is None
    assert detail["work_note"] == note


def test_nothing_is_cut_to_fit_the_binding_message(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    pending = world.state.get_pending(change_id)
    assert pending is not None
    assert push_message(pending, False) is not None
    assert push_message(replace(pending, user="a" * 60), False) is None
    assert push_message(replace(pending, user="zoë"), False) is None
    assert push_message(replace(pending, user="a b"), True) is None
    assert push_message(replace(pending, risk="high"), False) is None
    assert push_message(replace(pending, risk="high"), True) is not None


def test_a_high_risk_change_is_pushed_to_others_and_needs_both(make: Make) -> None:
    policy = _policy(("alice", "carol", "dana"), approvals={"high_risk_states": ["In Progress"]})
    provider = Provider()
    provider.answers = ["approve", "approve"]
    world = make(policy, details=True, provider=provider)
    change_id = world.preview()["change_id"]
    assert sorted(world.provider.asked.values()) == [CAROL, DANA]
    world.answer()
    pending = world.state.get_pending(change_id)
    assert pending is not None
    assert sorted(world.state.approvals(change_id)) == ["carol", "dana"]
    assert world.push.released(pending)
    assert world.service().commit_change(change_id, "")["written"] is True


def test_the_person_waiting_is_asked_first(make: Make) -> None:
    world = make(_policy(("carol", "dana", "alice")))
    world.preview()
    assert list(world.provider.asked.values()) == [ALICE]


def test_a_provider_that_wants_a_user_name_gets_it(make: Make) -> None:
    world = make(_policy(users={"carol": {"push_login_hint": "carol@example.test"}}))
    world.preview()
    assert world.provider.started[0]["login_hint"] == "carol@example.test"


# --- limits: an agent cannot nag a phone ---


def test_one_unanswered_push_per_operator(make: Make) -> None:
    world = make()
    assert world.preview()["push_sent"] == 1
    assert "push_sent" not in world.preview()
    world.provider.answers = ["approve"]
    world.answer()
    assert world.preview()["push_sent"] == 1


def test_a_few_pushes_a_minute_per_operator(make: Make) -> None:
    world = make()
    sent = []
    for _ in range(4):
        sent.append(world.preview().get("push_sent", 0))
        world.provider.answers = ["expired_token"]
        now = world.clock.now
        world.answer()
        world.clock.now = now
    assert sent == [1, 1, 0, 0]
    world.clock.now += 60
    assert world.preview()["push_sent"] == 1


def test_a_few_pushes_a_minute_for_one_requester(make: Make) -> None:
    world = make(_policy(("carol", "dana", "alice")))
    sent = [world.preview().get("push_sent", 0) for _ in range(4)]
    assert sent == [1, 1, 1, 0]


def test_a_rejection_closes_the_change_and_pauses_pushes(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    world.provider.answers = ["access_denied"]
    world.answer()
    for attempt in ("", "anything"):
        with pytest.raises(Denied, match="an operator rejected this change"):
            world.service().commit_change(change_id, attempt)
    with pytest.raises(Exception, match="already approved or committed"):
        approve(world.state, change_id, "carol", world.policy.limits, world.clock)
    assert "push_sent" not in world.preview()
    world.clock.now += 601
    assert world.preview()["push_sent"] == 1


def test_a_rejection_wins_over_an_approval_given_while_it_was_on_its_way(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    typed: list[str] = []

    def meanwhile() -> None:
        typed.append(approve(world.state, change_id, "carol", world.policy.limits, world.clock))

    world.provider.before_answer = meanwhile
    world.provider.answers = ["access_denied"]
    world.answer()
    pending = world.state.get_pending(change_id)
    assert pending is not None
    assert was_rejected(pending.outcome)
    with pytest.raises(Denied, match="an operator rejected this change"):
        world.service().commit_change(change_id, typed[0])
    assert world.backend.get_ticket(NUMBER).state != "In Progress"  # type: ignore[union-attr]


def test_only_answers_and_rejections_count_for_rubber_stamping(make: Make) -> None:
    world = make()
    for answer, seen in (("expired_token", 0), ("approve", 1), ("access_denied", 2)):
        world.preview()
        world.provider.answers = [answer]
        world.answer()
        rows = world.state.reviews(0, "carol")
        assert len(rows) == seen
        world.clock.now += 700
    approved, rejected = sorted(rows, key=lambda r: r.decided_at is None)
    assert approved.shown_at is None  # counted, and not timed
    assert rejected.decided_at is None


def test_an_unwell_provider_is_asked_once_for_a_change(make: Make) -> None:
    provider = Provider()
    provider.refuse_start = (503, {})
    world = make(_policy(("carol", "dana")), provider=provider)
    world.preview()
    assert len(world.audit("push-failed")) == 1
    provider.refuse_start = (400, {"error": "unknown_user_id"})
    world.clock.now += 60
    world.preview()
    assert len(world.audit("push-failed")) == 3  # one operator's fault: the other is asked


def test_an_ignored_push_is_not_a_rejection(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    # Still pending until the request runs out; some providers then say access_denied.
    world.provider.answers = ["authorization_pending"] * 58 + ["access_denied"]
    world.answer()
    pending = world.state.get_pending(change_id)
    assert pending is not None
    assert pending.used_at is None
    assert world.audit("push-expired")
    assert approve(world.state, change_id, "carol", world.policy.limits, world.clock)


def test_polling_stops_when_the_request_runs_out(make: Make) -> None:
    world = make()
    world.preview()
    world.answer()
    assert world.provider.polls == 59
    assert "not answered in time" in world.audit("push-expired")[0]


# --- failures approve nothing ---


def test_a_passing_fault_is_retried_and_a_lasting_one_is_not(make: Make) -> None:
    provider = Provider()
    provider.answers = [(503, {}), (503, {}), "approve"]
    world = make(provider=provider)
    change_id = world.preview()["change_id"]
    world.answer()
    assert world.state.approvals(change_id) == ["carol"]

    provider = Provider()
    provider.answers = [(503, {}), (503, {}), (503, {}), "approve"]
    world = make(provider=provider)
    change_id = world.preview()["change_id"]
    world.answer()
    assert world.state.approvals(change_id) == []
    assert "503" in world.audit("push-failed")[0]


@pytest.mark.parametrize(
    "answer",
    ["invalid_grant", (400, {"error": "Not A Code <b>"}), (200, {"access_token": "x"})],
    ids=["refused", "nonsense", "no ID token"],
)
def test_a_refused_poll_is_given_up(make: Make, answer: Any) -> None:
    provider = Provider()
    provider.answers = [answer, "approve"]
    world = make(provider=provider)
    change_id = world.preview()["change_id"]
    world.answer()
    assert provider.polls == 1
    assert world.state.approvals(change_id) == []
    [detail] = world.audit("push-failed")
    assert "<b>" not in detail


def test_a_push_that_cannot_be_sent_leaves_the_preview(make: Make) -> None:
    provider = Provider()
    provider.refuse_start = (400, {"error": "unknown_user_id", "error_description": "carol?"})
    world = make(provider=provider)
    result = world.preview()
    assert "push_sent" not in result
    assert result["change_id"]
    [detail] = world.audit("push-failed")
    assert "400 (unknown_user_id)" in detail
    assert "carol?" not in detail
    provider.refuse_start = None
    world.clock.now += 60
    assert world.preview()["push_sent"] == 1  # the operator was not left marked as asked


def test_a_crash_while_sending_leaves_the_preview(make: Make) -> None:
    world = make()

    class Broken:
        def send(self, pending: Any) -> int:
            raise RuntimeError("boom")

        def release_token(self, change_id: str) -> str:
            return "unused"

    service = TicketService(
        world.backend, world.policy, world.state, "alice", world.clock, push=Broken()
    )
    result = service.preview_change(NUMBER, None, "In Progress")
    assert result["change_id"]
    assert "push_sent" not in result


def test_a_change_about_to_expire_is_not_pushed(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    world.jobs.clear()
    pending = world.state.get_pending(change_id)
    assert pending is not None
    world.clock.now = pending.expires_at - 10
    assert world.push.send(pending) == 0


def test_stopping_the_server_stops_following(make: Make) -> None:
    world = make()
    change_id = world.preview()["change_id"]
    world.push.close()
    world.push._wait = world.push._stopping.wait
    world.answer()
    assert world.provider.polls == 0
    assert world.state.approvals(change_id) == []


def test_push_outcomes_reach_the_export(make: Make) -> None:
    world = make()
    world.preview()
    [sent] = [e for e in world.state.audit_entries() if e.outcome == "push-sent"]
    assert to_ocsf(sent, "log")["status"] == "Success"


def test_following_reuses_its_threads_and_stops_with_the_server(tmp_path: Path) -> None:
    provider = Provider()
    settings = CibaSettings(PUSH_CLIENT, SECRET)
    state = PerThreadState(tmp_path / "threads.sqlite")
    policy = _policy()
    push = PushApprovals(
        settings,
        CibaClient(settings, ISSUER, PUBLIC_URL, provider.client()),
        policy,
        state,
        ISSUER,
        lambda _: None,
        wait=lambda _: False,
    )
    backend = FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json")
    service = TicketService(backend, policy, state, "alice", push=push)  # type: ignore[arg-type]
    for _ in range(2):
        provider.answers = ["expired_token"]
        assert service.preview_change(NUMBER, None, "In Progress")["push_sent"] == 1
        deadline = time.monotonic() + 5
        while push._asked and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not push._asked
    assert len(state._opened) == 2  # this thread's and the one worker's
    push._wait = push._stopping.wait
    push.close()
    state.close()


# --- the provider and the settings ---


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"issuer": "https://other.example.test"}, "another issuer"),
        ({"backchannel_authentication_endpoint": None}, "no backchannel"),
        ({"token_endpoint": "http://idp.example.test/token"}, "must use https"),
        ({"backchannel_token_delivery_modes_supported": ["ping"]}, "poll mode"),
    ],
)
def test_a_provider_that_would_not_be_safe_is_refused(change: dict[str, Any], message: str) -> None:
    provider = Provider()
    provider.discovery.update(change)
    with pytest.raises(CibaError, match=message):
        CibaClient(CibaSettings(PUSH_CLIENT, SECRET), ISSUER, PUBLIC_URL, provider.client())


@pytest.mark.parametrize(
    "settings",
    [
        {"push_approvals": "yes"},
        {"push_approvals": True, "may_approve": False},
        {"push_approvals": True, "subject": None},
        {"push_login_hint": "carol@example.test", "push_approvals": False},
        {"push_login_hint": " "},
    ],
)
def test_the_scope_file_refuses_a_push_it_cannot_send(settings: dict[str, Any]) -> None:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    user = {"subject": CAROL, "may_approve": True, "push_approvals": True, **settings}
    raw["users"]["carol"] = {k: v for k, v in user.items() if v is not None}
    with pytest.raises(ScopeConfigError, match="push"):
        parse_policy(raw)


def test_the_settings_come_from_the_environment() -> None:
    assert ciba_settings({}) is None
    both = {"TICKET_MCP_CIBA_CLIENT_ID": "c", "TICKET_MCP_CIBA_CLIENT_SECRET": "s"}
    found = ciba_settings(both)
    assert found is not None
    assert not found.shows_details
    assert "client_secret" not in repr(found)
    shown = ciba_settings({**both, "TICKET_MCP_CIBA_SHOWS_DETAILS": "1"})
    assert shown is not None
    assert shown.shows_details
    for bad in (
        {"TICKET_MCP_CIBA_CLIENT_ID": "c"},
        {"TICKET_MCP_CIBA_SHOWS_DETAILS": "1"},
        {**both, "TICKET_MCP_CIBA_SHOWS_DETAILS": "maybe"},
    ):
        with pytest.raises(CliError):
            ciba_settings(bad)


# --- the server, wired up ---


def test_the_approval_page_says_what_a_push_did(make: Make) -> None:
    world = make(_policy(("carol", "dana")))
    directory = ServiceDirectory(world.backend, world.policy, world.state, push=world.push)  # type: ignore[arg-type]
    config = RemoteConfig(
        public_url=PUBLIC_URL,
        issuer=ISSUER,
        jwks_url=f"{ISSUER}/jwks",
        approval_client_id="approval-page",
    )
    verifier = JwtVerifier(
        issuer=ISSUER, audience=PUBLIC_URL, key_source=_key_source, algorithms=["RS256"]
    )
    app = TestClient(build_http_app(config, directory, verifier), base_url="http://127.0.0.1:8000")
    bearer = token(CAROL, "tickets:approve", client="approval-page", exp_in=300)

    def view(change_id: str) -> Any:
        answer = app.get(
            f"/approve/api/changes/{change_id}", headers={"authorization": f"Bearer {bearer}"}
        )
        return answer.json()

    assert directory.service_for("alice").releases_by_push
    world.clock.now = time.time()  # the page reads the real clock

    def propose() -> str:
        return str(world.preview()["change_id"])

    released, rejected = propose(), propose()
    assert view(released)["by_push"] is False
    world.provider.answers = ["approve", "access_denied"]
    world.answer()
    assert (view(released)["status"], view(released)["by_push"]) == ("approved", True)
    assert (view(rejected)["status"], view(rejected)["by_push"]) == ("rejected", False)


def _environment(tmp_path: Path, operator: dict[str, str]) -> dict[str, str]:
    scopes = (ROOT / "config/scopes.toml").read_text(encoding="utf-8")
    lines = [
        f'subject = "{CAROL}"',
        "may_approve = true",
        *(f"{k} = {v}" for k, v in operator.items()),
    ]
    path = tmp_path / "scopes.toml"
    path.write_text(scopes + "\n[users.carol]\n" + "\n".join(lines) + "\n", encoding="utf-8")
    return {
        "TICKET_MCP_SCOPES": str(path),
        "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
        "TICKET_MCP_ISSUER": ISSUER,
        "TICKET_MCP_JWKS_URL": f"{ISSUER}/jwks",
        "TICKET_MCP_APPROVAL_CLIENT_ID": "approval-page",
        "TICKET_MCP_CIBA_CLIENT_ID": PUSH_CLIENT,
        "TICKET_MCP_CIBA_CLIENT_SECRET": SECRET,
    }


@pytest.mark.parametrize(
    ("operator", "extra", "message"),
    [
        ({}, {}, "no user in the scope file has push_approvals"),
        (
            {"push_approvals": "true"},
            {"TICKET_MCP_CIBA_CLIENT_ID": "approval-page"},
            "a client of their own",
        ),
        ({"push_approvals": "true"}, {"TICKET_MCP_ISSUER": "https://other.example.test"}, "issuer"),
        ({"push_approvals": "true"}, {}, None),
    ],
    ids=["no operator", "the page's client", "another issuer", "starts"],
)
def test_a_server_starts_with_push_only_when_it_could_work(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operator: dict[str, str],
    extra: dict[str, str],
    message: str | None,
) -> None:
    provider = Provider()
    stand_in = provider.client()
    monkeypatch.setattr(cli.httpx, "Client", lambda **_: stand_in)
    env = {**_environment(tmp_path, operator), **extra}
    state = SqliteState(tmp_path / "state.sqlite")
    with ExitStack() as cleanup:
        cleanup.callback(state.close)
        config = cli.remote_config("127.0.0.1", 8000, env)

        def build() -> Any:
            return cli._http_app(config, env, lambda: state, cleanup)

        if message is None:
            assert build() is not None
        else:
            with pytest.raises(CliError, match=message):
                build()


def test_push_needs_remote_mode(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    monkeypatch.setenv("TICKET_MCP_CIBA_CLIENT_ID", "c")
    monkeypatch.setenv("TICKET_MCP_CIBA_CLIENT_SECRET", "s")
    assert cli.main(["serve"]) == cli.EXIT_ERROR
    assert "push approvals need remote mode" in capsys.readouterr().err
