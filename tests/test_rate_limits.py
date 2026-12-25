"""Rate limits shared by every server process, and the ticketing system's Retry-After.

Two complaints from people who run these servers: a limit counted per process lets N
replicas make N times the calls, and one user who trips the ticketing system's limit
stalls everyone on the shared account while each process keeps retrying. Counts and
holds live in the state store, so every process that shares it sees the same ones.
"""

from __future__ import annotations

import tomllib
from email.utils import formatdate
from typing import Any

import httpx
import pytest
from conftest import ROOT, World

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.http import DEFAULT_RETRY_AFTER, retry_after
from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.domain.models import AfterWrite, Change, Ticket
from ticketmcp.domain.scopes import parse_policy
from ticketmcp.operator import approve
from ticketmcp.ports import RateLimitedError
from ticketmcp.service import MAX_HOLD_SECONDS, Denied, TicketService

TICKETS = ROOT / "src/ticketmcp/samples/tickets.json"


def _limits(world: World, **limits: int) -> None:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text())
    raw["users"]["dana"] = raw["users"]["alice"]
    raw["limits"].update(limits)
    world.policy = parse_policy(raw)


def _service(world: World, user: str, account: str = "shared", session: str = "") -> TicketService:
    """A service as one server process would build it; several share one state store."""
    return TicketService(
        world.backend,
        world.policy,
        world.state,
        user,
        world.clock,
        session=session or f"s-{user}",
        account=account,
    )


def _outcomes(world: World) -> list[tuple[str, str]]:
    return [(e.user, e.outcome) for e in world.state.audit_entries()]


class Throttling(FakeBackend):
    """Answers 429 to the next ``throttle`` calls, then answers normally."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.throttle = 0
        self.retry_after = 30.0
        self.calls = 0

    def _check(self) -> None:
        super()._check()
        self.calls += 1
        if self.throttle:
            self.throttle -= 1
            raise RateLimitedError(self.retry_after)


def _throttling(world: World) -> Throttling:
    backend = Throttling.from_file(TICKETS)
    assert isinstance(backend, Throttling)
    world.backend = backend
    return backend


# --- counted once, for every process -------------------------------------------------------


def test_two_processes_share_one_users_limit(world: World) -> None:
    _limits(world, calls_per_minute=4)
    first, second = _service(world, "alice", session="p1"), _service(world, "alice", session="p2")
    for service in (first, second, first, second):
        service.get_ticket("INC0010001")
    with pytest.raises(Denied, match=r"rate limit reached; try again in \d+ seconds"):
        second.get_ticket("INC0010001")
    assert world.state.audit_entries()[-1].detail == "rate limit exceeded"


def test_the_refusal_says_when_the_window_ends_and_the_next_window_is_fresh(
    world: World,
) -> None:
    _limits(world, calls_per_minute=1)
    world.clock.now = 6_000.0 + 45  # 45 s into a window
    alice = _service(world, "alice")
    alice.get_ticket("INC0010001")
    with pytest.raises(Denied, match="try again in 15 seconds"):
        alice.get_ticket("INC0010001")
    world.clock.now += 15
    alice.get_ticket("INC0010001")


def test_all_users_together_have_a_limit(world: World) -> None:
    _limits(world, calls_per_minute=10, all_users_calls_per_minute=3)
    alice, dana = _service(world, "alice"), _service(world, "dana")
    alice.get_ticket("INC0010001")
    dana.get_ticket("INC0010001")
    alice.get_ticket("INC0010001")
    with pytest.raises(Denied, match="the server is at its limit for all users"):
        dana.get_ticket("INC0010001")
    assert world.state.audit_entries()[-1].detail == "limit for all users exceeded"


def test_a_user_over_their_own_limit_does_not_use_up_everyones(world: World) -> None:
    _limits(world, calls_per_minute=2, all_users_calls_per_minute=3)
    alice, dana = _service(world, "alice"), _service(world, "dana")
    alice.get_ticket("INC0010001")
    alice.get_ticket("INC0010001")
    for _ in range(5):
        with pytest.raises(Denied, match="rate limit reached"):
            alice.get_ticket("INC0010001")
    dana.get_ticket("INC0010001")


def test_malformed_calls_count_too(world: World) -> None:
    _limits(world, calls_per_minute=2)
    alice = _service(world, "alice")
    alice.reject("get_ticket", {}, "missing number")
    alice.reject("get_ticket", {"number": 7}, "number must be a string")
    with pytest.raises(Denied, match="rate limit reached"):
        alice.get_ticket("INC0010001")


# --- the ticketing system's Retry-After -------------------------------------------------------


def test_calls_refused_for_their_shape_use_up_only_their_own_users_limit(world: World) -> None:
    _limits(world, calls_per_minute=2, all_users_calls_per_minute=4)
    for _ in range(20):
        _service(world, "alice").reject_malformed(None, {}, "Parse error")
    with pytest.raises(Denied, match="rate limit reached"):
        _service(world, "alice").get_ticket("INC0010001")
    _service(world, "bob").get_ticket("INC0010002")


def test_a_429_holds_the_shared_account_for_every_process(world: World) -> None:
    _limits(world)
    backend = _throttling(world)
    backend.throttle = 1
    alice, dana = _service(world, "alice"), _service(world, "dana", session="other-process")
    with pytest.raises(Denied, match="rate limiting requests; try again in 30 seconds"):
        alice.get_ticket("INC0010001")
    assert world.state.audit_entries()[-1].outcome == "error"
    assert "account held for 30 s" in world.state.audit_entries()[-1].detail
    calls = backend.calls
    world.clock.now += 10
    with pytest.raises(Denied, match="asked for a pause; try again in 20 seconds"):
        dana.get_ticket("INC0010001")
    assert backend.calls == calls, "nobody calls the account while it is held"
    world.clock.now += 20
    dana.get_ticket("INC0010001")


def test_in_per_user_mode_a_429_holds_only_that_persons_account(world: World) -> None:
    _limits(world)
    backend = _throttling(world)
    backend.throttle = 1
    alice = _service(world, "alice", account="user:alice")
    dana = _service(world, "dana", account="user:dana")
    with pytest.raises(Denied, match="rate limiting"):
        alice.get_ticket("INC0010001")
    dana.get_ticket("INC0010001")
    with pytest.raises(Denied, match="asked for a pause"):
        alice.get_ticket("INC0010001")


@pytest.mark.parametrize(("asked", "held"), [(0.0, 1), (0.2, 1), (99_999.0, MAX_HOLD_SECONDS)])
def test_a_hold_is_at_least_a_second_and_at_most_the_cap(
    world: World, asked: float, held: int
) -> None:
    backend = _throttling(world)
    backend.throttle, backend.retry_after = 1, asked
    with pytest.raises(Denied, match=f"try again in {held} seconds"):
        _service(world, "alice").get_ticket("INC0010001")
    assert world.state.held_until("account:shared") == world.clock() + held


def test_a_throttled_write_writes_nothing_and_is_not_read_back(world: World) -> None:
    class ThrottlesWrites(FakeBackend):
        reads_back = 0

        def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
            raise RateLimitedError(30.0)

        def read_back(self, ticket: Ticket, marker: str) -> AfterWrite | None:
            ThrottlesWrites.reads_back += 1
            return super().read_back(ticket, marker)

    world.backend = ThrottlesWrites.from_file(TICKETS)
    alice = _service(world, "alice")
    preview = alice.preview_change("INC0010001", "Rebooted the AP.", None)
    token = approve(world.state, preview["change_id"], "bob", world.policy.limits, world.clock)
    with pytest.raises(Denied, match=r"nothing was written\. Wait 30 seconds") as first:
        alice.commit_change(preview["change_id"], token)
    assert ThrottlesWrites.reads_back == 0
    assert world.backend.notes == {}
    assert world.state.held_until("account:shared") == world.clock() + 30
    world.clock.now += 31
    with pytest.raises(Denied) as again:
        alice.commit_change(preview["change_id"], token)
    assert str(again.value) == str(first.value), "a repeat gets the same answer"


def test_a_429_on_the_read_back_holds_the_account_and_leaves_the_write_unconfirmed(
    world: World,
) -> None:
    class ThrottlesReadBack(FakeBackend):
        def read_back(self, ticket: Ticket, marker: str) -> AfterWrite | None:
            raise RateLimitedError(12.0)

    world.backend = ThrottlesReadBack.from_file(TICKETS)
    alice = _service(world, "alice")
    preview = alice.preview_change("INC0010001", "Rebooted the AP.", None)
    token = approve(world.state, preview["change_id"], "bob", world.policy.limits, world.clock)
    result = alice.commit_change(preview["change_id"], token)
    assert result["confirmed"] is False
    assert world.state.held_until("account:shared") == world.clock() + 12


# --- ServiceNow's 429 ------------------------------------------------------------------------


def test_servicenow_429_becomes_a_rate_limited_error_with_its_retry_after() -> None:
    backend = ServiceNowBackend(
        "https://dev00000.service-now.com",
        "svc_user",
        "s3cret-pass",
        transport=httpx.MockTransport(
            lambda r: httpx.Response(
                429,
                headers={"Retry-After": "42"},
                json={"error": {"message": "Rate limit exceeded"}},
            )
        ),
    )
    with pytest.raises(RateLimitedError) as raised:
        backend.get_ticket("INC0010001")
    assert raised.value.retry_after == 42.0
    assert "s3cret" not in str(raised.value)


@pytest.mark.parametrize(
    ("header", "seconds"),
    [
        ("42", 42.0),
        (" 7 ", 7.0),
        ("1.5", 1.5),
        ("-5", 0.0),
        (None, DEFAULT_RETRY_AFTER),
        ("", DEFAULT_RETRY_AFTER),
        ("soon", DEFAULT_RETRY_AFTER),
        ("nan", DEFAULT_RETRY_AFTER),
        (formatdate(1_000_090.0, usegmt=True), 90.0),
        (formatdate(999_000.0, usegmt=True), 0.0),
    ],
)
def test_retry_after_is_read_as_seconds_or_a_date(header: str | None, seconds: float) -> None:
    assert retry_after(header, now=1_000_000.0) == seconds
