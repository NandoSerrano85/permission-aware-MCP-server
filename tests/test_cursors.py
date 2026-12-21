"""Search cursors: every in-scope match is reachable, and a cursor works only for the user
and the search it was issued for, and only until it expires.

A cursor is a handle to state on the server, like a change id. It must be unguessable,
bound to its user, and every refusal of one must be in the audit log.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT, World, call, client_for, run
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import load_policy
from ticketmcp.domain import cursors
from ticketmcp.domain.models import Ticket
from ticketmcp.service import CURSOR_RETENTION_SECONDS, Denied, TicketService

GROUPS = ("Service Desk", "Network", "Finance Systems")


def _ticket(n: int, group: str, text: str = "acquisition") -> Ticket:
    return Ticket(f"INC{n:07d}", str(n), text, "", "New", group, "3", "1")


def _mixed(count: int) -> list[Ticket]:
    """``count`` matching tickets, cycling through three groups. Alice sees one in three."""
    return [_ticket(n, GROUPS[n % 3]) for n in range(count)]


class Careless(FakeBackend):
    """A backend that ignores the group filter but honours limit and offset."""

    def search_tickets(
        self, text: str, limit: int, groups: Sequence[str], offset: int = 0
    ) -> list[Ticket]:
        return super().search_tickets(text, limit, GROUPS, offset)


def _all_pages(service: TicketService, term: str, limit: int) -> list[dict[str, Any]]:
    pages = [service.search_tickets(term, limit)]
    while "next_cursor" in pages[-1]:
        assert len(pages) < 200, "paging never ends"
        pages.append(service.search_tickets(term, limit, pages[-1]["next_cursor"]))
    return pages


def _numbers(pages: list[dict[str, Any]]) -> list[str]:
    return [t["number"] for page in pages for t in page["tickets"]]


def _last(world: World) -> tuple[str, str, str]:
    entry = world.state.audit_entries()[-1]
    return entry.user, entry.outcome, entry.detail


# --- every match is reachable, and nothing else ----------------------------------------


@pytest.mark.parametrize("backend_type", [FakeBackend, Careless])
def test_paging_reaches_every_in_scope_match_once_in_order(
    world: World, backend_type: type[FakeBackend]
) -> None:
    tickets = _mixed(75)
    world.backend = backend_type(tickets, [])
    pages = _all_pages(world.service("alice"), "acquisition", 7)
    expected = [t.number for t in tickets if t.assignment_group == "Service Desk"]
    assert _numbers(pages) == expected
    # Hidden tickets never shorten a page: every page but the last is full.
    assert [len(p["tickets"]) for p in pages] == [7, 7, 7, 4]
    assert "next_cursor" not in pages[-1]


def test_no_cursor_when_the_page_holds_the_last_match(world: World) -> None:
    world.backend = FakeBackend(_mixed(30), [])  # ten in scope for alice
    service = world.service("alice")
    assert "next_cursor" not in service.search_tickets("acquisition", 10)
    first = service.search_tickets("acquisition", 9)
    last = service.search_tickets("acquisition", 9, first["next_cursor"])
    assert len(last["tickets"]) == 1
    assert "next_cursor" not in last


def test_a_cursor_after_hidden_tickets_only_gives_an_empty_last_page(world: World) -> None:
    # Five visible tickets then many hidden ones, behind a backend that ignores the filter:
    # the fill stops after a few rounds and hands out a cursor rather than loop forever.
    tickets = [_ticket(n, "Service Desk") for n in range(5)]
    tickets += [_ticket(n, "Network") for n in range(5, 400)]
    world.backend = Careless(tickets, [])
    pages = _all_pages(world.service("alice"), "acquisition", 5)
    assert _numbers(pages) == [t.number for t in tickets[:5]]
    assert all(t["assignment_group"] == "Service Desk" for p in pages for t in p["tickets"])


def test_each_page_is_audited_with_where_it_started(world: World) -> None:
    world.backend = FakeBackend(_mixed(30), [])
    service = world.service("alice")
    first = service.search_tickets("acquisition", 4)
    assert _last(world) == ("alice", "allowed", "4 returned, cursor issued for position 4")
    service.search_tickets("acquisition", 4, first["next_cursor"])
    assert _last(world) == (
        "alice",
        "allowed",
        "4 returned from position 4, cursor issued for position 8",
    )


def test_paging_through_the_mcp_tool(world: World) -> None:
    world.backend = FakeBackend(_mixed(30), [])

    async def body() -> list[str]:
        found: list[str] = []
        async with client_for(world, "alice") as client:
            arguments: dict[str, Any] = {"text": "acquisition", "limit": 3}
            while True:
                is_error, result = await call(client, "search_tickets", arguments)
                assert not is_error, result
                found += [t["number"] for t in result["tickets"]]
                if "next_cursor" not in result:
                    return found
                arguments = {**arguments, "cursor": result["next_cursor"]}

    assert len(run(body())) == 10


@settings(max_examples=60, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    st.lists(
        st.tuples(st.sampled_from(GROUPS), st.sampled_from(["printer jam", "vpn down"])),
        max_size=60,
    ),
    st.integers(1, 20),
    st.booleans(),
)
def test_paging_returns_exactly_the_in_scope_matches(
    tmp_path_factory: pytest.TempPathFactory,
    rows: list[tuple[str, str]],
    limit: int,
    careless: bool,
) -> None:
    tickets = [_ticket(n, group, text) for n, (group, text) in enumerate(rows)]
    backend = (Careless if careless else FakeBackend)(tickets, [])
    policy = load_policy(ROOT / "config/scopes.toml")
    with SqliteState(tmp_path_factory.mktemp("s") / "state.sqlite") as state:
        pages = _all_pages(TicketService(backend, policy, state, "alice"), "printer", limit)
    expected = [
        t.number
        for t in tickets
        if t.assignment_group == "Service Desk" and "printer" in t.short_description
    ]
    assert _numbers(pages) == expected
    assert all(len(p["tickets"]) == limit for p in pages[:-1])
    assert "next_cursor" not in pages[-1]


# --- a cursor is bound to its user, its search and its lifetime ------------------------


def _cursor(world: World, user: str = "alice", term: str = "acquisition") -> str:
    world.backend = FakeBackend(_mixed(30), [])
    cursor = world.service(user).search_tickets(term, 2)["next_cursor"]
    assert isinstance(cursor, str)
    return cursor


def test_a_cursor_is_random_and_opaque(world: World) -> None:
    first, second = _cursor(world), _cursor(world)
    assert first != second
    assert first.startswith(cursors.PREFIX)
    assert len(first) == len(cursors.PREFIX) + 24
    assert "acquisition" not in first
    assert "alice" not in first


def test_another_users_cursor_is_refused_as_unknown_and_audited(world: World) -> None:
    stolen = _cursor(world, "alice")
    with pytest.raises(Denied) as refused:
        world.service("bob").search_tickets("acquisition", 2, stolen)
    assert str(refused.value) == f"refused: {cursors.UNKNOWN}"
    assert _last(world) == ("bob", "refused", "cursor belongs to 'alice', not 'bob'")
    # The same words as a cursor that was never issued: bob learns nothing.
    with pytest.raises(Denied) as unknown:
        world.service("bob").search_tickets("acquisition", 2, cursors.new_handle())
    assert str(unknown.value) == str(refused.value)


def test_a_tampered_cursor_is_refused_and_audited(world: World) -> None:
    cursor = _cursor(world)
    last = cursor[-1]
    tampered = cursor[:-1] + ("A" if last != "A" else "B")
    with pytest.raises(Denied) as refused:
        world.service("alice").search_tickets("acquisition", 2, tampered)
    assert str(refused.value) == f"refused: {cursors.UNKNOWN}"
    user, outcome, detail = _last(world)
    assert (user, outcome) == ("alice", "refused")
    assert detail.startswith("no cursor with this id")


@pytest.mark.parametrize(
    "bad", ["", "cur_", "cur_short", "x" * 500, "cur_" + "a" * 23 + "^", "cur_" + "a" * 25]
)
def test_a_cursor_of_the_wrong_shape_is_refused_before_any_lookup(world: World, bad: str) -> None:
    with pytest.raises(Denied, match="invalid input: cursor is not one this server issued"):
        world.service("alice").search_tickets("acquisition", 2, bad)
    assert _last(world)[:2] == ("alice", "denied")


def test_a_cursor_for_another_search_term_is_refused_and_audited(world: World) -> None:
    cursor = _cursor(world, term="acquisition")
    with pytest.raises(Denied, match="belongs to a different search"):
        world.service("alice").search_tickets("acquis", 2, cursor)
    assert _last(world) == ("alice", "refused", "cursor was issued for a different search term")


def test_an_expired_cursor_is_refused_and_audited(world: World) -> None:
    cursor = _cursor(world)
    lifetime = world.policy.limits.search_cursor_minutes * 60
    world.clock.now += lifetime - 1
    world.service("alice").search_tickets("acquisition", 2, cursor)  # still valid
    world.clock.now += 1
    with pytest.raises(Denied, match="expired"):
        world.service("alice").search_tickets("acquisition", 2, cursor)
    assert _last(world) == ("alice", "refused", "cursor expired")


def test_another_users_expired_cursor_is_still_unknown_to_them(world: World) -> None:
    cursor = _cursor(world, "alice")
    world.clock.now += 3600
    with pytest.raises(Denied) as refused:
        world.service("bob").search_tickets("acquisition", 2, cursor)
    assert str(refused.value) == f"refused: {cursors.UNKNOWN}"


def test_a_refused_cursor_never_reaches_the_backend(world: World) -> None:
    cursor = _cursor(world)
    world.backend.fail_with = "the backend must not be called"
    with pytest.raises(Denied, match="refused"):
        world.service("bob").search_tickets("acquisition", 2, cursor)


def test_the_state_file_holds_neither_the_cursor_nor_the_term(world: World, tmp_path: Path) -> None:
    cursor = _cursor(world, term="acquisition")
    with closing(sqlite3.connect(tmp_path / "state.sqlite")) as db:
        rows = db.execute("SELECT * FROM cursors").fetchall()
    stored = repr(rows)
    assert len(rows) == 1
    assert cursor not in stored
    assert cursor.removeprefix(cursors.PREFIX) not in stored
    assert "acquisition" not in stored


def test_expired_cursors_are_purged_after_the_retention_period(world: World) -> None:
    old = _cursor(world)
    lifetime = world.policy.limits.search_cursor_minutes * 60
    world.clock.now += lifetime + CURSOR_RETENTION_SECONDS + 1
    _cursor(world)  # issuing a cursor purges the long-expired ones
    assert world.state.get_cursor(cursors.handle_key(old)) is None
    with pytest.raises(Denied) as refused:
        world.service("alice").search_tickets("acquisition", 2, old)
    assert str(refused.value) == f"refused: {cursors.UNKNOWN}"
