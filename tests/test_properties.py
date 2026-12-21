"""Property tests: the validators and the scope filter hold for any input, not just the
examples written by hand.

Each property states what must be true of whatever a validator accepts, or of whatever
the server returns, and Hypothesis searches for a counterexample.
"""

from __future__ import annotations

import unicodedata
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from conftest import ROOT
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import load_policy
from ticketmcp.domain import sanitize
from ticketmcp.domain.models import Ticket
from ticketmcp.domain.scopes import ScopeConfigError, parse_policy
from ticketmcp.service import Denied, TicketService

# Text that leans on the characters most likely to break a validator.
NASTY = st.text(
    alphabet=st.one_of(
        st.characters(),
        st.sampled_from("^\n\r\t=@%&|!<>\"'`\\;,*?~#\u202e\u200b\ufeff\u00ad\x00\x1b\x85"),
        st.characters(min_codepoint=0xE0000, max_codepoint=0xE007F),
        st.characters(min_codepoint=0xD800, max_codepoint=0xDFFF),  # lone surrogates
    ),
    max_size=140,
)
INVISIBLE = {"Cc", "Cf"}


def _accepts(validator: Any, text: str) -> str | None:
    try:
        return str(validator(text))
    except sanitize.InvalidInput:
        return None


@given(NASTY)
def test_an_accepted_search_term_cannot_add_a_query_condition(text: str) -> None:
    term = _accepts(sanitize.search_term, text)
    if term is not None:
        assert "^" not in term
        # A tab is the one control character allowed: it cannot start a condition.
        assert not any(unicodedata.category(ch) == "Cc" and ch != "\t" for ch in term)
        term.encode("utf-8")  # it can be sent
        assert 0 < len(term) <= sanitize.MAX_SEARCH_CHARS


@given(NASTY)
def test_an_accepted_ticket_number_has_the_ticket_number_shape(text: str) -> None:
    number = _accepts(sanitize.ticket_number, text)
    if number is not None:
        assert number.isascii()
        assert number[:2].isalpha()
        assert number.isalnum()


@given(NASTY)
def test_an_accepted_work_note_has_nothing_invisible_but_line_breaks_and_joiners(
    text: str,
) -> None:
    note = _accepts(sanitize.work_note, text)
    if note is not None:
        allowed = {"\n", "\t", "\u200c", "\u200d"}
        hidden = [ch for ch in note if unicodedata.category(ch) in INVISIBLE and ch not in allowed]
        assert not hidden
        assert "\r" not in note
        assert len(note) <= sanitize.MAX_NOTE_CHARS


@given(NASTY)
def test_an_accepted_state_is_printable_and_short(text: str) -> None:
    state = _accepts(sanitize.state_name, text)
    if state is not None:
        assert state.isprintable()
        assert len(state) <= sanitize.MAX_STATE_CHARS


@given(st.text(max_size=3000))
def test_text_returned_to_the_model_has_nothing_hidden(text: str) -> None:
    cleaned = sanitize.clean_text(text)
    assert all(unicodedata.category(ch) not in INVISIBLE or ch in "\n\t" for ch in cleaned)
    cleaned.encode("utf-8")
    assert not any(0xFE00 <= ord(ch) <= 0xFE0F for ch in cleaned)
    assert len(cleaned) <= sanitize.MAX_TEXT_OUT + len(" [truncated]")


# --- the query sent to ServiceNow -------------------------------------------------------

GROUP = st.text(
    alphabet=st.characters(blacklist_categories=("Cc", "Cs"), blacklist_characters="^"),
    min_size=1,
    max_size=30,
).filter(lambda name: name.strip() == name and name)


def _query_for(term: str, groups: list[str]) -> str:
    sent: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"result": []})

    backend = ServiceNowBackend(
        "https://example.service-now.com", "u", "p", transport=httpx.MockTransport(record)
    )
    backend.search_tickets(term, 5, groups)
    (request,) = sent
    return parse_qs(urlsplit(str(request.url)).query)["sysparm_query"][0]


@settings(max_examples=150)
@given(NASTY, st.lists(GROUP, min_size=1, max_size=4, unique=True))
def test_the_encoded_query_is_text_and_one_group_filter_whatever_the_input(
    text: str, groups: list[str]
) -> None:
    term = _accepts(sanitize.search_term, text)
    if term is None:
        return
    try:
        policy = parse_policy(
            {"users": {"u": {"tools": ["search_tickets"], "assignment_groups": groups}}}
        )
    except ScopeConfigError:
        return
    parts = _query_for(term, list(policy.groups("u"))).split("^")
    expected_groups = [f"assignment_group.name={g}" for g in policy.groups("u")]
    assert parts == [
        f"short_descriptionLIKE{term}",
        expected_groups[0],
        *(f"OR{condition}" for condition in expected_groups[1:]),
        "ORDERBYDESCsys_updated_on",
        "ORDERBYsys_id",
    ]


# --- the scope filter, end to end through the service -----------------------------------

TICKETS = st.lists(
    st.builds(
        Ticket,
        number=st.from_regex(r"INC\d{7}", fullmatch=True),
        sys_id=st.uuids().map(str),
        short_description=st.sampled_from(["printer jam", "printer offline", "vpn down"]),
        description=st.just(""),
        state=st.just("New"),
        assignment_group=st.sampled_from(["Service Desk", "Network", "Finance Systems"]),
        priority=st.just("3 - Moderate"),
        version=st.just("1"),
    ),
    max_size=25,
    unique_by=lambda t: t.number,
)


@settings(max_examples=60, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(TICKETS, st.sampled_from(["printer", "vpn", "o", "jam"]), st.integers(1, 20))
def test_search_never_returns_a_ticket_outside_the_users_groups(
    tmp_path_factory: pytest.TempPathFactory, tickets: list[Ticket], term: str, limit: int
) -> None:
    policy = load_policy(ROOT / "config/scopes.toml")
    with SqliteState(tmp_path_factory.mktemp("s") / "state.sqlite") as state:
        service = TicketService(FakeBackend(tickets, []), policy, state, "alice")
        try:
            found = service.search_tickets(term, limit)["tickets"]
        except Denied:
            return
    allowed = policy.groups("alice")
    assert all(t["assignment_group"] in allowed for t in found)
    in_scope = [t for t in tickets if t.assignment_group in allowed and term in t.short_description]
    assert len(found) == min(limit, len(in_scope)), "hidden tickets must not use up the limit"
