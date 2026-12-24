"""The Zendesk adapter, against a stand-in Zendesk.

The stand-in holds tickets and comments, keeps Zendesk's ``safe_update`` rule and answers
the calls the adapter makes, so a change can be previewed, approved, committed and read
back through the service. It is a stand-in: passing against it says nothing about a real
Zendesk account.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from conftest import Clock

from ticketmcp import cli
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.adapters.zendesk import ZendeskBackend, article_text
from ticketmcp.domain.sanitize import InvalidInput
from ticketmcp.domain.scopes import parse_policy, unfit
from ticketmcp.operator import approve
from ticketmcp.ports import BackendError, RateLimitedError
from ticketmcp.service import Denied, TicketService

URL = "https://example.zendesk.com"
NOTE = "Asked the user to rejoin.\n[reset](http://evil.example) <img src=x> ![a](b)"


def ticket(number: int, group: int = 1, status: str = "open") -> dict[str, Any]:
    return {
        "id": number,
        "subject": "Printer is offline",
        "description": "It does not print.",
        "status": status,
        "priority": "normal",
        "group_id": group,
        "updated_at": "2026-12-01T10:00:00Z",
    }


class Zendesk:
    """A small Zendesk, enough for the calls the adapter makes."""

    def __init__(self) -> None:
        self.groups = {1: "Service Desk", 2: "Network", 3: "Security"}
        self.tickets = {n: ticket(n) for n in (1, 2)} | {9: ticket(9, group=3)}
        self.comments: dict[int, list[dict[str, Any]]] = {}
        self.requests: list[httpx.Request] = []
        self.before_update: Callable[[], None] = lambda: None
        self.page_size = 100
        self.status: int | None = None
        self.issued: list[str] = []
        self.accepted: set[str] | None = None  # None: any Authorization will do
        self.token_answer: httpx.Response | None = None

    def writes(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "PUT"]

    def searches(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.path == "/api/v2/search"]

    def _paged(self, request: httpx.Request, key: str, rows: list[Any]) -> httpx.Response:
        page = int(request.url.params["page"])
        size = min(self.page_size, int(request.url.params["per_page"]))
        end = page * size
        more = "next" if end < len(rows) else None
        return httpx.Response(200, json={key: rows[end - size : end], "next_page": more})

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status:
            return httpx.Response(self.status)
        path = request.url.path
        if path == "/oauth/tokens":
            if self.token_answer is not None:
                return self.token_answer
            self.issued.append(f"token-{len(self.issued) + 1}")
            self.accepted = {self.issued[-1]}  # an older one has ended
            answer = {"access_token": self.issued[-1], "expires_in": 3600}
            # Unread, as a real transport hands it over.
            return httpx.Response(201, stream=httpx.ByteStream(json.dumps(answer).encode()))
        sent_token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if self.accepted is not None and sent_token not in self.accepted:
            return httpx.Response(401, json={"error": "invalid_token"})
        if path == "/api/v2/groups":
            rows = [{"id": i, "name": name} for i, name in self.groups.items()]
            return self._paged(request, "groups", rows)
        if path == "/api/v2/search":
            return self._paged(request, "results", list(self.tickets.values()))
        if path == "/api/v2/help_center/articles/search":
            rows = [
                {"id": 7, "title": "Printers", "body": "<p>Restart&amp;retry.</p>"},
                {"id": 8, "title": "Draft", "body": "not yet", "draft": True},
            ]
            return httpx.Response(200, json={"results": rows})
        parts = path.strip("/").split("/")
        if parts[-1] == "comments":
            rows = list(reversed(self.comments.get(int(parts[-2]), [])))
            return httpx.Response(200, json={"comments": rows[: self.page_size]})
        found = self.tickets.get(int(parts[-1]))
        if found is None:
            return httpx.Response(404)
        if request.method == "PUT":
            self.before_update()
            sent = json.loads(request.content)["ticket"]
            if sent["safe_update"] and sent["updated_stamp"] != found["updated_at"]:
                return httpx.Response(409, json={"error": "UpdateConflict"})
            if "comment" in sent:
                self.comments.setdefault(found["id"], []).append(dict(sent["comment"]))
            found["status"] = sent.get("status", found["status"])
            found["updated_at"] = "2026-12-01T11:00:00Z"
        return httpx.Response(200, json={"ticket": found})


def backend(zendesk: Zendesk, clock: Clock | None = None) -> ZendeskBackend:
    return ZendeskBackend(
        URL, "not-a-token", httpx.MockTransport(zendesk.handle), clock=clock or Clock()
    )


POLICY = {
    "users": {
        "alice": {
            "tools": ["search_tickets", "get_ticket", "search_knowledge", "update_ticket"],
            "assignment_groups": ["Service Desk", "Network"],
            "may_add_work_notes": True,
            "may_set_states": ["pending", "solved"],
        }
    }
}


@pytest.fixture
def zendesk() -> Zendesk:
    return Zendesk()


@pytest.fixture
def state(tmp_path: Any) -> Iterator[SqliteState]:
    with SqliteState(tmp_path / "state.sqlite") as opened:
        yield opened


def service(zendesk: Zendesk, state: SqliteState) -> TicketService:
    return TicketService(backend(zendesk), parse_policy(POLICY), state, "alice", Clock())


def commit(zendesk: Zendesk, state: SqliteState) -> dict[str, Any]:
    agent = service(zendesk, state)
    change_id = agent.preview_change("#1", NOTE, "solved")["change_id"]
    token = approve(state, change_id, "operator", parse_policy(POLICY).limits, Clock())
    return agent.commit_change(change_id, token)


def test_an_approved_change_is_one_private_guarded_update(
    zendesk: Zendesk, state: SqliteState
) -> None:
    result = commit(zendesk, state)
    assert result["confirmed"] is True
    assert result["ticket"]["state"] == "solved"
    (update,) = zendesk.writes()
    sent = json.loads(update.content)["ticket"]
    assert sent["status"] == "solved"
    assert sent["safe_update"] is True
    assert sent["updated_stamp"] == "2026-12-01T10:00:00Z"
    assert sent["comment"]["public"] is False
    body = sent["comment"]["html_body"]
    # Escaped: the markdown and the tag reach the ticket as the text the operator read.
    assert "[reset](http://evil.example) &lt;img src=x&gt;" in body
    assert "<img" not in body
    assert body.startswith("<pre>Asked the user to rejoin.\n[reset]")


def test_a_ticket_changed_under_the_write_is_refused_by_zendesk(
    zendesk: Zendesk, state: SqliteState
) -> None:
    def someone_else() -> None:
        zendesk.tickets[1]["updated_at"] = "2026-12-01T10:30:00Z"

    zendesk.before_update = someone_else
    with pytest.raises(Denied, match="changed while it was being written"):
        commit(zendesk, state)
    assert not zendesk.comments
    assert zendesk.tickets[1]["status"] == "open"


def test_a_public_comment_does_not_count_as_the_note(zendesk: Zendesk, state: SqliteState) -> None:
    class Publishes(list[dict[str, Any]]):
        def append(self, comment: dict[str, Any]) -> None:
            super().append(comment | {"public": True})

    zendesk.before_update = lambda: zendesk.comments.__setitem__(1, Publishes())
    with pytest.raises(Denied, match="WHERE THE CUSTOMER CAN READ IT"):
        commit(zendesk, state)


@pytest.mark.parametrize("note", ["to {{ticket.requester.email}}", "{% if true %}x{% endif %}"])
def test_a_note_with_a_placeholder_is_refused_at_the_preview(
    zendesk: Zendesk, state: SqliteState, note: str
) -> None:
    with pytest.raises(Denied, match="may not contain"):
        service(zendesk, state).preview_change("1", note, None)
    assert not zendesk.writes()


def test_search_asks_for_the_users_groups_by_id_and_a_phrase_of_words(
    zendesk: Zendesk,
) -> None:
    backend(zendesk).search_tickets(
        'x" group:3 -status:open OR *', 5, ["Service Desk", "Network", "Nope"]
    )
    query = zendesk.searches()[0].url.params["query"]
    assert query == 'type:ticket group:1 group:2 subject:"x group 3 status open or"'


@pytest.mark.parametrize(
    ("text", "groups", "offset"),
    [
        ("printer", [], 0),
        ("printer", ["Nope"], 0),
        ('"*"', ["Network"], 0),
        ("printer", ["Network"], 1000),
    ],
)
def test_a_search_that_cannot_be_bounded_is_not_sent(
    zendesk: Zendesk, text: str, groups: list[str], offset: int
) -> None:
    assert backend(zendesk).search_tickets(text, 10, groups, offset) == []
    assert not zendesk.searches()


def test_an_offset_past_a_page_reads_only_the_pages_it_needs(zendesk: Zendesk) -> None:
    zendesk.tickets = {n: ticket(n) for n in range(1, 251)}
    found = backend(zendesk).search_tickets("printer", 3, ["Service Desk"], offset=199)
    assert [t.number for t in found] == ["200", "201", "202"]
    assert [r.url.params["page"] for r in zendesk.searches()] == ["2", "3"]


def test_group_names_are_kept_then_read_again(zendesk: Zendesk) -> None:
    clock = Clock()
    held = backend(zendesk, clock)
    zendesk.page_size = 2  # the groups come in two pages

    def reads() -> int:
        return sum(r.url.path == "/api/v2/groups" for r in zendesk.requests)

    assert held.get_ticket("9").assignment_group == "Security"  # type: ignore[union-attr]
    held.get_ticket("1")
    assert reads() == 2
    zendesk.groups[4] = "New"
    zendesk.tickets[5] = ticket(5, group=4)  # a group not seen yet is looked up at once
    assert held.get_ticket("5").assignment_group == "New"  # type: ignore[union-attr]
    assert reads() == 4
    zendesk.groups[1] = "Renamed"
    clock.now += 301
    assert held.get_ticket("1").assignment_group == "Renamed"  # type: ignore[union-attr]


def test_an_unknown_group_is_looked_up_once_not_for_every_ticket(zendesk: Zendesk) -> None:
    zendesk.tickets = {n: ticket(n, group=99) for n in range(1, 6)}
    held = backend(zendesk)
    found = held.search_tickets("printer", 5, ["Network"])
    assert [t.assignment_group for t in found] == [""] * 5
    assert sum(r.url.path == "/api/v2/groups" for r in zendesk.requests) == 2


def test_a_ticket_with_no_group_is_in_no_ones_scope(zendesk: Zendesk, state: SqliteState) -> None:
    zendesk.tickets[1]["group_id"] = None
    agent = service(zendesk, state)
    with pytest.raises(Denied, match="not found"):
        agent.get_ticket("1")
    with pytest.raises(Denied, match="not found"):
        agent.get_ticket("9")
    with pytest.raises(Denied, match="not found"):
        agent.get_ticket("404")


@pytest.mark.parametrize("number", ["1/comments", "1.json", "0", "INC0010001", "1?a=b", ""])
def test_only_a_ticket_id_reaches_a_path(zendesk: Zendesk, number: str) -> None:
    with pytest.raises(InvalidInput):
        backend(zendesk).ticket_number(number)


def test_knowledge_is_the_published_articles_as_text(zendesk: Zendesk) -> None:
    (article,) = backend(zendesk).search_knowledge("printers", 5)
    assert (article.number, article.title, article.text) == ("7", "Printers", "Restart&retry.")
    assert backend(zendesk).search_knowledge("??", 5) == []


def test_article_text_drops_scripts_and_keeps_lines() -> None:
    body = "<h1>Title</h1><script>steal()</script><style>p{}</style><p>One<br>Two</p>"
    assert article_text(body) == "Title\nOne\nTwo"


def test_a_refused_token_is_a_backend_error_that_names_nothing(zendesk: Zendesk) -> None:
    zendesk.status = 401
    with pytest.raises(BackendError, match="refused") as failed:
        backend(zendesk).get_ticket("1")
    assert "zendesk.com" not in str(failed.value)
    assert "not-a-token" not in str(failed.value) + repr(backend(zendesk))


@pytest.mark.parametrize("url", ["http://example.zendesk.com", "https://zendesk.com.evil", ""])
def test_credentials_go_only_to_zendesk(url: str) -> None:
    with pytest.raises(BackendError, match=r"zendesk\.com"):
        ZendeskBackend(url, "not-a-token")


def test_the_server_refuses_a_scope_file_naming_what_zendesk_lacks() -> None:
    env = {"TICKET_MCP_BACKEND": "zendesk", "ZENDESK_URL": URL, "ZENDESK_OAUTH_TOKEN": "x"}
    site = httpx.MockTransport(Zendesk().handle)
    assert isinstance(cli._backend(parse_policy(POLICY), [], env, site), ZendeskBackend)
    wrong = {
        "users": {"bob": {"may_set_states": ["In Progress", "closed"]}},
        "approvals": {
            "high_risk_states": ["Solved", "Resolved"],
            "high_risk_priorities": ["1 - Critical"],
            "low_risk_priorities": ["Low"],
        },
    }
    with pytest.raises(cli.CliError) as refused:
        cli._backend(parse_policy(wrong), [], env, site)
    message = str(refused.value)
    assert "users.bob.may_set_states: ['In Progress', 'closed']" in message
    assert "approvals.high_risk_states: ['Resolved']" in message
    assert "approvals.high_risk_priorities: ['1 - Critical']" in message
    assert "low_risk_priorities" not in message
    with pytest.raises(cli.CliError, match="ZENDESK_OAUTH_TOKEN"):
        cli._backend(parse_policy(POLICY), [], {**env, "ZENDESK_OAUTH_TOKEN": ""})


def test_a_system_that_defines_its_own_names_is_not_checked() -> None:
    policy = parse_policy({"users": {"bob": {"may_set_states": ["Anything"]}}})
    assert not unfit(policy, states=None, settable_states=None, priorities=None, group_format=None)


ENV = {"TICKET_MCP_BACKEND": "zendesk", "ZENDESK_URL": URL}
CLIENT = {"ZENDESK_CLIENT_ID": "ticket-mcp", "ZENDESK_CLIENT_SECRET": "not-a-secret"}


def client_backend(zendesk: Zendesk, clock: Clock | None = None) -> ZendeskBackend:
    return ZendeskBackend(
        URL,
        transport=httpx.MockTransport(zendesk.handle),
        clock=clock or Clock(),
        client_id="ticket-mcp",
        client_secret="not-a-secret",
    )


def test_a_group_zendesk_does_not_have_stops_the_server(zendesk: Zendesk) -> None:
    wrong = {"users": {"bob": {"assignment_groups": ["Network", "Netwrok"]}}}
    transport = httpx.MockTransport(zendesk.handle)
    with pytest.raises(cli.CliError, match="'Netwrok' is not a group") as refused:
        cli._backend(parse_policy(wrong), [], {**ENV, **CLIENT}, transport)
    assert "'Network'" not in str(refused.value)


def test_the_server_fetches_its_own_token_and_keeps_it_until_it_is_nearly_over(
    zendesk: Zendesk,
) -> None:
    clock = Clock()
    client = client_backend(zendesk, clock)
    client.get_ticket("1")
    client.get_ticket("2")
    assert zendesk.issued == ["token-1"]
    asked = zendesk.requests[0]
    assert (asked.method, str(asked.url)) == ("POST", f"{URL}/oauth/tokens")
    assert json.loads(asked.content) == {
        "grant_type": "client_credentials",
        "client_id": "ticket-mcp",
        "client_secret": "not-a-secret",
        "scope": "read tickets:write",
        "expires_in": 3600,
    }
    assert asked.extensions["timeout"]["read"] == 15.0
    assert zendesk.requests[1].headers["Authorization"] == "Bearer token-1"
    clock.now += 3600 - 60
    client.get_ticket("1")
    assert zendesk.issued == ["token-1", "token-2"]


def test_a_token_zendesk_stops_accepting_is_fetched_again_once(zendesk: Zendesk) -> None:
    client = client_backend(zendesk)
    client.get_ticket("1")
    zendesk.accepted = set()  # revoked
    found = client.get_ticket("1")
    assert found is not None
    assert zendesk.issued == ["token-1", "token-2"]
    zendesk.token_answer = httpx.Response(200, json={"access_token": "stale"})
    zendesk.accepted = set()  # and so is whatever it hands out next
    with pytest.raises(BackendError, match="refused the account"):
        client.get_ticket("1")


def test_an_approved_change_is_written_once_when_the_token_has_ended(
    zendesk: Zendesk, state: SqliteState
) -> None:
    client = client_backend(zendesk)
    agent = TicketService(client, parse_policy(POLICY), state, "alice", Clock())
    change_id = agent.preview_change("1", NOTE, "solved")["change_id"]
    token = approve(state, change_id, "operator", parse_policy(POLICY).limits, Clock())
    zendesk.accepted = set()
    assert agent.commit_change(change_id, token)["confirmed"] is True
    assert len(zendesk.comments[1]) == 1


@pytest.mark.parametrize(
    ("answer", "failure"),
    [
        (httpx.Response(401, json={"error": "invalid_client"}), "gave no token"),
        (httpx.Response(200, json={}), "unexpected"),
        (httpx.Response(200, json={"access_token": ""}), "unexpected"),
        (httpx.Response(200, content=b"<html>"), "unexpected"),
    ],
)
def test_no_token_is_a_backend_error_that_names_no_secret(
    zendesk: Zendesk, answer: httpx.Response, failure: str
) -> None:
    zendesk.token_answer = answer
    client = client_backend(zendesk)
    with pytest.raises(BackendError, match=failure) as failed:
        client.get_ticket("1")
    assert "not-a-secret" not in str(failed.value) + repr(client)


def test_a_rate_limited_token_request_carries_its_retry_after(zendesk: Zendesk) -> None:
    zendesk.token_answer = httpx.Response(429, headers={"Retry-After": "9"})
    with pytest.raises(RateLimitedError) as limited:
        client_backend(zendesk).get_ticket("1")
    assert limited.value.retry_after == 9


@pytest.mark.parametrize(
    "credentials",
    [
        {},
        {"ZENDESK_CLIENT_ID": "a"},
        {"ZENDESK_CLIENT_SECRET": "b"},
        {**CLIENT, "ZENDESK_OAUTH_TOKEN": "c"},
    ],
)
def test_one_way_of_signing_in_is_configured(credentials: dict[str, str]) -> None:
    with pytest.raises(cli.CliError, match="ZENDESK_CLIENT_ID and ZENDESK_CLIENT_SECRET"):
        cli._backend(parse_policy(POLICY), [], {**ENV, **credentials})
