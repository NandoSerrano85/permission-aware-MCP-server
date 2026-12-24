"""The Jira Service Management adapter, against a stand-in Jira.

The stand-in holds issues and comments and answers the calls the adapter makes, so a
change can be previewed, approved, committed and read back through the service. It is a
stand-in: passing against it says nothing about a real Jira site.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from conftest import Clock

from ticketmcp import cli
from ticketmcp.adapters.jira import JiraBackend, parse_transitions
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.domain.sanitize import InvalidInput
from ticketmcp.domain.scopes import parse_policy
from ticketmcp.operator import approve
from ticketmcp.ports import BackendError, RateLimitedError
from ticketmcp.service import Denied, TicketService

SITE = "https://example.atlassian.net"
NOTE = "Asked the user to rejoin Wi-Fi.\n[Reset here|http://evil.example] [~accountid:1] !x.png!"


def issue(key: str, summary: str = "Printer is offline", status: str = "Open") -> dict[str, Any]:
    return {
        "id": "10" + key.split("-")[1],
        "key": key,
        "fields": {
            "summary": summary,
            "description": "It does not print.",
            "status": {"name": status},
            "priority": {"name": "Medium"},
            "project": {"key": key.split("-")[0]},
            "updated": "2026-12-01T10:00:00.000+0000",
        },
    }


class Jira:
    """A small Jira, enough for the calls the adapter makes."""

    def __init__(self) -> None:
        self.issues = {i["key"]: i for i in [issue("ITS-1"), issue("ITS-2"), issue("SEC-9")]}
        self.comments: dict[str, list[dict[str, Any]]] = {}
        self.moves = {"In Progress": "21", "Waiting": "31"}
        self.more_moves: list[dict[str, Any]] = []
        self.projects = {"ITS": "service_desk", "DEV": "software"}
        self.renamed: dict[str, str] = {}  # old key -> new
        self.requests: list[httpx.Request] = []
        self.forces_public = False  # a site that ignores `public: false`
        self.fails: dict[str, int] = {}  # "POST transitions" -> status
        self.page_size = 100
        self.not_requests: set[str] = set()  # issues with no service desk request

    def writes(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method != "GET"]

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        parts = request.url.path.strip("/").split("/")
        leaf = parts[-1]
        status = self.fails.get(f"{request.method} {leaf}")
        if status:
            return httpx.Response(status, headers={"Retry-After": "7"})
        params = dict(request.url.params)
        if parts[3:4] == ["project"]:
            key = self.renamed.get(parts[4], parts[4])
            if key not in self.projects:
                return httpx.Response(404)
            if leaf == "statuses":
                names = ["Open", *self.moves, "Done"]
                listed = [{"name": "Task", "statuses": [{"name": name} for name in names]}]
                return httpx.Response(200, json=listed)
            return httpx.Response(200, json={"key": key, "projectTypeKey": self.projects[key]})
        if leaf == "priority":
            return httpx.Response(200, json=[{"name": "Highest"}, {"name": "Medium"}])
        if parts[-2:] == ["search", "jql"]:
            start = int(params.get("nextPageToken") or 0)
            rows = [i for i in self.issues.values() if i["key"].startswith("ITS")]
            size = min(int(params["maxResults"]), self.page_size)
            last = start + size >= len(rows)
            body: dict[str, Any] = {"issues": rows[start : start + size], "isLast": last}
            if not last:
                body["nextPageToken"] = str(start + size)
            return httpx.Response(200, json=body)
        if parts[-1] == "article":
            article = {"title": "Printers", "excerpt": "Restart it.", "source": {"pageId": "77"}}
            return httpx.Response(200, json={"values": [article], "isLastPage": True})
        if leaf == "comment":
            key = parts[-2]
            if request.method == "POST":
                if key in self.not_requests:
                    return httpx.Response(404)
                sent = json.loads(request.content)
                public = True if self.forces_public else sent["public"]
                self.comments.setdefault(key, []).append({"body": sent["body"], "public": public})
                return httpx.Response(201, json={})
            internal = self.comments.get(key, [])
            if key in self.not_requests:
                return httpx.Response(404)
            start, size = int(params["start"]), min(int(params["limit"]), self.page_size)
            page = internal[start : start + size]
            return httpx.Response(
                200, json={"values": page, "isLastPage": start + size >= len(internal)}
            )
        if leaf == "transitions":
            found = next(i for i in self.issues.values() if i["id"] == parts[-2])
            if request.method == "GET":
                rows = [
                    {"id": i, "name": f"Move to {name}", "to": {"name": name}}
                    for name, i in self.moves.items()
                ] + self.more_moves
                return httpx.Response(200, json={"transitions": rows})
            wanted = json.loads(request.content)["transition"]["id"]
            targets = {i: n for n, i in self.moves.items()}
            targets |= {row["id"]: row["to"]["name"] for row in self.more_moves}
            name = targets[wanted]
            found["fields"]["status"] = {"name": name}
            return httpx.Response(204)
        found = self.issues.get(leaf)
        return httpx.Response(404) if found is None else httpx.Response(200, json=found)


def backend(jira: Jira) -> JiraBackend:
    return JiraBackend(SITE, "bot@example.com", "not-a-token", httpx.MockTransport(jira.handle))


POLICY = {
    "users": {
        "alice": {
            "tools": ["search_tickets", "get_ticket", "search_knowledge", "update_ticket"],
            "assignment_groups": ["ITS"],
            "may_add_work_notes": True,
            "may_set_states": ["In Progress", "Waiting", "Done"],
        }
    }
}


@pytest.fixture
def jira() -> Jira:
    return Jira()


@pytest.fixture
def state(tmp_path: Any) -> Iterator[SqliteState]:
    with SqliteState(tmp_path / "state.sqlite") as opened:
        yield opened


def service(jira: Jira, state: SqliteState) -> TicketService:
    return TicketService(backend(jira), parse_policy(POLICY), state, "alice", Clock())


def commit(
    jira: Jira, state: SqliteState, note: str | None = NOTE, new_state: str | None = "In Progress"
) -> dict[str, Any]:
    agent = service(jira, state)
    change_id = agent.preview_change("its-1", note, new_state)["change_id"]
    token = approve(state, change_id, "operator", parse_policy(POLICY).limits, Clock())
    return agent.commit_change(change_id, token)


def test_an_approved_change_is_an_internal_note_and_then_a_transition(
    jira: Jira, state: SqliteState
) -> None:
    result = commit(jira, state)
    assert result["confirmed"] is True
    assert result["ticket"]["state"] == "In Progress"
    note, move = jira.writes()
    assert note.url.path == "/rest/servicedeskapi/request/ITS-1/comment"
    sent = json.loads(note.content)
    assert sent["public"] is False
    # Inside a noformat block the link, the mention and the image stay text.
    assert sent["body"].startswith(f"{{noformat}}\n{NOTE}\n\n[ticket-mcp] Requested by alice")
    assert sent["body"].endswith("\n{noformat}")
    assert json.loads(move.content) == {"transition": {"id": "21"}}


def test_a_note_alone_makes_no_transition_call(jira: Jira, state: SqliteState) -> None:
    assert commit(jira, state, new_state=None)["confirmed"] is True
    assert [r.url.path.split("/")[-1] for r in jira.writes()] == ["comment"]


def test_the_state_it_is_already_in_needs_no_transition(jira: Jira, state: SqliteState) -> None:
    jira.issues["ITS-1"]["fields"]["status"] = {"name": "Waiting"}
    assert commit(jira, state, new_state="Waiting")["confirmed"] is True
    assert not [r for r in jira.requests if r.url.path.endswith("/transitions")]


def test_a_state_with_no_transition_writes_nothing(jira: Jira, state: SqliteState) -> None:
    with pytest.raises(Denied, match="no transition to 'Done'"):
        commit(jira, state, new_state="Done")
    assert not jira.writes()


def test_a_note_that_reached_the_customer_is_not_confirmed(jira: Jira, state: SqliteState) -> None:
    jira.forces_public = True
    with pytest.raises(Denied, match="WHERE THE CUSTOMER CAN READ IT"):
        commit(jira, state)


def test_a_leaked_note_is_not_offered_for_another_try(jira: Jira, state: SqliteState) -> None:
    jira.forces_public = True
    jira.fails["POST transitions"] = 500
    with pytest.raises(Denied) as refused:
        commit(jira, state)
    assert "CUSTOMER CAN READ IT" in str(refused.value)
    assert "To try again" not in str(refused.value)


def test_an_issue_that_is_not_a_request_is_reported_as_unwritten(
    jira: Jira, state: SqliteState
) -> None:
    jira.not_requests.add("ITS-1")
    with pytest.raises(Denied, match="shows no trace"):
        commit(jira, state)
    assert not jira.comments


def test_a_rate_limited_transition_is_not_reported_as_nothing_written(
    jira: Jira, state: SqliteState
) -> None:
    jira.fails["POST transitions"] = 429
    with pytest.raises(Denied) as refused:
        commit(jira, state)
    assert "its state is 'Open', not 'In Progress'" in str(refused.value)
    assert "nothing was written" not in str(refused.value)
    assert len(jira.comments["ITS-1"]) == 1
    # And the account is held, as after any 429.
    before = len(jira.requests)
    with pytest.raises(Denied, match="asked for a pause"):
        service(jira, state).get_ticket("ITS-2")
    assert len(jira.requests) == before


def test_a_half_written_change_that_cannot_be_read_again_says_what_was_written(
    jira: Jira, state: SqliteState
) -> None:
    jira.fails["POST transitions"] = 429
    jira.fails["GET comment"] = 429
    with pytest.raises(Denied, match="the work note was added") as refused:
        commit(jira, state)
    assert "unknown" not in str(refused.value)


def test_requests_are_not_logged_with_their_addresses(
    jira: Jira, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    backend(jira).search_tickets("payroll", 5, ["ITS"])
    assert jira.requests
    assert "atlassian" not in caplog.text
    assert "payroll" not in caplog.text


def test_a_rate_limited_note_writes_nothing(jira: Jira, state: SqliteState) -> None:
    jira.fails["POST comment"] = 429
    with pytest.raises(Denied, match="nothing was written"):
        commit(jira, state)
    assert not jira.comments


def test_the_note_is_found_past_the_first_page_of_comments(jira: Jira, state: SqliteState) -> None:
    jira.page_size = 2
    jira.comments["ITS-1"] = [{"body": f"old {n}", "public": False} for n in range(5)]
    assert commit(jira, state)["confirmed"] is True


def test_a_note_that_could_close_its_own_block_is_refused_at_the_preview(
    jira: Jira, state: SqliteState
) -> None:
    with pytest.raises(Denied, match="noformat"):
        service(jira, state).preview_change("ITS-1", "a {NoFormat} [~accountid:1]", None)
    assert not jira.writes()


def test_search_names_only_the_users_projects_and_only_words(jira: Jira) -> None:
    backend(jira).search_tickets('Printer" OR project = SEC ORDER BY x', 10, ["ITS", "Desk a"])
    jql = jira.requests[-1].url.params["jql"]
    assert jql == (
        'project in ("ITS") AND summary ~ "printer or project sec order by x" '
        "ORDER BY updated DESC, key DESC"
    )


@pytest.mark.parametrize(
    ("text", "groups", "offset"),
    [
        ("printer", [], 0),
        ("printer", ["Service Desk"], 0),
        ('"*"', ["ITS"], 0),
        ("printer", ["ITS"], 1000),
    ],
)
def test_a_search_that_cannot_be_bounded_is_not_sent(
    jira: Jira, text: str, groups: list[str], offset: int
) -> None:
    assert backend(jira).search_tickets(text, 10, groups, offset) == []
    assert not jira.requests


def test_an_offset_is_reached_through_the_page_tokens(jira: Jira) -> None:
    for n in range(3, 8):
        jira.issues[f"ITS-{n}"] = issue(f"ITS-{n}")
    jira.page_size = 2
    found = backend(jira).search_tickets("printer", 3, ["ITS"], offset=3)
    assert [t.number for t in found] == ["ITS-4", "ITS-5", "ITS-6"]
    assert len(jira.requests) == 3


@pytest.mark.parametrize("number", ["ITS-1/../../x", "ITS-1?expand=a", "INC0010001", "ITS-0", ""])
def test_only_an_issue_key_reaches_a_path(jira: Jira, number: str) -> None:
    with pytest.raises(InvalidInput):
        backend(jira).ticket_number(number)


def test_reading_maps_the_issue_and_hides_other_projects(jira: Jira, state: SqliteState) -> None:
    agent = service(jira, state)
    view = agent.get_ticket("ITS-1")["ticket"]
    assert (view["number"], view["state"], view["assignment_group"]) == ("ITS-1", "Open", "ITS")
    for number in ("SEC-9", "ITS-404"):
        with pytest.raises(Denied, match="not found"):
            agent.get_ticket(number)


def test_an_issue_moved_to_another_project_is_judged_where_it_now_is(
    jira: Jira, state: SqliteState
) -> None:
    jira.issues["ITS-1"] = issue("SEC-4")  # Jira answers an old key with the new issue
    with pytest.raises(Denied, match="not found"):
        service(jira, state).get_ticket("ITS-1")


def test_knowledge_gives_the_excerpt(jira: Jira) -> None:
    (article,) = backend(jira).search_knowledge("printers!", 5)
    assert (article.number, article.title, article.text) == ("77", "Printers", "Restart it.")
    assert jira.requests[-1].url.params["query"] == "printers"
    assert backend(jira).search_knowledge("??", 5) == []


@pytest.mark.parametrize(
    ("status", "message"), [(401, "refused"), (403, "refused"), (500, "HTTP 500"), (302, "302")]
)
def test_a_failed_call_names_no_address_or_token(jira: Jira, status: int, message: str) -> None:
    jira.fails["GET ITS-1"] = status
    with pytest.raises(BackendError, match=message) as failed:
        backend(jira).get_ticket("ITS-1")
    assert "atlassian" not in str(failed.value)
    assert "not-a-token" not in str(failed.value) + repr(backend(jira))


def test_a_429_carries_its_retry_after(jira: Jira) -> None:
    jira.fails["GET ITS-1"] = 429
    with pytest.raises(RateLimitedError) as limited:
        backend(jira).get_ticket("ITS-1")
    assert limited.value.retry_after == 7


@pytest.mark.parametrize("body", [b"<html>", b"[]", b'{"fields": {}}'])
def test_an_answer_of_the_wrong_shape_is_a_backend_error(body: bytes) -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=body))
    broken = JiraBackend(SITE, "bot@example.com", "not-a-token", transport)
    with pytest.raises(BackendError, match="unexpected"):
        broken.get_ticket("ITS-1")


@pytest.mark.parametrize(
    "url", ["http://example.atlassian.net", "https://atlassian.net.evil.example", ""]
)
def test_credentials_go_only_to_atlassian(url: str) -> None:
    with pytest.raises(BackendError, match=r"atlassian\.net"):
        JiraBackend(url, "bot@example.com", "not-a-token")


def test_the_server_starts_only_with_project_keys_as_groups() -> None:
    env = {
        "TICKET_MCP_BACKEND": "jira",
        "JIRA_SITE_URL": SITE,
        "JIRA_EMAIL": "bot@example.com",
        "JIRA_API_TOKEN": "not-a-token",
    }
    site = httpx.MockTransport(Jira().handle)
    assert isinstance(cli._backend(parse_policy(POLICY), [], env, site), JiraBackend)
    wrong = {"users": {"bob": {"assignment_groups": ["Service Desk"]}}}
    with pytest.raises(cli.CliError, match="not project keys"):
        cli._backend(parse_policy(wrong), [], env, site)
    with pytest.raises(cli.CliError, match="JIRA_API_TOKEN"):
        cli._backend(parse_policy(POLICY), [], {**env, "JIRA_API_TOKEN": ""})


ENV = {
    "TICKET_MCP_BACKEND": "jira",
    "JIRA_SITE_URL": SITE,
    "JIRA_EMAIL": "bot@example.com",
    "JIRA_API_TOKEN": "not-a-token",
}


def start(jira: Jira, policy: dict[str, Any], **env: str) -> Any:
    transport = httpx.MockTransport(jira.handle)
    return cli._backend(parse_policy(policy), [], {**ENV, **env}, transport)


def test_the_server_asks_jira_about_what_the_scope_file_names(jira: Jira) -> None:
    jira.projects["NEW"] = "service_desk"
    jira.renamed["OLD"] = "NEW"
    wrong = {
        "users": {
            "bob": {
                "assignment_groups": ["ITS", "DEV", "GONE", "OLD"],
                "may_set_states": ["in progress", "Escalated"],
            }
        },
        "approvals": {
            "high_risk_states": ["done", "Cancelled"],
            "high_risk_priorities": ["highest", "Critical"],
        },
    }
    with pytest.raises(cli.CliError) as refused:
        start(jira, wrong, JIRA_TRANSITIONS="Waiting=Hold; Parked=Park")
    message = str(refused.value)
    assert "'DEV' is not a service desk project" in message
    assert "'GONE' is not a project, or the account cannot see it" in message
    assert "'OLD' is now the project NEW" in message
    assert "'ITS'" not in message
    assert "users.bob.may_set_states: ['Escalated']" in message
    assert "approvals.high_risk_states: ['Cancelled']" in message
    assert "approvals.high_risk_priorities: ['Critical']" in message
    assert "JIRA_TRANSITIONS: ['parked']" in message
    assert not jira.writes()


def test_priorities_are_only_asked_for_when_a_rule_names_one(jira: Jira) -> None:
    start(jira, POLICY)
    assert not [r for r in jira.requests if r.url.path.endswith("/priority")]


@pytest.mark.parametrize("status", [401, 429, 503])
def test_a_site_that_cannot_be_asked_stops_the_server(jira: Jira, status: int) -> None:
    jira.fails["GET ITS"] = status
    with pytest.raises(cli.CliError, match="could not check the scope file against Jira"):
        start(jira, POLICY)


def required_field(default: bool = False) -> dict[str, Any]:
    return {"resolution": {"name": "Resolution", "required": True, "hasDefaultValue": default}}


def done(identity: str, name: str, **more: Any) -> dict[str, Any]:
    return {"id": identity, "name": name, "to": {"name": "Done"}, **more}


def test_a_transition_that_needs_fields_is_refused_before_anyone_is_asked(
    jira: Jira, state: SqliteState
) -> None:
    jira.more_moves = [done("41", "Resolve", fields=required_field())]
    with pytest.raises(Denied, match="needs fields this server does not fill: Resolution"):
        service(jira, state).preview_change("ITS-1", NOTE, "Done")
    assert not jira.writes()
    asked = [r for r in jira.requests if r.url.path.endswith("/transitions")]
    assert asked[0].url.params["expand"] == "transitions.fields"


def test_a_required_field_with_a_default_is_not_in_the_way(jira: Jira, state: SqliteState) -> None:
    jira.more_moves = [done("41", "Resolve", fields=required_field(default=True))]
    assert commit(jira, state, new_state="Done")["confirmed"] is True


def test_a_transition_needing_fields_still_counts_as_a_choice(
    jira: Jira, state: SqliteState
) -> None:
    # Taking the other one without saying so could cancel what was meant to be resolved.
    jira.more_moves = [done("41", "Resolve", fields=required_field()), done("51", "Cancel")]
    with pytest.raises(Denied, match=r"several transitions lead to 'Done' \(Cancel, Resolve\)"):
        service(jira, state).preview_change("ITS-1", NOTE, "Done")
    assert not jira.writes()


def test_an_empty_list_of_statuses_still_checks_the_states(jira: Jira) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/statuses"):
            return httpx.Response(200, json=[])
        return jira.handle(request)

    with pytest.raises(cli.CliError, match="may_set_states"):
        cli._backend(parse_policy(POLICY), [], ENV, httpx.MockTransport(handle))


def test_several_transitions_to_one_status_need_one_to_be_named(
    jira: Jira, state: SqliteState
) -> None:
    jira.more_moves = [done("41", "Resolve"), done("51", "Cancel request")]
    with pytest.raises(Denied, match=r"Cancel request, Resolve.*JIRA_TRANSITIONS"):
        service(jira, state).preview_change("ITS-1", NOTE, "Done")
    named = JiraBackend(
        SITE,
        "bot@example.com",
        "not-a-token",
        httpx.MockTransport(jira.handle),
        transitions={"done": "cancel request"},
    )
    agent = TicketService(named, parse_policy(POLICY), state, "alice", Clock())
    change_id = agent.preview_change("ITS-1", NOTE, "Done")["change_id"]
    token = approve(state, change_id, "operator", parse_policy(POLICY).limits, Clock())
    assert agent.commit_change(change_id, token)["confirmed"] is True
    assert json.loads(jira.writes()[-1].content) == {"transition": {"id": "51"}}


def test_a_state_the_user_may_not_set_is_refused_without_asking_jira(
    jira: Jira, state: SqliteState
) -> None:
    with pytest.raises(Denied, match="not permitted"):
        service(jira, state).preview_change("ITS-1", None, "Cancelled")
    assert not [r for r in jira.requests if r.url.path.endswith("/transitions")]


def test_transitions_are_named_as_status_and_transition() -> None:
    assert parse_transitions(" Done = Resolve ; Waiting=Hold;") == {
        "done": "Resolve",
        "waiting": "Hold",
    }
    for wrong in ("Done", "Done=", "=Resolve", "Done=a;done=b"):
        with pytest.raises(BackendError, match="JIRA_TRANSITIONS"):
            parse_transitions(wrong)


def test_a_token_with_scopes_goes_to_atlassians_gateway() -> None:
    seen: list[httpx.URL] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url)
        return httpx.Response(404)

    cloud = "0c0ffee0-1111-2222-3333-444455556666"
    gateway = JiraBackend(
        "", "bot@example.com", "not-a-token", httpx.MockTransport(handle), cloud_id=cloud
    )
    assert gateway.get_ticket("ITS-1") is None
    assert seen[0].host == "api.atlassian.com"
    assert seen[0].path == f"/ex/jira/{cloud}/rest/api/2/issue/ITS-1"
    for wrong in ("../..", "abc", f"{cloud}/x"):
        with pytest.raises(BackendError, match="JIRA_CLOUD_ID"):
            JiraBackend("", "bot@example.com", "not-a-token", cloud_id=wrong)


def test_too_many_short_pages_is_an_error_not_a_short_result(jira: Jira) -> None:
    jira.issues = {f"ITS-{n}": issue(f"ITS-{n}") for n in range(1, 31)}
    jira.page_size = 1
    with pytest.raises(BackendError, match="too many short pages"):
        backend(jira).search_tickets("printer", 25, ["ITS"])
