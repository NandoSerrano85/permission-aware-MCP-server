"""Contract tests for the ServiceNow adapter against a stand-in HTTP transport.

They pin the requests the adapter sends and how it reads responses, using the shapes
in ServiceNow's Table API reference. They do not show that a live instance accepts
them. Run the live checks in the README against your own developer instance.
"""

from __future__ import annotations

import base64
import json
from dataclasses import replace
from typing import Any

import httpx
import pytest

from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.domain.models import Change, Ticket
from ticketmcp.ports import BackendError

URL = "https://dev00000.service-now.com"
ROW = {
    "number": "INC0010001",
    "sys_id": "abc123",
    "short_description": "Wi-Fi down",
    "description": "No internet",
    "state": "New",
    "assignment_group": {"display_value": "Service Desk", "link": "https://example.invalid/g"},
    "priority": "3 - Moderate",
    "sys_mod_count": "4",
}


def _backend(handler: Any) -> tuple[ServiceNowBackend, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    return ServiceNowBackend(
        URL, "svc_user", "s3cret-pass", transport=httpx.MockTransport(record)
    ), seen


def test_a_later_page_is_asked_for_with_an_offset_in_a_total_order() -> None:
    backend, seen = _backend(lambda r: httpx.Response(200, json={"result": [ROW]}))
    backend.search_tickets("wi-fi", 11, ["Service Desk"], offset=40)
    params = seen[0].url.params
    assert params["sysparm_offset"] == "40"
    assert params["sysparm_limit"] == "11"
    # Ties on the update time are broken by sys_id, so an offset always means one place.
    assert params["sysparm_query"].endswith("^ORDERBYDESCsys_updated_on^ORDERBYsys_id")


def test_search_sends_an_encoded_query_with_basic_auth() -> None:
    backend, seen = _backend(lambda r: httpx.Response(200, json={"result": [ROW]}))
    tickets = backend.search_tickets("wi-fi", 5, ["Network", "Service Desk"])
    request = seen[0]
    assert request.method == "GET"
    assert request.url.path == "/api/now/table/incident"
    assert (
        request.url.params["sysparm_query"]
        == "short_descriptionLIKEwi-fi^assignment_group.name=Network"
        "^ORassignment_group.name=Service Desk^ORDERBYDESCsys_updated_on^ORDERBYsys_id"
    )
    assert request.url.params["sysparm_limit"] == "5"
    assert "sysparm_offset" not in request.url.params, "the first page needs no offset"
    assert request.url.params["sysparm_display_value"] == "true"
    fields = request.url.params["sysparm_fields"].split(",")
    assert "sys_mod_count" in fields
    assert "description" not in fields, "a search does not fetch what it will not return"
    assert (
        request.headers["Authorization"]
        == "Basic " + base64.b64encode(b"svc_user:s3cret-pass").decode()
    )
    assert tickets == [
        Ticket(
            "INC0010001",
            "abc123",
            "Wi-Fi down",
            "No internet",
            "New",
            "Service Desk",
            "3 - Moderate",
            "4",
        )
    ]
    backend.close()


def test_search_with_no_groups_never_sends_an_unfiltered_query() -> None:
    backend, seen = _backend(lambda r: httpx.Response(200, json={"result": [ROW]}))
    assert backend.search_tickets("wi-fi", 5, []) == []
    assert seen == []


def test_get_ticket_queries_by_number() -> None:
    backend, seen = _backend(lambda r: httpx.Response(200, json={"result": [ROW]}))
    ticket = backend.get_ticket("INC0010001")
    assert seen[0].url.params["sysparm_query"] == "number=INC0010001"
    assert seen[0].url.params["sysparm_limit"] == "1"
    assert "description" in seen[0].url.params["sysparm_fields"].split(",")
    assert ticket is not None
    assert ticket.version == "4"
    empty, _ = _backend(lambda r: httpx.Response(200, json={"result": []}))
    assert empty.get_ticket("INC0099999") is None


def test_knowledge_search_reads_published_articles() -> None:
    row = {
        "number": "KB0001001",
        "short_description": "Reconnect Wi-Fi",
        "text": "Forget the network.",
    }
    backend, seen = _backend(lambda r: httpx.Response(200, json={"result": [row]}))
    articles = backend.search_knowledge("wi-fi", 3)
    assert seen[0].url.path == "/api/now/table/kb_knowledge"
    assert (
        seen[0].url.params["sysparm_query"] == "workflow_state=published^short_descriptionLIKEwi-fi"
    )
    assert (articles[0].number, articles[0].title) == ("KB0001001", "Reconnect Wi-Fi")


def test_update_patches_only_the_approved_fields() -> None:
    updated = {**ROW, "state": "In Progress", "sys_mod_count": "5"}
    backend, seen = _backend(lambda r: httpx.Response(200, json={"result": updated}))
    ticket = Ticket("INC0010001", "abc123", "s", "d", "New", "Service Desk", "3", "4")
    result = backend.update_ticket(
        ticket, Change(work_note="Rebooted the AP.", state="In Progress")
    )
    request = seen[0]
    assert request.method == "PATCH"
    assert request.url.path == "/api/now/table/incident/abc123"
    assert json.loads(request.content) == {"work_notes": "Rebooted the AP.", "state": "In Progress"}
    assert request.url.params["sysparm_input_display_value"] == "true"
    assert (result.state, result.version) == ("In Progress", "5")
    backend.update_ticket(ticket, Change(work_note="only a note"))
    assert json.loads(seen[1].content) == {"work_notes": "only a note"}


JOURNAL = (
    "2026-12-21 10:01:00 - Alice Smith (Work notes)\nRebooted the AP.\n\n[ticket-mcp] "
    "Requested by alice through an AI agent; approved by bob. Change chg_Ab-9_x.\n\n"
    "2026-12-20 09:00:00 - Bob Jones (Work notes)\nEarlier note.\n\n"
)


def test_a_write_is_read_back_by_sys_id_with_its_work_notes() -> None:
    row = {**ROW, "state": "In Progress", "work_notes": JOURNAL}
    backend, seen = _backend(lambda r: httpx.Response(200, json={"result": [row]}))
    ticket = backend.get_ticket("INC0010001")
    assert ticket is not None
    after = backend.read_back(ticket, "chg_Ab-9_x")
    request = seen[-1]
    assert request.method == "GET"
    assert request.url.path == "/api/now/table/incident"
    assert request.url.params["sysparm_query"] == "sys_id=abc123"
    assert request.url.params["sysparm_limit"] == "1"
    # Without display values the Table API returns no journal text at all.
    assert request.url.params["sysparm_display_value"] == "true"
    assert "work_notes" in request.url.params["sysparm_fields"].split(",")
    assert after is not None
    assert after.note_found is True
    assert after.ticket.state == "In Progress"
    assert backend.read_back(ticket, "chg_other") == replace(after, note_found=False)


def test_a_read_back_with_no_journal_or_no_row_finds_nothing() -> None:
    backend, _ = _backend(lambda r: httpx.Response(200, json={"result": [ROW]}))
    ticket = backend.get_ticket("INC0010001")
    assert ticket is not None
    after = backend.read_back(ticket, "chg_Ab-9_x")
    assert after is not None
    assert after.note_found is False
    gone, _ = _backend(lambda r: httpx.Response(200, json={"result": []}))
    assert gone.read_back(ticket, "chg_Ab-9_x") is None


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(401), "refused the account"),
        (httpx.Response(403), "refused the account"),
        (httpx.Response(500), "HTTP 500"),
        (httpx.Response(200, text="<html>login</html>"), "unexpected response"),
        (httpx.Response(200, json={"error": "x"}), "unexpected response"),
    ],
)
def test_failures_become_backend_errors_without_credentials(
    response: httpx.Response, message: str
) -> None:
    backend, _ = _backend(lambda r: response)
    with pytest.raises(BackendError, match=message) as excinfo:
        backend.get_ticket("INC0010001")
    assert "s3cret-pass" not in str(excinfo.value)
    assert "svc_user" not in str(excinfo.value)


def test_network_errors_do_not_leak_the_address_or_credentials() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url} as svc_user:s3cret-pass")

    backend, _ = _backend(boom)
    with pytest.raises(BackendError) as excinfo:
        backend.search_tickets("x", 1, ["Service Desk"])
    assert str(excinfo.value) == "ticketing system unreachable (ConnectError)"
    assert excinfo.value.__cause__ is None, (
        "the original error, which may hold the URL, is not chained"
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://dev00000.service-now.com",
        "https://evil.example",
        "https://service-now.com.evil.example",
        "",
        "ftp://dev00000.service-now.com",
    ],
)
def test_credentials_are_only_ever_sent_to_a_servicenow_host_over_tls(url: str) -> None:
    with pytest.raises(BackendError, match="https ServiceNow address"):
        ServiceNowBackend(url, "svc_user", "s3cret-pass")


def test_missing_credentials_are_refused_and_repr_hides_everything() -> None:
    with pytest.raises(BackendError, match="must both be set"):
        ServiceNowBackend(URL, "svc_user", "")
    backend, _ = _backend(lambda r: httpx.Response(200, json={"result": []}))
    assert "s3cret" not in repr(backend)
    assert "dev00000" not in repr(backend)


def test_redirects_are_not_followed() -> None:
    backend, seen = _backend(
        lambda r: httpx.Response(302, headers={"Location": "https://evil.example/"})
    )
    with pytest.raises(BackendError):
        backend.get_ticket("INC0010001")
    assert len(seen) == 1, "the credentials were not replayed to the redirect target"
