"""OpenTelemetry tracing: spans say what happened and where to read about it in the audit
log, and never carry what the caller, the ticket or the operator wrote.
"""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import World, call, run
from mcp import Client, MCPError
from mcp.types import INVALID_PARAMS, CallToolRequest, CallToolRequestParams, CallToolResult
from opentelemetry import trace
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind, StatusCode
from test_remote import ALICE, Remote, token

from ticketmcp import telemetry
from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.adapters.slack import SlackClient, SlackNotifier
from ticketmcp.cli import EXIT_ERROR, main
from ticketmcp.operator import approve
from ticketmcp.server import build_server
from ticketmcp.service import TicketService

CANARY = "CANARY7731"
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
TRACEPARENT = f"00-{TRACE_ID}-00f067aa0ba902b7-01"

_EXPORTER = InMemorySpanExporter()
_installed = False


def _install() -> None:
    """One provider for the whole test run: OpenTelemetry lets it be set only once."""
    global _installed
    if _installed:
        return
    provider = trace.get_tracer_provider()
    if not isinstance(provider, TracerProvider):
        provider = TracerProvider()
        trace.set_tracer_provider(provider)
    provider.add_span_processor(SimpleSpanProcessor(_EXPORTER))
    _installed = True


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    _install()
    _EXPORTER.clear()
    yield _EXPORTER
    _EXPORTER.clear()


def _named(found: Sequence[ReadableSpan], name: str) -> list[ReadableSpan]:
    return [s for s in found if s.name == name]


def _tool_calls(found: Sequence[ReadableSpan]) -> list[ReadableSpan]:
    return [s for s in found if s.kind == SpanKind.SERVER and s.name.startswith("tools/call")]


def _dump(found: Sequence[ReadableSpan]) -> str:
    """Everything a span would send to a collector, as one string."""
    return json.dumps(
        [
            {
                "name": s.name,
                "attributes": dict(s.attributes or {}),
                "events": [(e.name, dict(e.attributes or {})) for e in s.events],
                "status": s.status.description,
                "resource": dict(s.resource.attributes),
            }
            for s in found
        ],
        default=str,
    )


def _service(world: World, user: str = "alice") -> TicketService:
    # The default session id is random; the shared fixture's names the user.
    return TicketService(world.backend, world.policy, world.state, user, world.clock)


# --- tool calls ---------------------------------------------------------------------------


def test_a_tool_call_is_one_server_span_that_names_its_audit_entry(
    world: World, spans: InMemorySpanExporter
) -> None:
    service = _service(world)

    async def body() -> None:
        async with Client(build_server(service)) as client:
            assert (await call(client, "get_ticket", {"number": "INC0010001"}))[0] is False

    run(body())
    (server,) = _tool_calls(spans.get_finished_spans())
    assert server.name == "tools/call get_ticket"
    assert server.instrumentation_scope is not None
    assert server.instrumentation_scope.name == "ticketmcp", "the SDK's own span is replaced"
    attributes = dict(server.attributes or {})
    assert attributes["gen_ai.tool.name"] == "get_ticket"
    assert attributes["gen_ai.operation.name"] == "execute_tool"
    assert attributes["ticketmcp.session"] == service.session
    assert attributes["ticketmcp.outcome"] == "allowed"
    (audit,) = [e for e in server.events if e.name == "ticketmcp.audit"]
    entry = world.state.audit_entries()[-1]
    assert dict(audit.attributes or {}) == {
        "ticketmcp.audit.seq": entry.seq,
        "ticketmcp.outcome": "allowed",
    }
    assert server.status.status_code == StatusCode.UNSET


@pytest.mark.filterwarnings("ignore:Pydantic serializer")
@pytest.mark.parametrize("name", [{}, ["get_ticket"], 5, None])
def test_a_tool_name_that_is_not_text_is_refused_as_invalid(world: World, name: Any) -> None:
    """A list or an object once failed as an internal error, in the tracing."""

    async def body() -> None:
        async with Client(build_server(_service(world))) as client:
            request = CallToolRequest.model_construct(
                method="tools/call", params=CallToolRequestParams.model_construct(name=name)
            )
            with pytest.raises(MCPError) as refused:
                await client.session.send_request(request, CallToolResult)
            assert refused.value.error.code == INVALID_PARAMS

    run(body())


def test_a_refused_call_marks_its_span_failed(world: World, spans: InMemorySpanExporter) -> None:
    async def body() -> None:
        async with Client(build_server(_service(world))) as client:
            is_error, _ = await call(
                client, "update_ticket", {"number": "INC0010001", "mode": "dry_run"}
            )
            assert is_error

    run(body())
    (server,) = _tool_calls(spans.get_finished_spans())
    assert server.status.status_code == StatusCode.ERROR
    assert server.status.description is None
    assert dict(server.attributes or {})["error.type"] == "tool_error"
    assert dict(server.attributes or {})["ticketmcp.outcome"] == "denied"


def test_nothing_the_caller_the_ticket_or_the_operator_wrote_reaches_a_span(
    world: World, spans: InMemorySpanExporter
) -> None:
    service = _service(world)
    ticket_text = "Laptop will not connect to office Wi-Fi"
    tokens: list[str] = []

    async def body() -> None:
        async with Client(build_server(service)) as client:
            await call(client, "search_tickets", {"text": f"Wi-Fi {CANARY}"})
            await call(client, "get_ticket", {"number": "INC0010001"})
            await call(client, f"{CANARY}\x1b[31m-tool", {"x": CANARY})
            await call(client, "get_ticket", {"number": 7})
            await call(
                client,
                "update_ticket",
                {"mode": "commit", "change_id": f"chg_{CANARY}", "approval_token": CANARY},
            )
            _, preview = await call(
                client,
                "update_ticket",
                {"mode": "dry_run", "number": "INC0010001", "work_note": f"Note {CANARY}."},
            )
            approval = approve(
                world.state, preview["change_id"], "carol", world.policy.limits, world.clock
            )
            tokens.append(approval)
            await call(
                client,
                "update_ticket",
                {"mode": "commit", "change_id": preview["change_id"], "approval_token": approval},
            )

    run(body())
    found = spans.get_finished_spans()
    dumped = _dump(found)
    assert world.backend.notes["INC0010001"][-1].startswith(f"Note {CANARY}."), "it was written"
    assert CANARY not in dumped
    assert tokens[0] not in dumped
    assert ticket_text not in dumped
    for name in ("alice", "carol"):
        assert name not in dumped, f"the user name {name!r} reached a span"
    names = {s.name for s in found}
    assert "tools/call update_ticket" in names
    assert "ticketmcp approve" in names
    assert "tools/call unknown" in names, "a tool the server does not have is not named"


def test_preview_and_approval_spans_carry_the_change_and_its_progress(
    world: World, spans: InMemorySpanExporter
) -> None:
    service = _service(world)
    preview = service.preview_change("INC0010001", "Rebooted the AP.", None)
    approve(world.state, preview["change_id"], "carol", world.policy.limits, world.clock)
    (approval,) = _named(spans.get_finished_spans(), "ticketmcp approve")
    assert dict(approval.attributes or {}) == {
        "ticketmcp.change_id": preview["change_id"],
        "ticketmcp.approvals": 1,
        "ticketmcp.approvals_needed": 1,
        "ticketmcp.approved": True,
    }


def test_a_failed_approval_names_no_change_it_was_not_given(
    world: World, spans: InMemorySpanExporter
) -> None:
    with pytest.raises(Exception, match="no pending change"):
        approve(world.state, f"chg_{CANARY}", "carol", world.policy.limits, world.clock)
    (approval,) = _named(spans.get_finished_spans(), "ticketmcp approve")
    assert approval.status.status_code == StatusCode.ERROR
    assert dict(approval.attributes or {}) == {"error.type": "ApprovalError"}


def test_the_callers_trace_continues_from_meta(world: World, spans: InMemorySpanExporter) -> None:
    async def body() -> None:
        async with Client(build_server(_service(world))) as client:
            await client.call_tool(
                "get_ticket", {"number": "INC0010001"}, meta={"traceparent": TRACEPARENT}
            )

    run(body())
    (server,) = _tool_calls(spans.get_finished_spans())
    assert server.context is not None
    assert format(server.context.trace_id, "032x") == TRACE_ID


# --- remote mode ----------------------------------------------------------------------------


def test_an_http_request_is_a_span_with_route_and_status_only(
    tmp_path: Path, spans: InMemorySpanExporter
) -> None:
    remote = Remote(tmp_path)
    with remote.client:
        response = remote.post(
            "tools/call",
            {"name": "get_ticket", "arguments": {"number": "INC0010001"}},
            token(ALICE),
            name="get_ticket",
            extra={"traceparent": TRACEPARENT},
        )
        assert response.status_code == 200
        remote.client.get(f"/{CANARY}?q={CANARY}")
        remote.client.get(f"/mcp?q={CANARY}")
    remote.state.close()
    found = spans.get_finished_spans()
    (http,) = _named(found, "POST /mcp")
    assert http.kind == SpanKind.SERVER
    assert dict(http.attributes or {}) == {
        "http.request.method": "POST",
        "http.route": "/mcp",
        "http.response.status_code": 200,
    }
    assert http.context is not None
    assert format(http.context.trace_id, "032x") == TRACE_ID
    (tool,) = _named(found, "tools/call get_ticket")
    assert tool.context is not None
    assert tool.context.trace_id == http.context.trace_id, "one trace from HTTP to the tool"
    assert _named(found, "GET"), "an unknown path is named by its method alone"
    assert CANARY not in _dump(found)
    assert ALICE not in _dump(found), "no subject from the access token"


# --- the ticketing system and Slack ----------------------------------------------------------


def test_a_servicenow_request_is_a_client_span_naming_the_table_only(
    spans: InMemorySpanExporter,
) -> None:
    host = "dev00000.service-now.com"
    statuses = iter([200, 429])

    def answer(request: httpx.Request) -> httpx.Response:
        status = next(statuses)
        if status == 429:
            return httpx.Response(429, headers={"Retry-After": "5"})
        return httpx.Response(200, json={"result": [{"number": "INC0010001", "sys_id": "a1"}]})

    backend = ServiceNowBackend(
        f"https://{host}", "svc_user", "pw-value", transport=httpx.MockTransport(answer)
    )
    backend.get_ticket("INC0010001")
    with pytest.raises(Exception, match=r"rate limit"):
        backend.get_ticket("INC0010001")
    ok, limited = _named(spans.get_finished_spans(), "ServiceNow GET incident")
    assert ok.kind == SpanKind.CLIENT
    assert dict(ok.attributes or {}) == {
        "http.request.method": "GET",
        "ticketmcp.servicenow.table": "incident",
        "http.response.status_code": 200,
    }
    assert limited.status.status_code == StatusCode.ERROR
    assert dict(limited.attributes or {})["error.type"] == "RateLimitedError"
    dumped = _dump(spans.get_finished_spans())
    assert host not in dumped
    assert "INC0010001" not in dumped
    assert "pw-value" not in dumped


def test_the_slack_post_continues_the_previews_trace_on_its_own_thread(
    world: World, spans: InMemorySpanExporter
) -> None:
    def slack(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    def on_a_thread(job: Any) -> None:
        worker = threading.Thread(target=job)
        worker.start()
        worker.join()

    client = SlackClient("xoxb-test-token", transport=httpx.MockTransport(slack))
    notifier = SlackNotifier(client, "C0OPS0001", world.state, run=on_a_thread)
    service = TicketService(
        world.backend, world.policy, world.state, "alice", world.clock, notifier=notifier
    )
    with telemetry.span("outer") as outer:
        service.preview_change("INC0010001", "Rebooted the AP.", None)
    (post,) = _named(spans.get_finished_spans(), "Slack chat.postMessage")
    assert post.parent is not None
    assert post.parent.span_id == outer.get_span_context().span_id
    assert dict(post.attributes or {})["http.response.status_code"] == 200
    assert "xoxb" not in _dump(spans.get_finished_spans())


# --- the module itself -----------------------------------------------------------------------


def test_an_exception_is_recorded_by_its_type_never_its_message(
    spans: InMemorySpanExporter,
) -> None:
    with pytest.raises(ValueError, match=CANARY), telemetry.span("work"):
        raise ValueError(CANARY)
    (work,) = spans.get_finished_spans()
    assert work.status.status_code == StatusCode.ERROR
    assert work.status.description is None
    assert work.events == ()
    assert CANARY not in _dump([work])


@pytest.mark.parametrize(
    "entries",
    [None, {}, {"traceparent": "garbage"}, {"traceparent": 7}, {"other": TRACEPARENT}],
)
def test_a_missing_or_malformed_trace_context_is_ignored(entries: Any) -> None:
    assert telemetry.parent_from(entries) is None


def test_tracing_is_off_unless_asked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(trace, "set_tracer_provider", calls.append)
    telemetry.setup_from_environment({})()
    telemetry.setup_from_environment({"TICKET_MCP_TRACING": "off"})()
    assert calls == []


@pytest.mark.parametrize("mode", ["console", "otlp", " OTLP "])
def test_tracing_on_sets_a_provider_named_for_the_service(
    mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(trace, "set_tracer_provider", calls.append)
    stop = telemetry.setup_from_environment(
        {
            "TICKET_MCP_TRACING": mode,
            "OTEL_SERVICE_NAME": "tickets-east",
            "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318",
        }
    )
    (provider,) = calls
    assert provider.resource.attributes["service.name"] == "tickets-east"
    stop()


def test_an_unknown_mode_or_a_missing_sdk_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(telemetry.TelemetryConfigError, match="one of: off, otlp, console"):
        telemetry.setup_from_environment({"TICKET_MCP_TRACING": "jaeger"})
    monkeypatch.setitem(sys.modules, "opentelemetry.sdk.trace", None)
    with pytest.raises(telemetry.TelemetryConfigError, match=r"ticketmcp\[otel\]"):
        telemetry.setup_from_environment({"TICKET_MCP_TRACING": "console"})


def test_serve_refuses_an_unknown_tracing_mode(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(root)
    monkeypatch.setenv("TICKET_MCP_TRACING", "jaeger")
    assert main(["serve"]) == EXIT_ERROR
    assert "TICKET_MCP_TRACING must be one of" in capsys.readouterr().err
