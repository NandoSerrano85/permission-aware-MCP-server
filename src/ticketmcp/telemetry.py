"""OpenTelemetry tracing: off by default, and never a copy of the data.

Spans are recorded through the OpenTelemetry API, which the MCP SDK already depends on.
Without an SDK and an exporter they cost almost nothing and go nowhere. An operator turns
tracing on with ``TICKET_MCP_TRACING`` (``otlp`` or ``console``); the exporter then reads
the standard ``OTEL_*`` variables (``OTEL_EXPORTER_OTLP_ENDPOINT``, ``OTEL_SERVICE_NAME``
and so on).

What a span may hold is decided here and in the few places that call it: method and tool
names, outcomes, the change id, the risk, counts, HTTP methods, routes and status codes,
and the random session id with the sequence number of each audit entry the call wrote.
Never the arguments, ticket text, work notes, tokens, user names, an exception's message,
a URL's query or the ticketing system's address. The audit log is the one place that
says who did what; a trace says which audit entries to read.
"""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import propagate, trace
from opentelemetry.trace import SpanKind, Status, StatusCode

from ticketmcp import __version__

log = logging.getLogger(__name__)

SETTING = "TICKET_MCP_TRACING"
MODES = ("off", "otlp", "console")
TRACER = "ticketmcp"

AttributeValue = str | bool | int | float


class TelemetryConfigError(ValueError):
    """Tracing was asked for but cannot be set up. The message says why."""


@contextmanager
def span(
    name: str,
    attributes: Mapping[str, AttributeValue] | None = None,
    kind: SpanKind = SpanKind.INTERNAL,
    parent: otel_context.Context | None = None,
) -> Iterator[trace.Span]:
    """A span around the block: a child of ``parent`` if given, else of the current one.
    An exception that escapes marks it failed with the exception's type, never its
    message, which may hold the caller's data."""
    tracer = trace.get_tracer(TRACER, __version__)
    with tracer.start_as_current_span(
        name,
        context=parent,
        kind=kind,
        attributes=dict(attributes or {}),
        record_exception=False,
        set_status_on_exception=False,
    ) as current:
        try:
            yield current
        except BaseException as exc:
            _fail(current, type(exc).__name__)
            raise


def _fail(current: trace.Span, error_type: str) -> None:
    current.set_attribute("error.type", error_type)
    current.set_status(Status(StatusCode.ERROR))


def annotate(attributes: Mapping[str, AttributeValue | None]) -> None:
    """Set attributes on the current span. ``None`` values are left out."""
    current = trace.get_current_span()
    for key, value in attributes.items():
        if value is not None:
            current.set_attribute(key, value)


def event(name: str, attributes: Mapping[str, AttributeValue]) -> None:
    """Add an event to the current span."""
    trace.get_current_span().add_event(name, dict(attributes))


def failed(error_type: str) -> None:
    """Mark the current span failed, with a short type such as ``denied``."""
    _fail(trace.get_current_span(), error_type)


def parent_from(entries: Mapping[str, Any] | None) -> otel_context.Context | None:
    """The trace context in W3C ``traceparent``/``tracestate`` entries, or None when there
    is none or it is malformed, so that a span falls back to its ambient parent."""
    if not entries:
        return None
    try:
        found = propagate.extract({k: v for k, v in entries.items() if isinstance(v, str)})
    except (ValueError, TypeError):
        return None
    return found if trace.get_current_span(found).get_span_context().is_valid else None


def carrier() -> dict[str, str]:
    """The current trace context as W3C entries, to continue it on another thread."""
    entries: dict[str, str] = {}
    propagate.inject(entries)
    return entries


@contextmanager
def continued(entries: Mapping[str, str]) -> Iterator[None]:
    """Within it, new spans continue the trace that ``carrier()`` captured."""
    parent = parent_from(entries)
    if parent is None:
        yield
        return
    token = otel_context.attach(parent)
    try:
        yield
    finally:
        otel_context.detach(token)


def setup_from_environment(environ: Mapping[str, str] = os.environ) -> Callable[[], None]:
    """Turn tracing on as ``TICKET_MCP_TRACING`` says. Returns a function that flushes
    and stops it, to call on shutdown.

    Raises:
        TelemetryConfigError: on an unknown mode, or when the SDK or exporter is missing.
    """
    mode = (environ.get(SETTING) or "off").strip().lower()
    if mode not in MODES:
        raise TelemetryConfigError(f"{SETTING} must be one of: {', '.join(MODES)}")
    if mode == "off":
        return lambda: None
    try:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import (
            BatchSpanProcessor,
            ConsoleSpanExporter,
            SpanExporter,
        )

        exporter: SpanExporter
        if mode == "otlp":
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

            exporter = OTLPSpanExporter()
        else:
            # Standard error: over stdio, standard output is the MCP channel.
            exporter = ConsoleSpanExporter(out=sys.stderr)
    except ImportError:
        raise TelemetryConfigError(
            f"{SETTING}={mode} needs the tracing extras: pip install 'ticketmcp[otel]'"
        ) from None
    resource = Resource.create(
        {
            "service.name": environ.get("OTEL_SERVICE_NAME") or "ticket-mcp",
            "service.version": __version__,
        }
    )
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    log.info("tracing on: %s", mode)
    return provider.shutdown
