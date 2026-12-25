"""Standard input for the MCP server: split on newlines only, with the calls the SDK
refuses before this package sees them audited.

The SDK reads standard input as text with universal newlines, so a bare carriage return
ends a message. JSON treats one as white space, so a proxy or logger that splits on
newlines sees one message where the server would run two. ``stdio_server`` takes a stdin
of the caller's own but then does not take the descriptor over, so that is done here.
"""

from __future__ import annotations

import io
import json
import os
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

import anyio
from mcp.shared.inbound import InboundLadderRejection, classify_inbound_request
from mcp.types import PROTOCOL_VERSION_META_KEY, JSONRPCRequest, jsonrpc_message_adapter
from pydantic import ValidationError

# Called with the tool's name and arguments as sent, whatever they are, and the answer.
Refused = Callable[[object, object, str], None]

# The SDK's own words, which it does not offer as a constant.
WRONG_ERA = (
    "this connection serves the handshake protocol era; "
    "requests carrying the 2026-07-28 envelope are not accepted on it"
)


@contextmanager
def take_over_stdin() -> Iterator[io.TextIOWrapper]:
    """Standard input as text whose lines end at ``\\n`` alone. Meanwhile descriptor 0 is
    the null device, as in the SDK, so that nothing else can read the client's messages."""
    # Never closed, as in the SDK: a worker thread may still be waiting to read it at the
    # end, and must not find another file under its number. The server does this once.
    wire = os.dup(0)
    try:
        null = os.open(os.devnull, os.O_RDONLY)
        os.dup2(null, 0)
        os.close(null)
        raw = os.fdopen(wire, "rb", closefd=False)
        yield io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="\n")
    finally:
        os.dup2(wire, 0)


class AuditedLines(anyio.AsyncFile[str]):
    """The lines of standard input. Each is looked at before the SDK gets it, and a tool
    call that the SDK will refuse without telling this package is reported: one that is
    not a well-formed request, or that is of the wrong protocol era. The SDK's middleware
    reports the rest. One whose id or method cannot be read is not reported: it is not
    known to be a call."""

    def __init__(self, lines: io.TextIOWrapper, refused: Refused) -> None:
        super().__init__(lines)
        self._refused = refused
        self._modern: bool | None = None  # the first request decides

    async def __aiter__(self) -> AsyncIterator[str]:
        async for line in super().__aiter__():
            self._look(line)
            yield line

    def _look(self, line: str) -> None:
        try:
            message = jsonrpc_message_adapter.validate_json(line, by_name=False)
        except ValidationError as exc:
            call = _malformed_call(line)
            if call is not None:
                unreadable = exc.errors()[0]["type"] == "json_invalid"
                # Its arguments may not be readable, so none are passed on.
                self._refused(call[0], None, "Parse error" if unreadable else "Invalid request")
            return
        if not isinstance(message, JSONRPCRequest):
            return
        params = message.params or {}
        meta = params.get("_meta")
        enveloped = isinstance(meta, Mapping) and PROTOCOL_VERSION_META_KEY in meta
        if self._modern is None:
            self._modern = message.method != "initialize" and enveloped
        if message.method != "tools/call":
            return
        if self._modern:
            route = classify_inbound_request({"method": message.method, "params": message.params})
            if isinstance(route, InboundLadderRejection):
                self._refused(params.get("name"), params.get("arguments"), route.message)
        elif enveloped:
            self._refused(params.get("name"), params.get("arguments"), WRONG_ERA)


def _malformed_call(line: str) -> tuple[object] | None:
    """What a line that is not a well-formed request gives as the tool's name, if it is a
    tool call with an id that can be sent back; None if it is not."""
    try:
        # Reads what the SDK's parser does not: deeper nesting, and half a surrogate pair.
        message: Any = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(message, dict) or message.get("method") != "tools/call":
        return None
    ident = message.get("id")
    if not (is_text(ident) or (isinstance(ident, int) and not isinstance(ident, bool))):
        return None
    params = message.get("params")
    return (params.get("name") if isinstance(params, dict) else None,)


def is_text(value: object) -> bool:
    """Whether a value is text that can be written out: half a surrogate pair cannot."""
    try:
        return isinstance(value, str) and value.encode() is not None
    except UnicodeEncodeError:
        return False
