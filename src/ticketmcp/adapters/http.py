"""What every adapter that talks to a ticketing system over HTTP does the same way.

A status becomes a ``BackendError`` that names no address, ticket or credential. An
answer in a shape the adapter did not expect becomes one too: after a write, the service
reads the ticket again, and anything else raised there would lose the outcome.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable
from email.utils import parsedate_to_datetime
from typing import Any, TypeVar
from urllib.parse import urlsplit

import httpx
from opentelemetry.trace import SpanKind

from ticketmcp import telemetry
from ticketmcp.ports import BackendError, RateLimitedError

# Seconds to wait after a 429 that names no time. ServiceNow's rate-limit rules send
# Retry-After; a 429 from a full request queue may not.
DEFAULT_RETRY_AFTER = 10.0

# At INFO, which the MCP server turns on, httpx logs every request's full address: the
# site, ticket numbers and search words. Every adapter and client here imports httpx.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)

_T = TypeVar("_T")
_WORD = re.compile(r"[^\W_]+")
UNEXPECTED = "ticketing system returned an unexpected response"


def retry_after(value: str | None, now: float | None = None) -> float:
    """Seconds a ``Retry-After`` header asks for: a number of seconds, or an HTTP date.

    Anything else, or nothing, is ``DEFAULT_RETRY_AFTER``. Never below zero.
    """
    if not value:
        return DEFAULT_RETRY_AFTER
    text = value.strip()
    try:
        seconds = float(text)
    except ValueError:
        try:
            when = parsedate_to_datetime(text).timestamp()
        except (TypeError, ValueError, IndexError, OverflowError):
            return DEFAULT_RETRY_AFTER
        seconds = when - (time.time() if now is None else now)
    if seconds != seconds:  # NaN
        return DEFAULT_RETRY_AFTER
    return max(seconds, 0.0)


def site_base(url: str, suffixes: tuple[str, ...], message: str) -> str:
    """``https://<host>`` for an address on one of the vendor's own domains.

    Raises:
        BackendError: for any other address, so credentials go to no other host.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme != "https" or not host.endswith(suffixes):
        raise BackendError(message)
    return f"https://{host}"


def search_words(text: str) -> str:
    """The letters and digits of a search term, as lower-case words.

    Each system's query language has its own operators, and none of them is a letter or
    a digit. Lower case keeps a word such as OR from being read as one.
    """
    return " ".join(_WORD.findall(text.lower()))


def parsed(read: Callable[[Any], _T], value: Any) -> _T:
    """``read(value)``, with a response of the wrong shape reported as a ``BackendError``."""
    try:
        return read(value)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        raise BackendError(UNEXPECTED) from None


class HttpBackend:
    """One HTTP connection to a ticketing system. Subclasses set ``system``."""

    system = "ticketing system"

    def __init__(self, client: httpx.Client) -> None:
        self._client = client

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<address and credentials hidden>)"

    def close(self) -> None:
        self._client.close()

    def _call(
        self,
        operation: str,
        method: str,
        path: str,
        *,
        missing_is_none: bool = False,
        params: dict[str, str] | None = None,
        json: dict[str, Any] | None = None,
    ) -> Any:
        """The response's JSON, or ``None`` if it has no body. ``operation`` names the
        call in traces, which never see the path."""
        with telemetry.span(
            f"{self.system} {method} {operation}",
            {"http.request.method": method, "ticketmcp.backend.operation": operation},
            kind=SpanKind.CLIENT,
        ) as span:
            try:
                response = self._client.request(method, path, params=params, json=json)
            except httpx.HTTPError as exc:
                raise BackendError(f"ticketing system unreachable ({type(exc).__name__})") from None
            span.set_attribute("http.response.status_code", response.status_code)
            status = response.status_code
            if status == 429:
                raise RateLimitedError(retry_after(response.headers.get("Retry-After")))
            if status in (401, 403):
                raise BackendError("ticketing system refused the account's credentials or role")
            if status == 404 and missing_is_none:
                return None
            if status == 409:
                raise BackendError("the ticket changed while it was being written")
            if status >= 300:
                raise BackendError(f"ticketing system returned HTTP {status}")
            if not response.content:
                return None
            return parsed(lambda r: r.json(), response)
