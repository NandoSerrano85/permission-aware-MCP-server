"""ServiceNow backend over the Table API.

Built from the Table API reference: ``GET /api/now/table/{table}`` with
``sysparm_query``, ``sysparm_fields``, ``sysparm_limit`` and ``sysparm_display_value``,
and ``PATCH /api/now/table/{table}/{sys_id}``. It is tested against a stand-in HTTP
transport, not a live instance; see the README for what that does and does not show.

Credentials are passed in by the caller, which reads them from the environment. They
appear in no log line, no error message and no ``repr``.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from opentelemetry.trace import SpanKind

from ticketmcp import telemetry
from ticketmcp.domain.models import AfterWrite, Article, Change, Ticket
from ticketmcp.ports import BackendError, RateLimitedError

_SUMMARY_FIELDS = "number,sys_id,short_description,state,assignment_group,priority,sys_mod_count"
_TICKET_FIELDS = f"{_SUMMARY_FIELDS},description"
_ARTICLE_FIELDS = "number,short_description,text"
_ALLOWED_HOST_SUFFIXES = (".service-now.com", ".servicenow.com")
# Seconds to wait after a 429 that names no time. ServiceNow's rate-limit rules send
# Retry-After; a 429 from a full request queue may not.
DEFAULT_RETRY_AFTER = 10.0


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


def instance_base(instance_url: str) -> str:
    """``https://<host>`` for a ServiceNow instance address.

    Raises:
        BackendError: if it is not an https ServiceNow address. Credentials and tokens go
            to no other host.
    """
    parts = urlsplit(instance_url)
    host = parts.hostname or ""
    if parts.scheme != "https" or not host.endswith(_ALLOWED_HOST_SUFFIXES):
        raise BackendError("SERVICENOW_INSTANCE_URL must be an https ServiceNow address")
    return f"https://{host}"


def _text(value: Any) -> str:
    # With sysparm_display_value=true a reference field arrives as {"display_value": ...}.
    if isinstance(value, dict):
        return str(value.get("display_value") or "")
    return "" if value is None else str(value)


class ServiceNowBackend:
    """Read incidents and knowledge articles, and apply one approved change."""

    def __init__(
        self,
        instance_url: str,
        user: str = "",
        password: str = "",
        transport: httpx.BaseTransport | None = None,
        timeout: float = 15.0,
        *,
        auth: httpx.Auth | None = None,
    ) -> None:
        """Connect with the shared integration account, or with ``auth`` if given.

        ``auth`` is how the server acts as each person (see ``servicenow_auth``).
        """
        base = instance_base(instance_url)
        if auth is None:
            if not user or not password:
                raise BackendError("SERVICENOW_USER and SERVICENOW_PASSWORD must both be set")
            auth = httpx.BasicAuth(user, password)
        self._auth = auth
        self._client = httpx.Client(
            base_url=base,
            auth=auth,
            headers={"Accept": "application/json"},
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )

    def __repr__(self) -> str:
        return "ServiceNowBackend(<instance and credentials hidden>)"

    def close(self) -> None:
        self._client.close()
        closer = getattr(self._auth, "close", None)
        if closer is not None:
            closer()

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        # The table only: no address, no query, no sys_id.
        table = path.removeprefix("/api/now/table/").split("/", 1)[0]
        with telemetry.span(
            f"ServiceNow {method} {table}",
            {"http.request.method": method, "ticketmcp.servicenow.table": table},
            kind=SpanKind.CLIENT,
        ) as span:
            try:
                response = self._client.request(method, path, **kwargs)
            except httpx.HTTPError as exc:
                raise BackendError(f"ticketing system unreachable ({type(exc).__name__})") from None
            span.set_attribute("http.response.status_code", response.status_code)
            return self._result(response)

    @staticmethod
    def _result(response: httpx.Response) -> Any:
        if response.status_code == 429:
            raise RateLimitedError(retry_after(response.headers.get("Retry-After")))
        if response.status_code in (401, 403):
            raise BackendError("ticketing system refused the account's credentials or role")
        if response.status_code >= 400:
            raise BackendError(f"ticketing system returned HTTP {response.status_code}")
        try:
            return response.json()["result"]
        except (ValueError, KeyError, TypeError):
            raise BackendError("ticketing system returned an unexpected response") from None

    @staticmethod
    def _ticket(row: dict[str, Any]) -> Ticket:
        return Ticket(
            number=_text(row.get("number")),
            sys_id=_text(row.get("sys_id")),
            short_description=_text(row.get("short_description")),
            description=_text(row.get("description")),
            state=_text(row.get("state")),
            assignment_group=_text(row.get("assignment_group")),
            priority=_text(row.get("priority")),
            version=_text(row.get("sys_mod_count")),
        )

    def _incidents(self, query: str, limit: int, fields: str, offset: int = 0) -> list[Ticket]:
        params = {
            "sysparm_query": query,
            "sysparm_fields": fields,
            "sysparm_limit": str(limit),
            "sysparm_display_value": "true",
        }
        if offset:
            params["sysparm_offset"] = str(offset)
        rows = self._request("GET", "/api/now/table/incident", params=params)
        return [self._ticket(row) for row in rows]

    def search_tickets(
        self, text: str, limit: int, groups: Sequence[str], offset: int = 0
    ) -> list[Ticket]:
        if not groups:
            return []
        # `text` has passed sanitize.search_term and `groups` come from the scope file,
        # which refuses "^", so neither holds a separator. "^OR" binds to the condition
        # before it: text AND (group OR group).
        allowed = "^OR".join(f"assignment_group.name={group}" for group in groups)
        # Pages are cut with sysparm_offset. sys_id breaks ties between tickets updated in
        # the same second, so the order, and so what an offset points at, is total. A
        # ticket updated between two pages moves to the front, and the next page may
        # repeat one ticket; the group filter still applies to every page.
        return self._incidents(
            f"short_descriptionLIKE{text}^{allowed}^ORDERBYDESCsys_updated_on^ORDERBYsys_id",
            limit,
            _SUMMARY_FIELDS,
            offset,
        )

    def get_ticket(self, number: str) -> Ticket | None:
        rows = self._incidents(f"number={number}", 1, _TICKET_FIELDS)
        return rows[0] if rows else None

    def search_knowledge(self, text: str, limit: int) -> list[Article]:
        rows = self._request(
            "GET",
            "/api/now/table/kb_knowledge",
            params={
                "sysparm_query": f"workflow_state=published^short_descriptionLIKE{text}",
                "sysparm_fields": _ARTICLE_FIELDS,
                "sysparm_limit": str(limit),
            },
        )
        return [
            Article(_text(r.get("number")), _text(r.get("short_description")), _text(r.get("text")))
            for r in rows
        ]

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        body: dict[str, str] = {}
        if change.work_note is not None:
            body["work_notes"] = change.work_note
        if change.state is not None:
            body["state"] = change.state
        row = self._request(
            "PATCH",
            f"/api/now/table/incident/{ticket.sys_id}",
            params={
                "sysparm_fields": _TICKET_FIELDS,
                "sysparm_display_value": "true",
                "sysparm_input_display_value": "true",
            },
            json=body,
        )
        return self._ticket(row)

    def read_back(self, ticket: Ticket, marker: str) -> AfterWrite | None:
        # With display values on, the Table API returns a journal field such as
        # work_notes as one string holding every entry, each under its own header; with
        # them off it returns no journal text. The incident's own read access is enough.
        rows = self._request(
            "GET",
            "/api/now/table/incident",
            params={
                # sys_id came from ServiceNow itself, not from a request.
                "sysparm_query": f"sys_id={ticket.sys_id}",
                "sysparm_fields": f"{_TICKET_FIELDS},work_notes",
                "sysparm_limit": "1",
                "sysparm_display_value": "true",
            },
        )
        if not rows:
            return None
        row = rows[0]
        return AfterWrite(self._ticket(row), marker in _text(row.get("work_notes")))
