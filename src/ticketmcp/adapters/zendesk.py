"""Zendesk Support and Help Center, over their REST APIs.

Built from Zendesk's API reference and tested against a stand-in HTTP transport, not a
live account; see the README.

A ticket's number is its id and its assignment group is its group's **name**. A change is
one ``PUT``: a private comment and, if asked, a status, sent with ``safe_update`` and the
``updated_at`` the preview saw, so Zendesk itself refuses a ticket that has moved on.
The note is sent as escaped, preformatted HTML, so markdown or HTML in it stays text.
"""

from __future__ import annotations

import html
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import replace
from html.parser import HTMLParser
from typing import Any

import httpx

from ticketmcp.adapters.http import HttpBackend, parsed, search_words, site_base
from ticketmcp.domain.models import AfterWrite, Article, Change, Ticket
from ticketmcp.domain.sanitize import InvalidInput
from ticketmcp.ports import BackendError

_NUMBER = re.compile(r"[1-9][0-9]{0,11}")
PAGE = 100
MAX_SEARCH_RESULTS = 1000  # Zendesk's search returns no more
MAX_GROUP_PAGES = 50
GROUP_SECONDS = 300  # how long group names are kept
_BLOCKS = frozenset({"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"})


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style"):
            self._hidden += 1
        elif tag in _BLOCKS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._hidden:
            self._hidden -= 1

    def handle_data(self, data: str) -> None:
        if not self._hidden:
            self.parts.append(data)


def article_text(body: str) -> str:
    """The words of an article's HTML."""
    reader = _Text()
    reader.feed(body)
    reader.close()
    return re.sub(r"\n\s*\n+", "\n", "".join(reader.parts)).strip()


class ZendeskBackend(HttpBackend):
    """Read tickets and articles, and apply one approved change."""

    system = "Zendesk"
    states: frozenset[str] | None = frozenset(
        {"new", "open", "pending", "hold", "solved", "closed"}
    )
    # The API takes neither of the other two for an existing ticket.
    settable_states: frozenset[str] | None = frozenset({"open", "pending", "hold", "solved"})
    priorities: frozenset[str] | None = frozenset({"low", "normal", "high", "urgent"})
    group_format: re.Pattern[str] | None = None

    def __init__(
        self,
        url: str,
        oauth_token: str,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        base = site_base(url, (".zendesk.com",), "ZENDESK_URL must be an https zendesk.com address")
        if not oauth_token:
            raise BackendError("ZENDESK_OAUTH_TOKEN must be set")
        super().__init__(
            httpx.Client(
                base_url=base,
                headers={"Accept": "application/json", "Authorization": f"Bearer {oauth_token}"},
                timeout=timeout,
                transport=transport,
                follow_redirects=False,
            )
        )
        self._clock = clock
        self._lock = threading.Lock()
        self._groups: dict[int, str] = {}
        self._groups_read: float | None = None
        self._no_such_group: set[int] = set()

    def ticket_number(self, text: str) -> str:
        number = text.strip().removeprefix("#")
        if not _NUMBER.fullmatch(number):
            raise InvalidInput("ticket number must be a ticket id, such as 1234")
        return number

    def check_note(self, note: str) -> None:
        # Zendesk may fill in its placeholders, so the ticket would hold something the
        # operator never saw. Escaping does not touch them.
        if "{{" in note or "{%" in note:
            raise InvalidInput("work note may not contain {{ or {% in this ticketing system")

    def _group_names(self, missing: int | None = None) -> dict[int, str]:
        """Group id to name, read again when old or when ``missing`` is new to it. An id
        that a fresh read did not explain, such as a deleted group's, is not asked twice."""
        with self._lock:
            fresh = self._groups_read is not None and (
                self._clock() - self._groups_read < GROUP_SECONDS
            )
            if not fresh:
                self._no_such_group.clear()
            elif missing is None or missing in self._groups or missing in self._no_such_group:
                return self._groups
            names: dict[int, str] = {}
            for number in range(1, MAX_GROUP_PAGES + 1):
                page = self._call(
                    "groups",
                    "GET",
                    "/api/v2/groups",
                    params={"per_page": str(PAGE), "page": str(number)},
                )
                names.update(
                    parsed(lambda p: {int(g["id"]): str(g["name"]) for g in p["groups"]}, page)
                )
                if not parsed(lambda p: p.get("next_page"), page):
                    break
            self._groups, self._groups_read = names, self._clock()
            if missing is not None and missing not in names:
                self._no_such_group.add(missing)
            return names

    def _ticket(self, row: dict[str, Any]) -> Ticket:
        group = parsed(lambda r: None if r.get("group_id") is None else int(r["group_id"]), row)
        name = "" if group is None else self._group_names(group).get(group, "")
        return parsed(
            lambda r: Ticket(
                number=str(int(r["id"])),
                sys_id=str(int(r["id"])),
                short_description=str(r.get("subject") or ""),
                description=str(r.get("description") or ""),
                state=str(r["status"]),
                assignment_group=name,
                priority=str(r.get("priority") or ""),
                version=str(r["updated_at"]),
            ),
            row,
        )

    def search_tickets(
        self, text: str, limit: int, groups: Sequence[str], offset: int = 0
    ) -> list[Ticket]:
        words = search_words(text)
        if not groups or not words or offset >= MAX_SEARCH_RESULTS:
            return []
        wanted = set(groups)
        ids = sorted(i for i, name in self._group_names().items() if name in wanted)
        # With no group of the user's to name, there is nothing to search: a query
        # without one would search them all. Repeating `group:` means any of them.
        if not ids:
            return []
        query = " ".join(["type:ticket", *(f"group:{i}" for i in ids), f'subject:"{words}"'])
        end = min(offset + limit, MAX_SEARCH_RESULTS)
        first = offset // PAGE
        rows: list[dict[str, Any]] = []
        for number in range(first + 1, (end - 1) // PAGE + 2):
            page = self._call(
                "search",
                "GET",
                "/api/v2/search",
                params={
                    "query": query,
                    "sort_by": "updated_at",
                    "sort_order": "desc",
                    "per_page": str(PAGE),
                    "page": str(number),
                },
            )
            rows += parsed(lambda p: list(p["results"]), page)
            if not parsed(lambda p: p.get("next_page"), page):
                break
        return [self._ticket(row) for row in rows[offset - first * PAGE : end - first * PAGE]]

    def get_ticket(self, number: str) -> Ticket | None:
        found = self._call("ticket", "GET", f"/api/v2/tickets/{number}", missing_is_none=True)
        return None if found is None else self._ticket(parsed(lambda f: f["ticket"], found))

    def search_knowledge(self, text: str, limit: int) -> list[Article]:
        words = search_words(text)
        if not words:
            return []
        page = self._call(
            "knowledge",
            "GET",
            "/api/v2/help_center/articles/search",
            params={"query": words, "per_page": str(limit)},
        )
        return parsed(
            lambda p: [
                Article(
                    str(row["id"]),
                    str(row.get("title") or ""),
                    article_text(str(row.get("body") or "")),
                )
                for row in p["results"]
                if not row.get("draft")
            ][:limit],
            page,
        )

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        body: dict[str, Any] = {"safe_update": True, "updated_stamp": ticket.version}
        if change.work_note is not None:
            self.check_note(change.work_note)
            # Preformatted, so indentation and spacing read as they were approved.
            escaped = html.escape(change.work_note)
            # Said every time: left out, a comment takes the ticket's first one's setting.
            body["comment"] = {"html_body": f"<pre>{escaped}</pre>", "public": False}
        if change.state is not None:
            body["status"] = change.state
        self._call("update", "PUT", f"/api/v2/tickets/{ticket.sys_id}", json={"ticket": body})
        return replace(ticket, state=change.state or ticket.state)

    def read_back(self, ticket: Ticket, marker: str) -> AfterWrite | None:
        current = self.get_ticket(ticket.number)
        if current is None:
            return None
        page = self._call(
            "comments",
            "GET",
            f"/api/v2/tickets/{current.sys_id}/comments",
            params={"sort_order": "desc", "per_page": str(PAGE)},
        )
        held = parsed(
            lambda p: [
                row["public"]
                for row in p["comments"]
                if any(marker in str(row.get(k) or "") for k in ("html_body", "body"))
            ],
            page,
        )
        return AfterWrite(
            current,
            any(flag is False for flag in held),
            exposed=any(flag is not False for flag in held),
        )
