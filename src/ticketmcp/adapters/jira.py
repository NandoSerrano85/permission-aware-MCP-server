"""Jira Service Management Cloud, over its REST APIs.

Built from Atlassian's REST reference and tested against a stand-in HTTP transport, not a
live site; see the README.

A ticket is a request, its number is the issue key, and its assignment group is its
**project key**. Issues are read with the platform API (v2, whose text fields are plain
strings) and searched with ``/search/jql``. A work note is written with the service desk
API's comment endpoint and ``public: false``, the documented way to keep it from the
customer, and it is read back from the internal comments only.

Unlike the other systems, a change that sets a state is **two requests**: the note, then
the transition. The note goes first, so a change that stops halfway is on the ticket and
the re-read says which half is missing.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

import httpx

from ticketmcp.adapters.http import HttpBackend, parsed, search_words, site_base
from ticketmcp.domain.models import AfterWrite, Article, Change, Ticket
from ticketmcp.domain.sanitize import InvalidInput, visible
from ticketmcp.ports import BackendError, HalfWrittenError, RateLimitedError

_KEY = re.compile(r"[A-Z][A-Z0-9_]{1,9}-[1-9][0-9]{0,9}")
_PROJECT = re.compile(r"[A-Z][A-Z0-9_]{1,9}")
_SUMMARY_FIELDS = "summary,status,priority,project,updated"
_TICKET_FIELDS = f"{_SUMMARY_FIELDS},description"
PAGE = 100
MAX_SEARCH_RESULTS = 1000  # how far a search can be paged
MAX_COMMENT_PAGES = 50


class JiraBackend(HttpBackend):
    """Read requests and knowledge articles, and apply one approved change."""

    system = "Jira"
    # A site defines its own statuses and priorities.
    states: frozenset[str] | None = None
    settable_states: frozenset[str] | None = None
    priorities: frozenset[str] | None = None
    group_format: re.Pattern[str] | None = _PROJECT

    def __init__(
        self,
        site_url: str,
        email: str,
        api_token: str,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 15.0,
    ) -> None:
        base = site_base(
            site_url, (".atlassian.net",), "JIRA_SITE_URL must be an https atlassian.net address"
        )
        if not email or not api_token:
            raise BackendError("JIRA_EMAIL and JIRA_API_TOKEN must both be set")
        super().__init__(
            httpx.Client(
                base_url=base,
                auth=httpx.BasicAuth(email, api_token),
                headers={"Accept": "application/json"},
                timeout=timeout,
                transport=transport,
                follow_redirects=False,
            )
        )

    def ticket_number(self, text: str) -> str:
        key = text.strip().upper()
        if not _KEY.fullmatch(key):
            raise InvalidInput("ticket number must be an issue key, such as ITS-123")
        return key

    def check_note(self, note: str) -> None:
        # The note is stored inside a {noformat} block, which only its own tag can close.
        if "{noformat" in note.lower():
            raise InvalidInput("work note may not contain {noformat in this ticketing system")

    @staticmethod
    def _ticket(issue: dict[str, Any]) -> Ticket:
        def read(issue: Any) -> Ticket:
            fields = issue["fields"]
            return Ticket(
                number=str(issue["key"]),
                sys_id=str(issue["id"]),
                short_description=str(fields.get("summary") or ""),
                description=str(fields.get("description") or ""),
                state=str(fields["status"]["name"]),
                assignment_group=str(fields["project"]["key"]),
                priority=str((fields.get("priority") or {}).get("name") or ""),
                version=str(fields["updated"]),
            )

        return parsed(read, issue)

    def search_tickets(
        self, text: str, limit: int, groups: Sequence[str], offset: int = 0
    ) -> list[Ticket]:
        # Only project keys reach the query. With none left there is nothing to search:
        # leaving the clause out would search every project.
        keys = [group for group in groups if _PROJECT.fullmatch(group)]
        words = search_words(text)
        if not keys or not words or offset >= MAX_SEARCH_RESULTS:
            return []
        projects = ", ".join(f'"{key}"' for key in keys)
        jql = f'project in ({projects}) AND summary ~ "{words}" ORDER BY updated DESC, key DESC'
        # This search pages by token, not by offset, so reach the offset by reading up to it.
        wanted = min(offset + limit, MAX_SEARCH_RESULTS)
        found: list[dict[str, Any]] = []
        token = ""
        for _ in range(2 * MAX_SEARCH_RESULTS // PAGE):
            params = {
                "jql": jql,
                "fields": _SUMMARY_FIELDS,
                "maxResults": str(min(PAGE, wanted - len(found))),
            }
            if token:
                params["nextPageToken"] = token
            page = self._call("search", "GET", "/rest/api/2/search/jql", params=params)
            issues = parsed(lambda p: list(p["issues"]), page)
            found += issues
            token = parsed(lambda p: "" if p.get("isLast") else p.get("nextPageToken") or "", page)
            if len(found) >= wanted or not token or not issues:
                break
        return [self._ticket(issue) for issue in found[offset:wanted]]

    def get_ticket(self, number: str) -> Ticket | None:
        issue = self._call(
            "issue",
            "GET",
            f"/rest/api/2/issue/{number}",
            params={"fields": _TICKET_FIELDS},
            missing_is_none=True,
        )
        return None if issue is None else self._ticket(issue)

    def search_knowledge(self, text: str, limit: int) -> list[Article]:
        words = search_words(text)
        if not words:
            return []
        page = self._call(
            "knowledge",
            "GET",
            "/rest/servicedeskapi/knowledgebase/article",
            params={"query": words, "highlight": "false", "limit": str(limit)},
        )
        # The search gives an excerpt, not the article's whole text.
        return parsed(
            lambda p: [
                Article(
                    str((row.get("source") or {}).get("pageId") or ""),
                    str(row.get("title") or ""),
                    str(row.get("excerpt") or ""),
                )
                for row in p["values"][:limit]
            ],
            page,
        )

    def _transition_to(self, ticket: Ticket, state: str) -> str:
        listed = self._call("transitions", "GET", f"/rest/api/2/issue/{ticket.sys_id}/transitions")
        matches = parsed(
            lambda found: [
                str(row["id"])
                for row in found["transitions"]
                if str(row["to"]["name"]).casefold() == state.casefold()
                and row.get("isAvailable", True)
            ],
            listed,
        )
        if not matches:
            raise BackendError(f"this ticket has no transition to '{visible(state)}' now")
        return matches[0]

    def update_ticket(self, ticket: Ticket, change: Change) -> Ticket:
        transition = None
        if change.state is not None and change.state.casefold() != ticket.state.casefold():
            # Looked up before anything is written, so an impossible state writes nothing.
            transition = self._transition_to(ticket, change.state)
        if change.work_note is not None:
            self.check_note(change.work_note)
            self._call(
                "comment",
                "POST",
                f"/rest/servicedeskapi/request/{ticket.number}/comment",
                json={"body": f"{{noformat}}\n{change.work_note}\n{{noformat}}", "public": False},
            )
        if transition is not None:
            try:
                self._call(
                    "transition",
                    "POST",
                    f"/rest/api/2/issue/{ticket.sys_id}/transitions",
                    json={"transition": {"id": transition}},
                )
            except RateLimitedError as exc:
                # A 429 usually means nothing was written. The note already was.
                if change.work_note is None:
                    raise
                raise HalfWrittenError(
                    "the work note was added, but the ticketing system is rate limiting "
                    "requests and the state was not changed",
                    exc.retry_after,
                ) from None
        return replace(ticket, state=change.state or ticket.state)

    def _find_comment(self, number: str, marker: str) -> tuple[bool, bool]:
        """Whether an internal comment holds ``marker``, and whether a public one does."""
        internal = public = False
        start = 0
        for _ in range(MAX_COMMENT_PAGES):
            page = self._call(
                "comments",
                "GET",
                f"/rest/servicedeskapi/request/{number}/comment",
                params={"start": str(start), "limit": str(PAGE)},
                # An issue that is not a service desk request has no such comments.
                missing_is_none=True,
            )
            if page is None:
                break
            rows = parsed(lambda p: list(p["values"]), page)
            held = parsed(
                lambda r: [c["public"] for c in r if marker in str(c.get("body") or "")], rows
            )
            internal = internal or any(flag is False for flag in held)
            public = public or any(flag is not False for flag in held)
            if parsed(lambda p: bool(p["isLastPage"]), page) or not rows:
                break
            start += len(rows)
        return internal, public

    def read_back(self, ticket: Ticket, marker: str) -> AfterWrite | None:
        current = self.get_ticket(ticket.number)
        if current is None:
            return None
        internal, public = self._find_comment(current.number, marker)
        return AfterWrite(current, internal, exposed=public)
