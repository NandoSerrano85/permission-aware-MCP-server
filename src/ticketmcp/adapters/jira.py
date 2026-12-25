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
from collections.abc import Collection, Mapping, Sequence
from dataclasses import replace
from typing import Any

import httpx

from ticketmcp.adapters.http import HttpBackend, parsed, search_words, site_base
from ticketmcp.domain.models import AfterWrite, Article, Change, Site, Ticket
from ticketmcp.domain.sanitize import InvalidInput, visible
from ticketmcp.ports import BackendError, ChangeRefusedError, HalfWrittenError, RateLimitedError

_KEY = re.compile(r"[A-Z][A-Z0-9_]{1,9}-[1-9][0-9]{0,9}")
_PROJECT = re.compile(r"[A-Z][A-Z0-9_]{1,9}")
_CLOUD_ID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_GATEWAY = "https://api.atlassian.com/ex/jira/"  # where a token with scopes is accepted


def _shown(name: str) -> str:
    return visible(name)[:NAME_LENGTH]


_SUMMARY_FIELDS = "summary,status,priority,project,updated"
_TICKET_FIELDS = f"{_SUMMARY_FIELDS},description"
PAGE = 100
NAME_LENGTH = 80  # how much of a transition's or field's name an error repeats
MAX_SEARCH_RESULTS = 1000  # how far a search can be paged
MAX_COMMENT_PAGES = 50


def parse_transitions(text: str) -> dict[str, str]:
    """``JIRA_TRANSITIONS``: ``Status=Transition name`` pairs, separated by ``;``."""
    chosen: dict[str, str] = {}
    for pair in filter(None, (part.strip() for part in text.split(";"))):
        status, _, name = (part.strip() for part in pair.partition("="))
        if not status or not name or status.casefold() in chosen:
            raise BackendError(
                "JIRA_TRANSITIONS must be Status=Transition pairs separated by ';', "
                "each status once"
            )
        chosen[status.casefold()] = name
    return chosen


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
        cloud_id: str = "",
        transitions: Mapping[str, str] | None = None,
    ) -> None:
        if not cloud_id:
            base = site_base(
                site_url,
                (".atlassian.net",),
                "JIRA_SITE_URL must be an https atlassian.net address",
            )
        elif _CLOUD_ID.fullmatch(cloud_id):
            base = _GATEWAY + cloud_id
        else:
            raise BackendError("JIRA_CLOUD_ID must be the site's cloud id")
        # Which transition to take where several lead to one status.
        self._transitions = dict(transitions or {})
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
        else:
            # A shorter list would read as the end of the results.
            raise BackendError("the ticket search came back in too many short pages")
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

    def describe_site(self, groups: Collection[str], *, priorities: bool) -> Site:
        """What the site has of what a scope file names, for the check at start."""
        bad: dict[str, str] = {}
        states: set[str] | None = None  # until one project can be asked
        for key in sorted(groups):
            if not _PROJECT.fullmatch(key):
                continue
            project = self._call(
                "project", "GET", f"/rest/api/2/project/{key}", missing_is_none=True
            )
            if project is None:
                bad[key] = "is not a project, or the account cannot see it"
                continue
            now, kind = parsed(lambda p: (str(p["key"]), str(p["projectTypeKey"])), project)
            if now != key:
                bad[key] = f"is now the project {visible(now)}"
            elif kind != "service_desk":
                bad[key] = "is not a service desk project"
            else:
                listed = self._call("statuses", "GET", f"/rest/api/2/project/{key}/statuses")
                states = set() if states is None else states
                states.update(
                    parsed(
                        lambda types: {
                            str(s["name"]).casefold() for t in types for s in t["statuses"]
                        },
                        listed,
                    )
                )
        names = None
        if priorities:
            # Deprecated, but its replacement asks for the right to administer Jira.
            rows = self._call("priorities", "GET", "/rest/api/2/priority")
            names = parsed(lambda r: frozenset(str(p["name"]).casefold() for p in r), rows)
        return Site(None if states is None else frozenset(states), names, bad)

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
        """The transition that takes this ticket to ``state``, if there is no choice to
        make and nothing to fill in."""
        listed = self._call(
            "transitions",
            "GET",
            f"/rest/api/2/issue/{ticket.sys_id}/transitions",
            params={"expand": "transitions.fields"},
        )

        def required(row: dict[str, Any]) -> list[str]:
            return [
                str(field.get("name") or key)
                for key, field in (row.get("fields") or {}).items()
                if field.get("required") and not field.get("hasDefaultValue")
            ]

        matches = parsed(
            lambda found: [
                (str(row["id"]), str(row.get("name") or ""), required(row))
                for row in found["transitions"]
                if str(row["to"]["name"]).casefold() == state.casefold()
                and row.get("isAvailable", True)
            ],
            listed,
        )
        chosen = self._transitions.get(state.casefold())
        if chosen is not None:
            matches = [m for m in matches if m[1].casefold() == chosen.casefold()]
        to = f"to '{visible(state)}'"
        if not matches:
            raise ChangeRefusedError(f"this ticket has no transition {to} now")
        # The approver sees only the status, so which transition runs must not be a
        # choice made here: one needing fields counts too.
        if len(matches) > 1:
            names = ", ".join(sorted(_shown(name) for _, name, _ in matches))
            raise ChangeRefusedError(
                f"several transitions lead {to} ({names}); whoever runs this server must "
                "name one in JIRA_TRANSITIONS"
            )
        transition, _, fields = matches[0]
        if fields:
            raise ChangeRefusedError(
                f"the transition {to} needs fields this server does not fill: "
                f"{', '.join(sorted(_shown(f) for f in fields))}. Make this change in Jira."
            )
        return transition

    def check_change(self, ticket: Ticket, change: Change) -> None:
        if change.state is not None and change.state.casefold() != ticket.state.casefold():
            self._transition_to(ticket, change.state)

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
