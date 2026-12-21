"""The four operations, with every control applied in one place.

Order of checks on every call: rate limit, tool scope, input validation, the backend
call, record-level scope, then the audit entry. Nothing reaches the backend before the
first three pass, and every outcome (allowed, denied, refused, error) is audited.

The service knows nothing about MCP. ``server.py`` is a thin layer over it.
"""

from __future__ import annotations

import secrets
import time
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any

from ticketmcp.domain import cursors, sanitize
from ticketmcp.domain.approvals import (
    TOKEN_REFUSED,
    as_written,
    attribution,
    commit_refusal,
    fingerprint,
)
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.models import MODES, WRITE_TOOL, Change, PendingChange, SearchCursor, Ticket
from ticketmcp.domain.sanitize import HANDLING, InvalidInput, clean_text
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.ports import BackendError, StateStore, TicketBackend

# The same words for "does not exist" and "outside your scope", so a caller cannot
# probe for the existence of tickets it may not see. The audit log records which it was.
# A pending change holds the text of its work note. It is kept this long after it
# expires, so a late commit is told "expired" and not "unknown", and then deleted.
PENDING_RETENTION_SECONDS = 3600
# Shown in a preview where the approver's name will go; nobody has approved yet.
APPROVER_PLACEHOLDER = "<the operator who approves>"
# Expired search cursors are kept as long, for the same reason.
CURSOR_RETENTION_SECONDS = 3600
# How many times one page may go back to a backend that returned tickets outside the
# user's groups, to fill the page. A backend that honours the filter needs one request.
FILL_ROUNDS = 5

NOT_FOUND = "ticket not found, or outside your scope"


class Denied(Exception):  # noqa: N818
    """The call was refused. The message is safe to show to the model."""


def _tool_name(name: str) -> str:
    """A tool name the caller chose, made safe to store and to show on a terminal."""
    return sanitize.visible(name)[:64]


def _without_token(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The arguments to hash for the audit log. A token is never part of them."""
    return {key: value for key, value in arguments.items() if key != "approval_token"}


def _ticket_summary(ticket: Ticket) -> dict[str, str]:
    return {
        "number": ticket.number,
        "short_description": clean_text(ticket.short_description),
        "state": ticket.state,
        "assignment_group": ticket.assignment_group,
        "priority": ticket.priority,
    }


def _ticket_view(ticket: Ticket) -> dict[str, str]:
    return {**_ticket_summary(ticket), "description": clean_text(ticket.description)}


class TicketService:
    """Scoped reads and approved writes for one user in one server session."""

    def __init__(
        self,
        backend: TicketBackend,
        policy: ScopePolicy,
        state: StateStore,
        user: str,
        clock: Callable[[], float] = time.time,
        session: str | None = None,
        enabled_tools: frozenset[str] | None = None,
        read_only: bool = False,
        token_check: Callable[[str], str | None] | None = None,
    ) -> None:
        self._backend = backend
        self._policy = policy
        self._state = state
        self._user = user
        self._clock = clock
        self.session = session or secrets.token_hex(6)
        self._calls: deque[float] = deque()
        # Set when the server starts. They can narrow the scope file, never widen it.
        self._enabled_tools = enabled_tools
        self._read_only = read_only
        # In remote mode: why the current request's access token may not call a tool
        # (a missing scope), or None. Checked on every call, as tokens differ per request.
        self._token_check = token_check

    # --- shared plumbing ---------------------------------------------------------

    def _audit(self, tool: str, arguments: Mapping[str, Any], outcome: str, detail: str) -> None:
        self._state.append_audit(
            self._clock(),
            self.session,
            self._user,
            tool,
            hash_arguments(arguments),
            outcome,
            detail,
        )

    def _deny(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        message: str,
        detail: str,
        outcome: str = "denied",
    ) -> Denied:
        self._audit(tool, arguments, outcome, detail)
        return Denied(message)

    def _switched_off(self, tool: str) -> str | None:
        """Why the operator or the deployment has turned this tool off, if it has."""
        mode = self._state.get_mode()
        if mode not in MODES or mode == "paused":
            return "the server is paused by an operator"
        if tool == WRITE_TOOL and (mode == "read-only" or self._read_only):
            return "the server is read-only"
        if self._enabled_tools is not None and tool not in self._enabled_tools:
            return f"tool '{tool}' is turned off on this server"
        return None

    def _enter(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """Rate limit, then the operator's switches, then tool scope. Raises ``Denied``
        and audits on any failure."""
        now = self._clock()
        while self._calls and now - self._calls[0] >= 60:
            self._calls.popleft()
        if len(self._calls) >= self._policy.limits.calls_per_minute:
            raise self._deny(
                tool, arguments, "rate limit reached; try again in a minute", "rate limit exceeded"
            )
        self._calls.append(now)
        reason = (
            self._switched_off(tool)
            or self._policy.check_tool(self._user, tool)
            or (self._token_check(tool) if self._token_check is not None else None)
        )
        if reason:
            raise self._deny(tool, arguments, f"not permitted: {reason}", reason)

    def _guarded(self, tool: str, arguments: Mapping[str, Any], call: Callable[[], Any]) -> Any:
        """Run a validation or backend step, turning failures into audited denials."""
        try:
            return call()
        except InvalidInput as exc:
            raise self._deny(
                tool, arguments, f"invalid input: {exc}", f"invalid input: {exc}"
            ) from None
        except BackendError as exc:
            raise self._deny(
                tool, arguments, f"ticketing system error: {exc}", str(exc), "error"
            ) from None

    def reject(self, tool: str, arguments: Mapping[str, Any], reason: str) -> Denied:
        """Refuse a call that never reached a tool: an unknown tool, or arguments that do
        not fit the tool's schema. It counts against the rate limit and is audited like
        any other refusal. Returns the refusal; raises one first if the rate limit or the
        tool scope refuses the call.
        """
        tool = _tool_name(tool)
        arguments = _without_token(arguments)
        self._enter(tool, arguments)
        return self._deny(tool, arguments, f"invalid input: {reason}", f"invalid input: {reason}")

    def record_crash(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """Audit a call that failed unexpectedly. The cause stays in the server log."""
        self._audit(
            _tool_name(tool),
            _without_token(arguments),
            "error",
            "unexpected error; see the server log",
        )

    def record_refusal(self, tool: str, reason: str) -> None:
        """Audit a call refused before its body was read, such as a step-up challenge."""
        self._audit(_tool_name(tool), {}, "denied", reason)

    def may_use(self, tool: str) -> bool:
        """Whether to offer a tool to this user. Every call is still checked and audited.

        A token's scopes are not considered: a tool the user's scope allows is listed even
        when the current token lacks its scope, so that calling it can ask for the scope."""
        return (
            self._switched_off(tool) is None and self._policy.check_tool(self._user, tool) is None
        )

    # --- read tools --------------------------------------------------------------

    def search_tickets(
        self, text: str, limit: int = 10, cursor: str | None = None
    ) -> dict[str, Any]:
        """Search tickets by short description. Tickets outside scope are left out.

        Returns summaries. Descriptions are the longest field and the one strangers
        write freely, so the model gets one only when it opens that ticket. When more
        in-scope matches exist, the result carries a ``next_cursor``: an opaque handle,
        bound to this user and this search term, that continues the search.
        """
        tool = "search_tickets"
        arguments: dict[str, Any] = {"text": text, "limit": limit}
        if cursor is not None:
            arguments["cursor"] = cursor
        self._enter(tool, arguments)
        term = self._guarded(tool, arguments, lambda: sanitize.search_term(text))
        size = self._guarded(tool, arguments, lambda: sanitize.limit(limit))
        start = 0
        if cursor is not None:
            handle = self._guarded(tool, arguments, lambda: sanitize.cursor(cursor))
            start = self._resume(arguments, handle, term)
        # The backend filters by group before it applies the limit. Filtering only here
        # would let the length of the result reveal tickets outside the scope.
        groups = self._policy.groups(self._user)
        page, next_position, dropped = self._guarded(
            tool, arguments, lambda: self._fill_page(term, size, groups, start)
        )
        result: dict[str, Any] = {
            "handling": HANDLING,
            "tickets": [_ticket_summary(t) for t in page],
        }
        detail = f"{len(page)} returned"
        if start:
            detail += f" from position {start}"
        if dropped:
            detail += f", {dropped} dropped: backend ignored the group filter"
        if next_position is not None:
            result["next_cursor"] = self._issue_cursor(term, next_position)
            detail += f", cursor issued for position {next_position}"
        self._audit(tool, arguments, "allowed", detail)
        return result

    def _fill_page(
        self, term: str, size: int, groups: tuple[str, ...], start: int
    ) -> tuple[list[Ticket], int | None, int]:
        """One page of in-scope matches from ``start``.

        Returns the page, the position the next page starts at (``None`` when there are
        no more matches), and how many tickets the backend returned outside the user's
        groups. One match more than the page is asked for, to learn whether there is a
        next page. Every ticket is checked again here, in case a backend ignores the
        filter; such tickets are dropped and the page is filled from further on, so a
        hidden ticket never takes a place in the page.
        """
        want = size + 1
        kept: list[tuple[Ticket, int]] = []  # each with the position just after it
        position, dropped, exhausted = start, 0, False
        for _ in range(FILL_ROUNDS):
            found = self._backend.search_tickets(term, want, groups, offset=position)[:want]
            for index, ticket in enumerate(found):
                if self._policy.check_ticket(self._user, ticket) is None:
                    kept.append((ticket, position + index + 1))
                else:
                    dropped += 1
            position += len(found)
            exhausted = len(found) < want
            if exhausted or len(kept) >= want:
                break
        page = [ticket for ticket, _ in kept[:size]]
        if len(kept) > size:
            return page, kept[size - 1][1], dropped
        return page, None if exhausted else position, dropped

    def _resume(self, arguments: Mapping[str, Any], handle: str, term: str) -> int:
        """Where a cursor's page starts. Raises ``Denied``, audited, if it may not be used."""
        record = self._state.get_cursor(cursors.handle_key(handle))
        refusal = cursors.cursor_refusal(record, handle, self._user, term, self._clock())
        if refusal:
            raise self._deny(
                "search_tickets", arguments, f"refused: {refusal[0]}", refusal[1], "refused"
            )
        assert record is not None
        return record.position

    def _issue_cursor(self, term: str, position: int) -> str:
        now = self._clock()
        handle = cursors.new_handle()
        self._state.purge_cursors(now - CURSOR_RETENTION_SECONDS)
        self._state.add_cursor(
            SearchCursor(
                key=cursors.handle_key(handle),
                user=self._user,
                binding=cursors.term_binding(handle, term),
                position=position,
                created_at=now,
                expires_at=now + self._policy.limits.search_cursor_minutes * 60,
            )
        )
        return handle

    def _scoped_ticket(self, tool: str, arguments: Mapping[str, Any], number: str) -> Ticket:
        valid = self._guarded(tool, arguments, lambda: sanitize.ticket_number(number))
        ticket: Ticket | None = self._guarded(
            tool, arguments, lambda: self._backend.get_ticket(valid)
        )
        if ticket is None:
            raise self._deny(tool, arguments, NOT_FOUND, f"ticket {valid} does not exist")
        reason = self._policy.check_ticket(self._user, ticket)
        if reason:
            raise self._deny(tool, arguments, NOT_FOUND, reason)
        return ticket

    def get_ticket(self, number: str) -> dict[str, Any]:
        """Read one ticket the user is scoped to."""
        arguments = {"number": number}
        self._enter("get_ticket", arguments)
        ticket = self._scoped_ticket("get_ticket", arguments, number)
        self._audit("get_ticket", arguments, "allowed", f"read {ticket.number}")
        return {"handling": HANDLING, "ticket": _ticket_view(ticket)}

    def search_knowledge(self, text: str, limit: int = 5) -> dict[str, Any]:
        """Search published knowledge articles by title."""
        arguments = {"text": text, "limit": limit}
        self._enter("search_knowledge", arguments)
        term = self._guarded("search_knowledge", arguments, lambda: sanitize.search_term(text))
        size = self._guarded("search_knowledge", arguments, lambda: sanitize.limit(limit))
        found = self._guarded(
            "search_knowledge", arguments, lambda: self._backend.search_knowledge(term, size)
        )
        self._audit("search_knowledge", arguments, "allowed", f"{len(found)} returned")
        return {
            "handling": HANDLING,
            "articles": [
                {"number": a.number, "title": clean_text(a.title), "text": clean_text(a.text)}
                for a in found
            ],
        }

    # --- the guarded write -------------------------------------------------------

    def preview_change(
        self, number: str, work_note: str | None, state: str | None
    ) -> dict[str, Any]:
        """Dry run: validate and scope-check a change, store it, return a preview.

        No approval token is returned. An operator mints one out of band.
        """
        arguments = {"mode": "dry_run", "number": number, "work_note": work_note, "state": state}
        self._enter("update_ticket", arguments)
        if work_note is None and state is None:
            raise self._deny(
                "update_ticket",
                arguments,
                "invalid input: give a work note, a state, or both",
                "invalid input: empty change",
            )
        note = None
        if work_note is not None:
            note = self._guarded("update_ticket", arguments, lambda: sanitize.work_note(work_note))
        if state is not None:
            self._guarded("update_ticket", arguments, lambda: sanitize.state_name(state))
        change = Change(work_note=note, state=state)
        reason = self._policy.check_change(self._user, change)
        if reason:
            raise self._deny("update_ticket", arguments, f"not permitted: {reason}", reason)
        ticket = self._scoped_ticket("update_ticket", arguments, number)
        now = self._clock()
        pending = PendingChange(
            change_id="chg_" + secrets.token_urlsafe(12),
            user=self._user,
            ticket_number=ticket.number,
            ticket_sys_id=ticket.sys_id,
            ticket_version=ticket.version,
            change=change,
            fingerprint=fingerprint(self._user, ticket.number, ticket.version, change),
            created_at=now,
            expires_at=now + self._policy.limits.pending_change_minutes * 60,
        )
        self._state.purge_pending(now - PENDING_RETENTION_SECONDS)
        self._state.add_pending(pending)
        self._audit(
            "update_ticket",
            arguments,
            "previewed",
            f"{pending.change_id} on {ticket.number}: nothing written",
        )
        return {
            "change_id": pending.change_id,
            "written": False,
            "preview": {
                "ticket": ticket.number,
                "state_now": ticket.state,
                "state_after": state if state is not None else ticket.state,
                "work_note_to_add": note,
                "attribution_to_add": attribution(pending, APPROVER_PLACEHOLDER),
            },
            "expires_in_minutes": self._policy.limits.pending_change_minutes,
            "next_step": (
                "Nothing has been written. A human operator must approve this change in a "
                f"terminal with: ticket-mcp approve {pending.change_id}. The approval token is "
                "shown to the operator only. Ask the user for it; do not guess it."
            ),
        }

    def commit_change(self, change_id: str, approval_token: str) -> dict[str, Any]:
        """Apply a previewed change, if an operator approved exactly that change."""
        # The token is deliberately left out of the audited arguments.
        arguments = {"mode": "commit", "change_id": change_id}
        self._enter("update_ticket", arguments)
        now = self._clock()
        pending = self._state.get_pending(change_id)
        refusal = commit_refusal(pending, self._user, approval_token, now)
        if refusal:
            raise self._deny(
                "update_ticket", arguments, f"refused: {refusal[0]}", refusal[1], "refused"
            )
        assert pending is not None
        ticket = self._scoped_ticket("update_ticket", arguments, pending.ticket_number)
        # Scope is checked again: it may have been narrowed since the preview.
        reason = self._policy.check_change(self._user, pending.change)
        if reason:
            raise self._deny("update_ticket", arguments, f"not permitted: {reason}", reason)
        current = fingerprint(self._user, ticket.number, ticket.version, pending.change)
        if current != pending.fingerprint:
            raise self._deny(
                "update_ticket",
                arguments,
                "refused: the ticket changed after the preview; request a new preview",
                f"{ticket.number} changed since preview (stale approval)",
                "refused",
            )
        # Claim the approval before writing, so it can never be used twice, even if
        # two commits race or the write fails halfway.
        if not self._state.mark_used(change_id, now):
            raise self._deny(
                "update_ticket",
                arguments,
                f"refused: {TOKEN_REFUSED}",
                "change was already committed (lost a race)",
                "refused",
            )
        # Recorded before the write. If this fails, nothing is written. If the process dies
        # or the log fails after the write, this line remains as the evidence.
        self._audit(
            "update_ticket",
            arguments,
            "committing",
            f"{change_id} on {ticket.number}: write starting, approved by {pending.approved_by}",
        )
        written = as_written(pending.change, attribution(pending, pending.approved_by or "?"))
        updated = self._guarded(
            "update_ticket", arguments, lambda: self._backend.update_ticket(ticket, written)
        )
        self._audit(
            "update_ticket",
            arguments,
            "committed",
            f"{change_id} on {ticket.number}, approved by {pending.approved_by}",
        )
        return {"written": True, "ticket": _ticket_summary(updated)}
