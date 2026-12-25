"""The four operations, with every control applied in one place.

Order of checks on every call: rate limits, tool scope, input validation, the backend
call, record-level scope, then the audit entry. Nothing reaches the backend before the
first three pass, and every outcome (allowed, denied, refused, error) is audited.

The service knows nothing about MCP. ``server.py`` is a thin layer over it.
"""

from __future__ import annotations

import logging
import math
import secrets
import time
from collections.abc import Callable, Mapping
from typing import Any, NoReturn

from ticketmcp import telemetry
from ticketmcp.domain import cursors, oversight, sanitize
from ticketmcp.domain.approvals import (
    as_written,
    attribution,
    commit_refusal,
    fingerprint,
    hash_token,
    is_repeat,
)
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.models import (
    MODES,
    WRITE_TOOL,
    AfterWrite,
    Change,
    PendingChange,
    SearchCursor,
    Ticket,
)
from ticketmcp.domain.outcomes import (
    REJECTED,
    discrepancy,
    kept_refusal,
    kept_result,
    landed,
    read_kept,
    was_rejected,
)
from ticketmcp.domain.policy import PolicyEngine
from ticketmcp.domain.risk import HIGH, LOW, approvals_needed, classify
from ticketmcp.domain.sanitize import HANDLING, InvalidInput, clean_text
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.operator import AUTO_APPROVER, auto_approval_on, auto_approve
from ticketmcp.ports import (
    ApprovalNotifier,
    BackendError,
    HalfWrittenError,
    PushApprover,
    RateLimitedError,
    StateStore,
    TicketBackend,
)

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
# Calls are counted in fixed windows of this many seconds, shared by every process.
log = logging.getLogger(__name__)
RATE_WINDOW_SECONDS = 60
# A Retry-After is honoured up to this long. A longer one, or a malformed date far ahead,
# would otherwise stop every call until someone noticed.
MAX_HOLD_SECONDS = 600

NOT_FOUND = "ticket not found, or outside your scope"
# A commit of a change whose first commit has no outcome yet: still running, or stopped.
IN_FLIGHT = (
    "this change is already being committed, or its commit stopped before it finished. "
    "Check the ticket before proposing the change again"
)


# Stands in the audit log for the tool of a call that names none, or not in text.
UNNAMED = "(no name)"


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
        account: str = "shared",
        notifier: ApprovalNotifier | None = None,
        engine: PolicyEngine | None = None,
        push: PushApprover | None = None,
    ) -> None:
        """``account`` names the ticketing-system account this user's calls are made with:
        "shared" for the integration account, or the user's own in per-user mode. When the
        ticketing system says to slow down, every user of that account waits.

        ``engine`` decides who may call a tool, see a ticket or change it: the scope file
        itself unless given, or Cedar. The scope file still sets limits and approvals."""
        self._backend = backend
        self._policy = policy
        self._engine: PolicyEngine = engine if engine is not None else policy
        self._state = state
        self._user = user
        self._clock = clock
        self.session = session or secrets.token_hex(6)
        self._account = account
        # Tells operators a change awaits them (Slack); None to leave it to the user.
        self._notifier = notifier
        # Asks operators on their own devices; a change approved there is committed
        # without a token. None where CIBA is not set up.
        self._push = push
        # Set when the server starts. They can narrow the scope file, never widen it.
        self._enabled_tools = enabled_tools
        self._read_only = read_only
        # In remote mode: why the current request's access token may not call a tool
        # (a missing scope), or None. Checked on every call, as tokens differ per request.
        self._token_check = token_check

    # --- shared plumbing ---------------------------------------------------------

    def _audit(self, tool: str, arguments: Mapping[str, Any], outcome: str, detail: str) -> None:
        entry = self._state.append_audit(
            self._clock(),
            self.session,
            self._user,
            tool,
            hash_arguments(arguments),
            outcome,
            detail,
        )
        # The trace names the audit entries to read, never what they say.
        telemetry.annotate({"ticketmcp.session": self.session, "ticketmcp.outcome": outcome})
        telemetry.event(
            "ticketmcp.audit", {"ticketmcp.audit.seq": entry.seq, "ticketmcp.outcome": outcome}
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
        """Rate limits, then the operator's switches, then tool scope. Raises ``Denied``
        and audits on any failure."""
        self._check_rate(tool, arguments)
        reason = (
            self._switched_off(tool)
            or self._engine.check_tool(self._user, tool)
            or (self._token_check(tool) if self._token_check is not None else None)
        )
        if reason:
            raise self._deny(tool, arguments, f"not permitted: {reason}", reason)

    def _check_rate(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """Refuse the call if the ticketing system asked this account to wait, if the user
        is over their limit, or if all users together are over theirs.

        Counts live in the state store, so every process and replica that shares it
        shares them. A user over their own limit does not use up everyone's.
        """
        now = self._clock()
        held = self._state.held_until(self._hold_key())
        if held is not None and held > now:
            wait = math.ceil(held - now)
            raise self._deny(
                tool,
                arguments,
                f"the ticketing system asked for a pause; try again in {wait} seconds",
                f"account held by the ticketing system's Retry-After, {wait} s left",
            )
        window = now - now % RATE_WINDOW_SECONDS
        wait = math.ceil(window + RATE_WINDOW_SECONDS - now)
        forget = window - RATE_WINDOW_SECONDS
        limits = self._policy.limits
        # One transaction for both counts. A user over their own limit stops the count
        # there, so they do not use up everyone else's.
        counts = self._state.count_calls(
            [
                (f"user:{self._user}", limits.calls_per_minute),
                ("all-users", limits.all_users_calls_per_minute),
            ],
            window,
            forget,
        )
        if counts[0] > limits.calls_per_minute:
            raise self._deny(
                tool,
                arguments,
                f"rate limit reached; try again in {wait} seconds",
                "rate limit exceeded",
            )
        if counts[1] > limits.all_users_calls_per_minute:
            raise self._deny(
                tool,
                arguments,
                f"the server is at its limit for all users; try again in {wait} seconds",
                "limit for all users exceeded",
            )

    def _hold_key(self) -> str:
        return f"account:{self._account}"

    def _hold(self, exc: RateLimitedError) -> int:
        """Hold this account for as long as the ticketing system asked. Returns seconds."""
        wait = min(max(exc.retry_after, 1.0), MAX_HOLD_SECONDS)
        self._state.hold(self._hold_key(), self._clock() + wait)
        telemetry.event("ticketmcp.rate_limited", {"ticketmcp.hold_seconds": math.ceil(wait)})
        return math.ceil(wait)

    def _guarded(self, tool: str, arguments: Mapping[str, Any], call: Callable[[], Any]) -> Any:
        """Run a validation or backend step, turning failures into audited denials."""
        try:
            return call()
        except InvalidInput as exc:
            raise self._deny(
                tool, arguments, f"invalid input: {exc}", f"invalid input: {exc}"
            ) from None
        except RateLimitedError as exc:
            wait = self._hold(exc)
            raise self._deny(
                tool,
                arguments,
                f"the ticketing system is rate limiting requests; try again in {wait} seconds",
                f"{exc}; account held for {wait} s",
                "error",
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

    def reject_malformed(self, tool: str | None, arguments: Mapping[str, Any], said: str) -> None:
        """Audit a call that the protocol layer refused before anything could look at the
        tool, and count it against the rate limit. The caller is told what the protocol
        says, ``said``, whatever the limit. The tool scope is not checked: the call may
        not even name a tool.
        """
        tool = UNNAMED if tool is None else _tool_name(tool)
        arguments = _without_token(arguments)
        try:
            self._check_rate(tool, arguments)
        except Denied:
            return  # audited as over the limit
        self._audit(tool, arguments, "denied", f"refused before reaching a tool: {said}")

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

    @property
    def releases_by_push(self) -> bool:
        """Whether a commit may come without a token, for a change approved by push."""
        return self._push is not None

    def may_use(self, tool: str) -> bool:
        """Whether to offer a tool to this user. Every call is still checked and audited.

        A token's scopes are not considered: a tool the user's scope allows is listed even
        when the current token lacks its scope, so that calling it can ask for the scope."""
        return (
            self._switched_off(tool) is None and self._engine.check_tool(self._user, tool) is None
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
            detail += f", {dropped} dropped: outside the user's scope"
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
        no more matches), and how many tickets the backend returned that the policy
        refused: outside the user's groups, or refused by a Cedar rule. One match more
        than the page is asked for, to learn whether there is a next page. Every ticket
        is checked again here, in case a backend ignores the filter or a Cedar rule is
        narrower; such tickets are dropped and the page is filled from further on, so a
        hidden ticket never takes a place in the page.
        """
        want = size + 1
        kept: list[tuple[Ticket, int]] = []  # each with the position just after it
        position, dropped, exhausted = start, 0, False
        for _ in range(FILL_ROUNDS):
            found = self._backend.search_tickets(term, want, groups, offset=position)[:want]
            for index, ticket in enumerate(found):
                if self._engine.check_ticket(self._user, ticket) is None:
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
        valid = self._guarded(tool, arguments, lambda: self._backend.ticket_number(number))
        ticket: Ticket | None = self._guarded(
            tool, arguments, lambda: self._backend.get_ticket(valid)
        )
        if ticket is None:
            raise self._deny(tool, arguments, NOT_FOUND, f"ticket {valid} does not exist")
        reason = self._engine.check_ticket(self._user, ticket)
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
            self._guarded("update_ticket", arguments, lambda: self._backend.check_note(note or ""))
        if state is not None:
            self._guarded("update_ticket", arguments, lambda: sanitize.state_name(state))
        change = Change(work_note=note, state=state)
        ticket = self._scoped_ticket("update_ticket", arguments, number)
        # Checked against the ticket as it is, so a rule can depend on its current state.
        reason = self._engine.check_change(self._user, change, ticket)
        if reason:
            raise self._deny("update_ticket", arguments, f"not permitted: {reason}", reason)
        # Only for a change that is allowed: a refusal must not say what the system would do.
        self._guarded(
            "update_ticket", arguments, lambda: self._backend.check_change(ticket, change)
        )
        now = self._clock()
        risk = classify(self._policy.approvals, ticket, change)
        needed = approvals_needed(self._policy.approvals, risk)
        pending = PendingChange(
            change_id="chg_" + secrets.token_urlsafe(12),
            user=self._user,
            ticket_number=ticket.number,
            ticket_sys_id=ticket.sys_id,
            ticket_version=ticket.version,
            change=change,
            fingerprint=fingerprint(self._user, ticket.number, ticket.version, change, needed),
            created_at=now,
            expires_at=now + self._policy.limits.pending_change_minutes * 60,
            risk=risk,
            approvals_needed=needed,
        )
        self._state.purge_pending(now - PENDING_RETENTION_SECONDS)
        self._state.purge_reviews(now - oversight.RETENTION_SECONDS)
        self._state.add_pending(pending)
        telemetry.annotate(
            {
                "ticketmcp.change_id": pending.change_id,
                "ticketmcp.risk": risk,
                "ticketmcp.approvals_needed": needed,
            }
        )
        self._audit(
            "update_ticket",
            arguments,
            "previewed",
            f"{pending.change_id} on {ticket.number}, {risk} risk: nothing written",
        )
        result: dict[str, Any] = {
            "change_id": pending.change_id,
            "written": False,
            "risk": risk,
            "approvals_needed": needed,
            "preview": {
                "ticket": ticket.number,
                "state_now": ticket.state,
                "state_after": state if state is not None else ticket.state,
                "work_note_to_add": note,
                "attribution_to_add": attribution(pending, APPROVER_PLACEHOLDER),
            },
            "expires_in_minutes": self._policy.limits.pending_change_minutes,
        }
        # A program has nobody watching it, so its changes always wait for a person.
        unseen = risk == LOW and not self._policy.is_service(self._user)
        if unseen and auto_approval_on(self._state):
            token = auto_approve(self._state, pending.change_id, self._policy.limits, self._clock)
            telemetry.annotate({"ticketmcp.auto_approved": True})
            result["preview"]["attribution_to_add"] = attribution(pending, AUTO_APPROVER)
            result["approval_token"] = token
            result["next_step"] = (
                "Nothing has been written. This change is low risk and an operator has "
                "switched automatic approval on, so it is approved. Commit it with this "
                "approval_token if the user still wants it."
            )
            return result
        who = (
            f"{needed} different human operators, other than {self._user}, must each approve"
            if risk == HIGH
            else "A human operator must approve"
        )
        result["next_step"] = (
            f"Nothing has been written. {who} this change: in a terminal with ticket-mcp "
            f"approve {pending.change_id}, on the approval page, or in Slack where it is set "
            "up. The approval token is shown to the operator only. Ask the user for it; do "
            "not guess it."
        )
        sent = self._send_push(pending)
        if sent:
            result["push_sent"] = sent
            result["next_step"] += (
                f" {sent} operator(s) were also asked on their own device. If their approval "
                "there completes it, no token is issued: commit with the change_id alone "
                "once the user says it is approved."
            )
        if self._notifier is not None:
            try:
                self._notifier.awaiting_approval(pending)
            except Exception:  # a notifier must never cost the preview
                log.exception("could not tell operators about %s", pending.change_id)
        return result

    def _send_push(self, pending: PendingChange) -> int:
        if self._push is None:
            return 0
        try:
            return self._push.send(pending)
        except Exception:  # a push must never cost the preview
            log.exception("could not push %s to operators", pending.change_id)
            return 0

    def commit_change(self, change_id: str, approval_token: str) -> dict[str, Any]:
        """Apply a previewed change, if an operator approved exactly that change.

        An empty token is accepted only where push approvals are set up, and matches only
        a change whose approval a push completed."""
        # The token is deliberately left out of the audited arguments.
        arguments = {"mode": "commit", "change_id": change_id}
        self._enter("update_ticket", arguments)
        released = not approval_token and self._push is not None
        if released:
            assert self._push is not None
            approval_token = self._push.release_token(change_id)
        now = self._clock()
        pending = self._state.get_pending(change_id)
        if pending is not None:
            # Only an id the server issued: the caller's text never reaches a span.
            telemetry.annotate({"ticketmcp.change_id": pending.change_id})
        self._refuse_rejected(arguments, pending)
        if pending is not None and is_repeat(pending, self._user, approval_token):
            return self._repeat(arguments, pending)
        refusal = commit_refusal(pending, self._user, approval_token, now)
        if refusal:
            message = self._why_not_released(pending, now) if released else None
            raise self._deny(
                "update_ticket",
                arguments,
                f"refused: {message or refusal[0]}",
                refusal[1],
                "refused",
            )
        assert pending is not None
        ticket = self._scoped_ticket("update_ticket", arguments, pending.ticket_number)
        # Scope is checked again: it may have been narrowed since the preview.
        reason = self._engine.check_change(self._user, pending.change, ticket)
        if reason:
            raise self._deny("update_ticket", arguments, f"not permitted: {reason}", reason)
        current = fingerprint(
            self._user, ticket.number, ticket.version, pending.change, pending.approvals_needed
        )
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
                f"refused: {IN_FLIGHT}",
                "change was already claimed by another commit (lost a race)",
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
        updated: Ticket | None = None
        write_error: str | None = None
        half = False
        try:
            updated = self._backend.update_ticket(ticket, written)
        except RateLimitedError as exc:
            # A 429 means the request was turned away: nothing to read back.
            wait = self._hold(exc)
            self._settle_refusal(
                arguments,
                change_id,
                "the ticketing system is rate limiting requests, and nothing was written. "
                f"Wait {wait} seconds, then ask for a new preview.",
                f"{change_id} on {ticket.number}: {exc}; nothing written; "
                f"account held for {wait} s",
                "error",
            )
        except HalfWrittenError as exc:
            self._hold(RateLimitedError(exc.retry_after))
            write_error, half = str(exc), True
        except BackendError as exc:
            write_error = str(exc)
        # Neither the write's success nor its error is trusted: read the ticket again.
        # The attribution line holds the change id, so the re-read can find this write.
        after: AfterWrite | None = None
        read_error: str | None = None
        try:
            after = self._backend.read_back(ticket, change_id)
        except RateLimitedError as exc:
            self._hold(exc)
            read_error = str(exc)
        except BackendError as exc:
            read_error = str(exc)
        where = f"{change_id} on {ticket.number}, approved by {pending.approved_by}"

        if read_error is not None:
            if half:
                self._settle_refusal(
                    arguments,
                    change_id,
                    f"ticketing system error: {write_error}. The ticket could not be read "
                    "again to confirm it. Check the ticket before proposing the change again.",
                    f"{where}: half written ({write_error}), re-read failed ({read_error})",
                    "error",
                )
            if write_error is not None:
                self._settle_refusal(
                    arguments,
                    change_id,
                    f"ticketing system error: {write_error}. The ticket could not be read "
                    "again, so whether the change was written is unknown. Check the ticket "
                    "before proposing the change again.",
                    f"{where}: write failed ({write_error}), re-read failed ({read_error}): "
                    "outcome unknown",
                    "error",
                )
            assert updated is not None
            return self._settle_result(
                arguments,
                change_id,
                {
                    "written": True,
                    "confirmed": False,
                    "change_id": change_id,
                    "ticket": _ticket_summary(updated),
                    "warning": (
                        "The ticketing system accepted the change, but reading the ticket "
                        "again failed, so it is not confirmed. Check the ticket before "
                        "telling the user it is done."
                    ),
                },
                f"{where}; not confirmed: re-read failed ({read_error})",
            )
        if write_error is not None and not landed(after):
            self._settle_refusal(
                arguments,
                change_id,
                f"ticketing system error: {write_error}. Reading the ticket again shows no "
                "trace of this change. To try again, ask for a new preview.",
                f"{where}: write failed ({write_error}); the re-read shows no trace of it",
                "error",
            )
        difference = discrepancy(pending.change, after)
        if difference is not None:
            self._settle_refusal(
                arguments,
                change_id,
                "not confirmed: the ticketing system answered the write, but reading the "
                f"ticket again shows that {difference}. Tell the user, and do not propose "
                "the change again until someone has looked at the ticket.",
                f"{where}: the re-read differs: {difference}",
                "mismatch",
            )
        assert after is not None
        result: dict[str, Any] = {
            "written": True,
            "confirmed": True,
            "change_id": change_id,
            "ticket": _ticket_summary(after.ticket),
        }
        detail = f"{where}; confirmed on re-read"
        if write_error is not None:
            result["warning"] = (
                f"The ticketing system reported an error ({write_error}), but reading the "
                "ticket again shows the change."
            )
            detail = f"{where}; the write reported an error ({write_error}), the re-read shows it"
        return self._settle_result(arguments, change_id, result, detail)

    def _refuse_rejected(self, arguments: Mapping[str, Any], pending: PendingChange | None) -> None:
        """Say that an operator rejected this user's change."""
        if pending is None or pending.user != self._user or not was_rejected(pending.outcome):
            return
        raise self._deny(
            "update_ticket",
            arguments,
            f"refused: {REJECTED}",
            f"{pending.change_id} was rejected by an operator",
            "refused",
        )

    def _why_not_released(self, pending: PendingChange | None, now: float) -> str | None:
        """What to tell a commit without a token about the user's own open change."""
        if (
            self._push is None
            or pending is None
            or pending.user != self._user
            or pending.used_at is not None
            or now >= pending.expires_at
        ):
            return None
        if pending.token_hash is None:
            return "no operator has approved this change yet; commit again once one has"
        if pending.token_expires_at is not None and now >= pending.token_expires_at:
            expected = hash_token(self._push.release_token(pending.change_id), pending.fingerprint)
            if pending.token_hash == expected:
                return "the approval has expired; request a new preview"
        return "this change was not released by push; commit with the operator's token"

    def _settle_result(
        self, arguments: Mapping[str, Any], change_id: str, result: dict[str, Any], detail: str
    ) -> dict[str, Any]:
        """Keep a commit's result for a repeat, audit it, and return it."""
        self._state.record_outcome(change_id, kept_result(result))
        self._audit("update_ticket", arguments, "committed", detail)
        return result

    def _settle_refusal(
        self,
        arguments: Mapping[str, Any],
        change_id: str,
        message: str,
        detail: str,
        outcome: str,
    ) -> NoReturn:
        """Keep a commit's refusal for a repeat, audit it, and raise it."""
        self._state.record_outcome(change_id, kept_refusal(message))
        raise self._deny("update_ticket", arguments, message, detail, outcome)

    def _repeat(self, arguments: Mapping[str, Any], pending: PendingChange) -> dict[str, Any]:
        """Answer a repeated commit with the first commit's outcome. Nothing is written."""
        if pending.outcome is None:
            raise self._deny(
                "update_ticket",
                arguments,
                f"refused: {IN_FLIGHT}",
                f"{pending.change_id} repeated before its first commit had an outcome",
                "refused",
            )
        result, refusal = read_kept(pending.outcome)
        detail = f"{pending.change_id} repeated: returned the first commit's outcome, wrote nothing"
        if refusal is not None:
            raise self._deny("update_ticket", arguments, refusal, detail, "repeated")
        assert result is not None
        self._audit("update_ticket", arguments, "repeated", detail)
        return {**result, "repeat": True}
