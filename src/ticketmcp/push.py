"""Approval by push: the identity provider asks an operator on their own device (CIBA).

When a change is previewed, the server asks the authorization server to reach an operator
whose scope entry has ``push_approvals = true``, and polls for the answer in a thread. An
approval counts only with an ID token, signed by the issuer for this client, whose ``sub``
is the operator who was asked.

What the operator approves must be what they were shown. A phone shows the binding message,
64 characters at most, so by default only a change that fits in it whole is pushed: a state
change with no work note, not high risk. ``TICKET_MCP_CIBA_SHOWS_DETAILS`` says the
operator's app also shows ``authorization_details``, and every change is then pushed with
all of it. Nothing is ever cut short to make it fit.

A push has no screen to hand a one-time token to. When a push completes an approval, the
change is released to the person it was proposed for: their agent commits it by its id.
The stored token is derived from the client secret, which is never stored, so someone who
can rewrite the state store cannot alter a released change and keep it released.

One push at a time per operator (in each server process), a few a minute per operator and
per requester (across them), and none for ten minutes after one is rejected: an agent must
not be able to nag a phone until someone presses yes.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import random
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from mcp.server.auth.provider import AccessToken

from ticketmcp.adapters.ciba import CibaClient, CibaError, CibaSettings, Started
from ticketmcp.domain.approvals import hash_token
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.models import PendingChange
from ticketmcp.domain.outcomes import REJECTED, kept_refusal
from ticketmcp.domain.risk import HIGH
from ticketmcp.domain.sanitize import visible
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.operator import ApprovalError, approve_as_shown, show_to
from ticketmcp.ports import StateStore

log = logging.getLogger(__name__)

SESSION = "push"
# Auth0 uses push only up to five minutes, and the others default to it.
MAX_LIFETIME = 300
MIN_LIFETIME = 30
PER_OPERATOR_A_MINUTE = 2
PER_REQUESTER_A_MINUTE = 3
AFTER_REJECTION_SECONDS = 600
_FAILURES_BEFORE_GIVING_UP = 3
# The characters every provider accepts in a binding message (Auth0 is the strictest).
_BINDING = re.compile(r"[A-Za-z0-9+\-_.,:#]{1,64}")


def push_message(
    pending: PendingChange, shows_details: bool
) -> tuple[str, list[dict[str, Any]] | None] | None:
    """The binding message and the details to push, or None if this change cannot be
    shown whole on the operator's device."""
    state = pending.change.state
    if shows_details:
        binding = f"{pending.ticket_number}:see_details:for:{pending.user}"
        note = pending.change.work_note
        details: list[dict[str, Any]] | None = [
            {
                "type": "ticket_change",
                "change_id": pending.change_id,
                "ticket": visible(pending.ticket_number),
                "requested_by": visible(pending.user),
                "risk": pending.risk,
                "approvals_needed": pending.approvals_needed,
                "set_state": None if state is None else visible(state),
                # Line by line, so that nothing hidden in the note stays hidden.
                "work_note": None if note is None else "\n".join(map(visible, note.split("\n"))),
            }
        ]
    else:
        if state is None or pending.change.work_note is not None or pending.risk == HIGH:
            return None
        binding = f"{pending.ticket_number}:set:{state.replace(' ', '_')}:for:{pending.user}"
        details = None
    return (binding, details) if _BINDING.fullmatch(binding) else None


@dataclass(frozen=True, slots=True)
class _Request:
    """One push that awaits its operator's answer."""

    operator: str
    subject: str
    shown: PendingChange
    started: Started
    deadline: float


class PushApprovals:
    """Sends pushes, follows each to its answer and records the approvals."""

    def __init__(
        self,
        settings: CibaSettings,
        client: CibaClient,
        policy: ScopePolicy,
        state: StateStore,
        issuer: str,
        verify_id_token: Callable[[str], AccessToken | None],
        clock: Callable[[], float] = time.time,
        spawn: Callable[[Callable[[], None]], None] | None = None,
        wait: Callable[[float], bool] | None = None,
    ) -> None:
        """``verify_id_token`` checks an ID token issued to this client. ``wait`` sleeps
        between polls and returns True when the server is stopping."""
        self._settings = settings
        self._client = client
        self._policy = policy
        self._state = state
        self._issuer = issuer
        self._verify = verify_id_token
        self._clock = clock
        # One worker per operator who can be asked, as each has one push at a time. The
        # threads are reused, so the SQLite state opens a fixed number of connections.
        self._workers = ThreadPoolExecutor(
            max_workers=max(1, sum(s.push_approvals for s in policy.users.values())),
            thread_name_prefix="ticket-mcp-push",
        )
        self._spawn = spawn if spawn is not None else self._workers.submit
        self._stopping = threading.Event()
        self._wait = wait if wait is not None else self._stopping.wait
        self._asked: set[str] = set()  # operators with a push still unanswered
        self._lock = threading.Lock()

    def close(self) -> None:
        """Stop following, and wait for the threads before the state is closed. An
        unanswered push then approves nothing."""
        self._stopping.set()
        self._workers.shutdown(wait=True, cancel_futures=True)

    def release_token(self, change_id: str) -> str:
        """The token of a change a push released. Only this server can compute it, and it
        is never sent to anyone."""
        return hmac.new(
            self._settings.client_secret.encode(),
            f"ticket-mcp release {change_id}".encode(),
            hashlib.sha256,
        ).hexdigest()

    def released(self, pending: PendingChange) -> bool:
        """Whether a push completed this change's approval."""
        expected = hash_token(self.release_token(pending.change_id), pending.fingerprint)
        return pending.token_hash is not None and hmac.compare_digest(pending.token_hash, expected)

    # --- sending ---

    def send(self, pending: PendingChange) -> int:
        """Ask as many operators as the change needs, as far as limits allow. Returns how
        many were asked."""
        message = push_message(pending, self._settings.shows_details)
        now = self._clock()
        lifetime = int(min(MAX_LIFETIME, pending.expires_at - now))
        if message is None or lifetime < MIN_LIFETIME:
            return 0
        held = self._state.held_until(f"push:{pending.user}")
        if held is not None and held > now:
            return 0
        sent = 0
        for operator in self._candidates(pending):
            if sent >= pending.approvals_needed:
                break
            try:
                if self._ask(operator, pending, message, lifetime):
                    sent += 1
            except CibaError as exc:
                if exc.transient:  # the provider is unwell: do not try the others
                    break
        return sent

    def _candidates(self, pending: PendingChange) -> list[str]:
        """Who may be asked: the person the agent acts for first, when they may approve
        their own change, since they are the one waiting; then the others in any order."""
        able = [
            name
            for name, scope in self._policy.users.items()
            if scope.push_approvals
            and scope.may_approve
            and not (pending.risk == HIGH and name == pending.user)
        ]
        random.shuffle(able)
        return sorted(able, key=lambda name: name != pending.user)

    def _ask(
        self,
        operator: str,
        pending: PendingChange,
        message: tuple[str, list[dict[str, Any]] | None],
        lifetime: int,
    ) -> bool:
        with self._lock:
            if operator in self._asked:
                return False
            self._asked.add(operator)
        sent = False
        try:
            sent = self._start(operator, pending, message, lifetime)
        finally:
            if not sent:
                self._answered(operator)
        return sent

    def _within_limits(self, operator: str, requester: str, now: float) -> bool:
        limits = [
            (f"push-from:{requester}", PER_REQUESTER_A_MINUTE),
            (f"push-to:{operator}", PER_OPERATOR_A_MINUTE),
        ]
        window = now - now % 60
        counts = self._state.count_calls(limits, window, window - 60)
        return len(counts) == len(limits) and counts[-1] <= limits[-1][1]

    def _start(
        self,
        operator: str,
        pending: PendingChange,
        message: tuple[str, list[dict[str, Any]] | None],
        lifetime: int,
    ) -> bool:
        now = self._clock()
        if not self._within_limits(operator, pending.user, now):
            return False
        scope = self._policy.users[operator]
        assert scope.subject is not None  # push_approvals needs a subject
        hint = scope.push_login_hint or json.dumps(
            {"format": "iss_sub", "iss": self._issuer, "sub": scope.subject}
        )
        binding, details = message
        try:
            started = self._client.start(hint, binding, lifetime, details)
        except CibaError as exc:
            log.warning("push for %s not sent: %s", pending.change_id, exc)
            self._audit(operator, pending.change_id, "push-failed", f"not sent: {exc}")
            raise
        self._audit(operator, pending.change_id, "push-sent", "asked on their device")
        request = _Request(
            operator, scope.subject, pending, started, now + min(lifetime, started.expires_in)
        )
        self._spawn(lambda: self._follow(request))
        return True

    # --- following ---

    def _answered(self, operator: str) -> None:
        with self._lock:
            self._asked.discard(operator)

    def _follow(self, request: _Request) -> None:
        try:
            self._poll(request)
        except Exception:  # a thread's error would otherwise be lost
            log.exception("following the push for %s failed", request.shown.change_id)
        finally:
            self._answered(request.operator)

    def _poll(self, request: _Request) -> None:
        change_id = request.shown.change_id
        interval, failures = request.started.interval, 0
        while not self._wait(interval):
            pending = self._state.get_pending(change_id)
            if pending is None or pending.used_at is not None or pending.token_hash is not None:
                return  # decided some other way
            if self._clock() >= request.deadline:
                self._audit(request.operator, change_id, "push-expired", "not answered in time")
                return
            try:
                answer = self._client.poll(request.started.auth_req_id)
            except CibaError as exc:
                failures += 1
                if exc.transient and failures < _FAILURES_BEFORE_GIVING_UP:
                    continue
                log.warning("push for %s given up: %s", change_id, exc)
                self._audit(request.operator, change_id, "push-failed", f"given up: {exc}")
                return
            failures = 0
            if answer.status == "slow_down":
                interval += 5
            elif answer.status == "expired":
                self._audit(request.operator, change_id, "push-expired", "not answered in time")
                return
            elif answer.status == "rejected":
                # Some servers say the same for an ignored request as it runs out.
                if self._clock() >= request.deadline - interval:
                    self._audit(request.operator, change_id, "push-expired", "not answered")
                else:
                    self._reject(request)
                return
            elif answer.status == "approved":
                assert answer.id_token is not None
                self._approve(request, answer.id_token)
                return

    def _approve(self, request: _Request, id_token: str) -> None:
        change_id = request.shown.change_id
        who = self._verify(id_token)
        if who is None or who.subject != request.subject:
            self._audit(
                request.operator,
                change_id,
                "refused",
                "the ID token is not valid, or is for someone other than the person asked",
            )
            return
        try:
            approve_as_shown(
                self._state,
                change_id,
                request.operator,
                request.shown.fingerprint,
                self._policy.limits,
                self._clock,
                channel="push",
                session=SESSION,
                release=self.release_token(change_id),
            )
        except ApprovalError as exc:
            log.info("push approval of %s not recorded: %s", change_id, exc)

    def _reject(self, request: _Request) -> None:
        now = self._clock()
        change_id, requester = request.shown.change_id, request.shown.user
        # A rejection is a look that did not end in approval, for the rubber-stamp count.
        show_to(self._state, request.shown, request.operator, "push", now)
        self._state.hold(f"push:{requester}", now + AFTER_REJECTION_SECONDS)
        if self._state.mark_used(change_id, now):
            self._state.record_outcome(change_id, kept_refusal(REJECTED))
        self._audit(
            request.operator,
            change_id,
            "refused",
            f"rejected on their device; no pushes for '{visible(requester)}' for "
            f"{AFTER_REJECTION_SECONDS // 60} minutes",
        )

    def _audit(self, operator: str, change_id: str, outcome: str, detail: str) -> None:
        self._state.append_audit(
            self._clock(),
            SESSION,
            operator,
            "approve",
            hash_arguments({"change_id": change_id}),
            outcome,
            f"push: {change_id}: {detail}",
        )
