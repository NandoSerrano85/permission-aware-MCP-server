"""Approving from Slack: the endpoint Slack calls when an operator presses Approve.

Slack signs every request with the app's signing secret. A request whose signature does
not match, or whose timestamp is more than five minutes from now, is refused before its
body is read for anything else, so a replayed or forged press approves nothing.

The person pressing is named by Slack's member id, which must be a scope-file user's
``slack_user``, with ``may_approve``. The button carries the change's fingerprint as it
was when the message was posted; if the stored change differs, nothing is approved.

The one-time token, when this press completes the approval, is sent to the presser
alone, as an ephemeral message through the response URL Slack gave. It passes through
Slack's servers on the way: the terminal and the approval page keep it off them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs

import anyio.to_thread
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ticketmcp.adapters.slack import (
    APPROVE_ACTION,
    SlackClient,
    SlackError,
    SlackSettings,
    change_message,
)
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.sanitize import visible
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.operator import ApprovalError, ApprovalProgress, approve_as_shown
from ticketmcp.ports import StateStore

log = logging.getLogger(__name__)

ACTIONS_PATH = "/slack/actions"
SESSION = "slack"
MAX_SKEW_SECONDS = 300
_MAX_BODY = 64 * 1024


def signature_is_valid(
    secret: str, timestamp: str, body: bytes, signature: str, now: float
) -> bool:
    """Slack's v0 request signature: HMAC-SHA256 over ``v0:{timestamp}:{body}``."""
    try:
        sent_at = int(timestamp)
    except ValueError:
        return False
    if abs(now - sent_at) > MAX_SKEW_SECONDS:
        return False
    base = b"v0:" + timestamp.encode() + b":" + body
    expected = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def _ephemeral(text: str) -> dict[str, Any]:
    return {"response_type": "ephemeral", "replace_original": False, "text": text}


class SlackActions:
    """The ``/slack/actions`` route, bound to one state store and scope policy."""

    def __init__(
        self,
        settings: SlackSettings,
        policy: ScopePolicy,
        state: StateStore,
        client: SlackClient,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._state = state
        self._client = client
        self._clock = clock

    def routes(self) -> list[Route]:
        return [Route(ACTIONS_PATH, self._actions, methods=["POST"])]

    async def _actions(self, request: Request) -> Response:
        body = await request.body()
        if len(body) > _MAX_BODY:
            return Response(status_code=413)
        if not signature_is_valid(
            self._settings.signing_secret,
            request.headers.get("x-slack-request-timestamp", ""),
            body,
            request.headers.get("x-slack-signature", ""),
            self._clock(),
        ):
            log.warning("Slack action refused: bad or old signature")
            return Response(status_code=401)
        try:
            payload = json.loads(parse_qs(body.decode())["payload"][0])
        except (UnicodeDecodeError, KeyError, IndexError, ValueError):
            return Response(status_code=400)
        if not isinstance(payload, dict) or payload.get("type") != "block_actions":
            return Response(status_code=200)
        replies = await anyio.to_thread.run_sync(self._handle, payload)
        return Response(status_code=200, background=BackgroundTask(self._send, replies))

    def _handle(self, payload: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        """What to send back, and where. Never raises for anything in the payload."""
        response_url = payload.get("response_url")
        if not isinstance(response_url, str):
            return []
        action = next(
            (
                a
                for a in payload.get("actions") or []
                if isinstance(a, dict) and a.get("action_id") == APPROVE_ACTION
            ),
            None,
        )
        if action is None:
            return []
        team = (payload.get("team") or {}).get("id")
        member = (payload.get("user") or {}).get("id")
        if team != self._settings.team_id or not isinstance(member, str):
            self._refusal(f"slack:{str(member)[:32]}", "a press from another Slack workspace")
            return [(response_url, _ephemeral("This workspace cannot approve changes here."))]
        user = self._policy.user_for_slack(member)
        scope = self._policy.users.get(user) if user else None
        if user is None or scope is None or not scope.may_approve:
            self._refusal(user or f"slack:{member[:32]}", "not an operator")
            return [(response_url, _ephemeral("You are not an operator on this server."))]
        change_id, _, fingerprint = str(action.get("value", "")).partition(":")
        try:
            progress = approve_as_shown(
                self._state,
                change_id,
                user,
                fingerprint,
                self._policy.limits,
                self._clock,
                channel="slack",
                session=SESSION,
            )
        except ApprovalError as exc:
            return [(response_url, _ephemeral(f"Not approved: {exc}."))]
        return [
            (response_url, self._private_answer(progress)),
            *self._update(response_url, change_id),
        ]

    def _private_answer(self, progress: ApprovalProgress) -> dict[str, Any]:
        names = " and ".join(visible(a) for a in progress.approvers)
        if progress.token is None:
            left = progress.needed - len(progress.approvers)
            return _ephemeral(
                f"Your approval is recorded ({len(progress.approvers)} of {progress.needed}). "
                f"{left} more operator(s) must approve it; the last of them is given the "
                "token. Nothing has been written."
            )
        minutes = self._policy.limits.approval_token_minutes
        return _ephemeral(
            f"Approved by {names}. One-time token, valid {minutes} minutes, for this change "
            f"only:\n`{progress.token}`\nGive it to the person who asked for the change. Only "
            "you can see this message."
        )

    def _update(self, response_url: str, change_id: str) -> list[tuple[str, dict[str, Any]]]:
        """The channel message again, showing who has approved, for everyone."""
        pending = self._state.get_pending(change_id)
        if pending is None:
            return []
        approvers = self._state.approvals(change_id)
        done = (
            f"Approved by {', '.join(visible(a) for a in approvers)}. The token was sent to "
            "the last of them."
            if pending.token_hash is not None
            else None
        )
        message = change_message(pending, approvers, done=done)
        return [(response_url, {"replace_original": True, **message})]

    def _refusal(self, who: str, detail: str) -> None:
        self._state.append_audit(
            self._clock(),
            SESSION,
            who,
            "approve",
            hash_arguments({}),
            "refused",
            f"slack: {detail}",
        )

    def _send(self, replies: list[tuple[str, dict[str, Any]]]) -> None:
        for url, message in replies:
            try:
                self._client.respond(url, message)
            except SlackError as exc:
                log.warning("Slack answer not sent: %s", exc)
