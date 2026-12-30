"""Approving from Slack: the endpoint Slack calls when an operator presses Approve.

Slack signs every request with the app's signing secret. A request whose signature does
not match, or whose timestamp is more than five minutes from now, is refused before its
body is read for anything else, so a forged press approves nothing. Slack's signature
holds nothing that is used up, so a copy of a real press passes it for those five minutes:
it approves nothing more, and is written to the audit log as pressed again.

A signed request that is not what Slack sends for an interaction is refused with 400 and
logged. An interaction of another kind, or a press of another button, is answered 200.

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
import re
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
    is_response_url,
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
_BODY_SECONDS = 60.0
_MAX_DEPTH = 200
_TIMESTAMP = re.compile(r"[0-9]{1,18}")


def signature_is_valid(
    secret: str, timestamp: str, body: bytes, signature: str, now: float
) -> bool:
    """Slack's v0 request signature: HMAC-SHA256 over ``v0:{timestamp}:{body}``.

    The timestamp is digits and nothing else, as Slack sends it.
    """
    if not secret or _TIMESTAMP.fullmatch(timestamp) is None or not signature.isascii():
        return False
    if abs(now - int(timestamp)) > MAX_SKEW_SECONDS:
        return False
    base = b"v0:" + timestamp.encode() + b":" + body
    expected = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


async def _body_of(request: Request) -> bytes | None:
    """The body of a request, or None if it is longer than is read. Reading stops there."""
    declared = request.headers.get("content-length", "")
    if declared.isascii() and declared.isdigit() and int(declared) > _MAX_BODY:
        return None
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > _MAX_BODY:
            return None
    return bytes(body)


def _too_deep(value: Any) -> bool:
    """Whether some value sits inside more than ``_MAX_DEPTH`` lists and objects."""
    level = [value]
    for _ in range(_MAX_DEPTH + 1):
        level = [
            inner
            for each in level
            if isinstance(each, dict | list)
            for inner in (each.values() if isinstance(each, dict) else each)
        ]
        if not level:
            return False
    return True


def _refused(why: str) -> Response:
    """Answer a signed request that is not what Slack sends, and say so in the log."""
    log.warning("Slack action refused: %s", why)
    return Response(status_code=400)


_ANOTHER_SHAPE = "a press of another shape"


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
        # Nothing but the length of the body counts until its signature has been checked,
        # and no more of it is read than a press may be long.
        try:
            with anyio.fail_after(_BODY_SECONDS):
                body = await _body_of(request)
        except TimeoutError:
            return Response(status_code=408)
        if body is None:
            log.warning("Slack action refused: longer than a press is read")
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
        except (UnicodeDecodeError, KeyError, IndexError, ValueError, RecursionError):
            return _refused("no payload that can be read")
        if _too_deep(payload):
            return _refused("no payload that can be read")
        if not isinstance(payload, dict) or not isinstance(payload.get("type"), str):
            return _refused("not an interaction")
        if payload["type"] != "block_actions":
            log.info("Slack interaction ignored: not a press of a button")
            return Response(status_code=200)
        actions = payload.get("actions")
        if not isinstance(actions, list) or not all(isinstance(a, dict) for a in actions):
            return _refused(_ANOTHER_SHAPE)
        action = next((a for a in actions if a.get("action_id") == APPROVE_ACTION), None)
        if action is None:
            log.info("Slack interaction ignored: a press of another button")
            return Response(status_code=200)
        if not isinstance(payload.get("response_url"), str) or not all(
            isinstance(payload.get(part), dict | None) for part in ("team", "user")
        ):
            return _refused(_ANOTHER_SHAPE)
        # Before anything is approved: an approval whose token could be sent nowhere
        # would be spent for nothing.
        if not is_response_url(payload["response_url"]):
            return _refused("a press to be answered somewhere that is not Slack's")
        replies = await anyio.to_thread.run_sync(self._handle, payload, action)
        return Response(status_code=200, background=BackgroundTask(self._send, replies))

    def _handle(
        self, payload: dict[str, Any], action: dict[str, Any]
    ) -> list[tuple[str, dict[str, Any]]]:
        """What to send back about a press of the button, and where."""
        response_url: str = payload["response_url"]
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
            self._note_pressed_again(change_id, user, fingerprint)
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

    def _note_pressed_again(self, change_id: str, user: str, fingerprint: str) -> None:
        """Log a press of a change's own button that could approve nothing more: the
        operator has approved it already, or it is already approved. A copy of a real
        press, sent again, is one."""
        pending = self._state.get_pending(change_id)
        if pending is None or pending.fingerprint != fingerprint:
            return
        if (
            pending.token_hash is None
            and pending.used_at is None
            and user not in self._state.approvals(change_id)
        ):
            return
        self._state.append_audit(
            self._clock(),
            SESSION,
            user,
            "approve",
            hash_arguments({"change_id": change_id}),
            "refused",
            f"slack: {change_id} pressed again; nothing more was approved",
        )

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
