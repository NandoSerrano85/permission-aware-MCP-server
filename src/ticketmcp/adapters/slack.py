"""Slack: post each change that awaits approval, with a button operators approve it by.

The message shows the same screen the terminal and the approval page show. The agent
wrote some of that text, so it goes into ``plain_text`` objects only, which Slack does not
parse for mentions, links or formatting: a note cannot ping a channel or dress up a link.

The bot token and signing secret come from the environment and are never logged.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
from opentelemetry.trace import SpanKind

from ticketmcp import telemetry
from ticketmcp.domain.models import PendingChange
from ticketmcp.domain.risk import HIGH
from ticketmcp.domain.sanitize import visible
from ticketmcp.operator import describe
from ticketmcp.ports import StateStore

log = logging.getLogger(__name__)

API_URL = "https://slack.com/api/chat.postMessage"
RESPONSE_HOST = "hooks.slack.com"
# Slack's host for response URLs, then nothing, or a path, query or fragment of visible
# ASCII in which a "%" starts an escape. No user name, no port, and no other host.
_RESPONSE_URL = re.compile(
    r"https://hooks\.slack\.com(?:[/?#](?:[!-$&-~]|%[0-9A-Fa-f]{2})*)?",
    re.ASCII | re.IGNORECASE,
)
APPROVE_ACTION = "ticketmcp_approve"
# Slack allows 3000 characters in one text object and 50 blocks in one message.
_CHUNK = 2900
_MAX_SCREEN_BLOCKS = 40


class SlackError(Exception):
    """Slack refused or could not be reached. The message never holds a credential."""


@dataclass(frozen=True, slots=True)
class SlackSettings:
    """Where to post and how to check that a button press came from Slack."""

    bot_token: str = field(repr=False)
    signing_secret: str = field(repr=False)
    channel: str
    team_id: str


def _plain(text: str) -> dict[str, Any]:
    return {"type": "plain_text", "text": text, "emoji": False}


def _escape(text: str) -> str:
    """For the few fields Slack reads as mrkdwn: its three control characters."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def screen_chunks(screen: str) -> list[str]:
    """The screen in pieces of at most ``_CHUNK`` characters, split between lines."""
    chunks: list[str] = []
    current = ""
    for line in screen.split("\n"):
        while len(line) > _CHUNK:  # a single very long line
            if current:
                chunks.append(current)
                current = ""
            chunks.append(line[:_CHUNK])
            line = line[_CHUNK:]
        candidate = f"{current}\n{line}" if current else line
        if len(candidate) > _CHUNK:
            chunks.append(current)
            current = line
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def _standing(pending: PendingChange, approvers: Sequence[str]) -> str:
    so_far = ", ".join(visible(a) for a in approvers) or "nobody yet"
    if pending.risk == HIGH or pending.approvals_needed > 1:
        return (
            f"Risk: {visible(pending.risk)}. Needs {pending.approvals_needed} different "
            f"operators, not {visible(pending.user)}. Approved so far: {so_far}."
        )
    return f"Risk: {visible(pending.risk)}. Needs one operator. Approved so far: {so_far}."


def change_message(
    pending: PendingChange, approvers: Sequence[str], *, done: str | None = None
) -> dict[str, Any]:
    """The channel message for a pending change: its screen, where its approval stands,
    and the Approve button while it can still be approved. ``done`` replaces the button
    with a closing line once it cannot."""
    chunks = screen_chunks(describe(pending, approvers))
    fallback = _escape(
        f"Change {pending.change_id} on {visible(pending.ticket_number)} for "
        f"{visible(pending.user)} awaits approval"
    )
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": _plain("Ticket change awaiting approval")},
        {"type": "section", "text": _plain(_standing(pending, approvers))},
    ]
    if len(chunks) > _MAX_SCREEN_BLOCKS:
        blocks.append(
            {
                "type": "section",
                "text": _plain(
                    "This change is too long to show in Slack. Approve it in the terminal "
                    f"with ticket-mcp approve {pending.change_id}, or on the approval page."
                ),
            }
        )
        return {"text": fallback, "blocks": blocks}
    blocks.extend({"type": "section", "text": _plain(chunk)} for chunk in chunks)
    if done is not None:
        blocks.append({"type": "context", "elements": [_plain(done)]})
        return {"text": fallback, "blocks": blocks}
    blocks.append(
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "action_id": APPROVE_ACTION,
                    "text": _plain("Approve exactly this change"),
                    "style": "primary",
                    "value": f"{pending.change_id}:{pending.fingerprint}",
                    "confirm": {
                        "title": _plain("Approve this change?"),
                        "text": _plain(
                            "You approve exactly the change shown in this message. If it "
                            "has changed since, nothing is approved."
                        ),
                        "confirm": _plain("Approve"),
                        "deny": _plain("Cancel"),
                    },
                }
            ],
        }
    )
    blocks.append(
        {
            "type": "context",
            "elements": [
                _plain(
                    "The one-time token goes only to the operator whose approval completes "
                    "the change, in a message only they can see."
                )
            ],
        }
    )
    return {"text": fallback, "blocks": blocks}


class SlackClient:
    """The two calls the server makes to Slack."""

    def __init__(
        self, bot_token: str, *, transport: httpx.BaseTransport | None = None, timeout: float = 10
    ) -> None:
        self._token = bot_token
        self._http = httpx.Client(transport=transport, timeout=timeout, follow_redirects=False)

    def post(self, channel: str, message: dict[str, Any]) -> None:
        """Post a message to a channel.

        Raises:
            SlackError: if Slack cannot be reached or refuses it.
        """
        with telemetry.span(
            "Slack chat.postMessage", {"http.request.method": "POST"}, kind=SpanKind.CLIENT
        ) as span:
            try:
                response = self._http.post(
                    API_URL,
                    json={"channel": channel, "unfurl_links": False, **message},
                    headers={"authorization": f"Bearer {self._token}"},
                )
                body = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise SlackError(f"could not post to Slack: {type(exc).__name__}") from None
            span.set_attribute("http.response.status_code", response.status_code)
        if response.status_code != 200 or not body.get("ok"):
            raise SlackError(
                f"Slack refused the message: {body.get('error', response.status_code)}"
            )

    def respond(self, response_url: str, message: dict[str, Any]) -> None:
        """Answer a button press through the URL Slack gave with it.

        Only a Slack response URL is called, whatever the request said.

        Raises:
            SlackError: if the URL is not Slack's, or Slack cannot be reached.
        """
        if not is_response_url(response_url):
            raise SlackError("the response URL is not Slack's")
        with telemetry.span(
            "Slack response_url", {"http.request.method": "POST"}, kind=SpanKind.CLIENT
        ) as span:
            try:
                response = self._http.post(response_url, json=message)
            except httpx.HTTPError as exc:
                raise SlackError(f"could not answer in Slack: {type(exc).__name__}") from None
            span.set_attribute("http.response.status_code", response.status_code)
        if response.status_code != 200:
            raise SlackError(f"Slack refused the answer: {response.status_code}")

    def close(self) -> None:
        self._http.close()


def is_response_url(response_url: str) -> bool:
    """Whether this is an address on Slack's host for response URLs, over https, with no
    port, user name or password, and nothing in it but visible ASCII."""
    return _RESPONSE_URL.fullmatch(response_url) is not None


def _in_background(job: Callable[[], None]) -> None:
    threading.Thread(target=job, name="slack-notify", daemon=True).start()


class SlackNotifier:
    """Posts each change that awaits approval to the operators' channel.

    Posting runs in the background and its failures are logged, never raised: a Slack
    outage leaves the terminal and the approval page working, and slows no preview.
    """

    def __init__(
        self,
        client: SlackClient,
        channel: str,
        state: StateStore,
        run: Callable[[Callable[[], None]], None] = _in_background,
    ) -> None:
        self._client = client
        self._channel = channel
        self._state = state
        self._run = run

    def awaiting_approval(self, pending: PendingChange) -> None:
        trace_context = telemetry.carrier()

        def job() -> None:
            with telemetry.continued(trace_context):
                try:
                    self._client.post(self._channel, change_message(pending, []))
                except SlackError as exc:
                    log.warning("change %s not posted to Slack: %s", pending.change_id, exc)

        self._run(job)
