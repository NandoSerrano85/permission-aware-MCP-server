"""What the Python server's Slack channel posts and answers, for a port to match.

Four parts. ``chunks`` is how a screen is cut into pieces that fit one text object.
``messages`` is the channel message for a stored change. ``signatures`` is which signed
requests count as Slack's. ``cases`` is the endpoint Slack calls: a state store filled by
``seed``, then requests sent one after another, each at a set time; for each, what was
answered and what the server then sent to Slack, and after them what the case added to
the audit log, and the approvals and the reviews it left.

Slack is a stand-in that records what it is sent. The signing secret and the ids are made
up. An approval's one-time token is random, so it is written here as ``<token>``. Long
texts are written as a unit and how often it repeats. Everything is synthetic.

Left out, because the Go server refuses on purpose what the Python server takes or fails
on: a timestamp written with a sign, spaces or underscores; a signature that is not
ASCII; a payload nested more than 200 deep; a payload whose ``team``, ``user`` or
``actions`` is of a kind the Python server stops on; and a response URL with a user name
or an empty port.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
import tempfile
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import httpx
from starlette.applications import Starlette

from evals.page_vectors import NOW, _seed, _stored, pending
from ticketmcp.adapters.slack import (
    APPROVE_ACTION,
    SlackClient,
    SlackSettings,
    change_message,
    screen_chunks,
)
from ticketmcp.adapters.state_sqlite import PerThreadState
from ticketmcp.domain.approvals import hash_token
from ticketmcp.domain.outcomes import REJECTED, kept_refusal
from ticketmcp.domain.scopes import parse_policy
from ticketmcp.operator import describe
from ticketmcp.slack_actions import SlackActions, signature_is_valid

SIGNING = "slack-signing-secret-for-tests"
BOT = "xoxb-test-token"
TEAM = "T0TEAM001"
CHANNEL = "C0OPS0001"
RESPONSE_URL = "https://hooks.slack.com/actions/T0TEAM001/1/abc"
PATH = "/slack/actions"
ALICE, CAROL, DANA, ERIN, ZOE = "U0ALICE01", "U0CAROL01", "U0DANA001", "U0ERIN001", "W0ZOE0001"

SCOPES = """\
[users.alice]
subject = "00u-alice"
slack_user = "U0ALICE01"
tools = ["search_tickets", "get_ticket", "update_ticket"]
assignment_groups = ["Service Desk"]
may_add_work_notes = true
may_set_states = ["In Progress", "On Hold"]
may_approve = true

[users.carol]
slack_user = "U0CAROL01"
may_approve = true

[users.dana]
slack_user = "U0DANA001"
may_approve = true

# In the workspace, and not an operator.
[users.erin]
slack_user = "U0ERIN001"

# An operator on the approval page, with no Slack member id.
[users.frank]
subject = "00u-frank"
may_approve = true

# A name with a no-break space in it, which is shown so that it can be told from a space.
[users."zo\\u00a0e"]
slack_user = "W0ZOE0001"
may_approve = true
"""

# --- cutting a screen ----------------------------------------------------------------------


def _text(parts: list[list[Any]]) -> str:
    """Lines, each a unit repeated: ``[["x", 3], ["", 1]]`` is ``"xxx\\n"``."""
    return "\n".join(unit * times for unit, times in parts)


def _chunks() -> list[dict[str, Any]]:
    cases: list[tuple[str, list[list[Any]]]] = [
        ("nothing", [["", 1]]),
        ("one short line", [["Change      chg_1", 1]]),
        ("two short lines", [["one", 1], ["two", 1]]),
        ("a line that just fits", [["x", 2900]]),
        ("a line one too long", [["x", 2901]]),
        ("a very long line", [["y", 7000]]),
        ("a long line after a short one", [["short", 1], ["z", 6000], ["end", 1]]),
        ("lines that fill a piece exactly", [["a", 1449], ["b", 1450]]),
        ("lines one over a piece", [["a", 1450], ["b", 1450]]),
        ("many lines", [[f"line {i:04d} " + "x" * 90, 1] for i in range(100)]),
        ("blank lines first", [["", 1], ["", 1], ["abc", 1]]),
        ("blank lines between and last", [["abc", 1], ["", 1], ["def", 1], ["", 1]]),
        ("blank lines only", [["", 1], ["", 1], ["", 1]]),
        ("a blank line where a piece ends", [["a", 2900], ["", 1], ["b", 5]]),
        ("letters of two bytes", [["\u00e9", 2901]]),
        ("characters outside the first plane", [["\U0001f600", 2901], ["tail", 1]]),
        ("a wide line then a narrow one", [["\u6f22", 2899], ["x", 1]]),
    ]
    out = []
    for name, parts in cases:
        pieces = screen_chunks(_text(parts))
        out.append(
            {
                "name": name,
                "lines": parts,
                "pieces": [
                    [len(piece), hashlib.sha256(piece.encode()).hexdigest()] for piece in pieces
                ],
            }
        )
    return out


# --- the channel message -------------------------------------------------------------------

LONG = ["Rebooted the access point and checked the uplink. ", 160]  # three pieces
TOO_LONG = ["word ", 24000]  # more pieces than one message holds


def _made(change_id: str, long_note: list[Any] | None = None, **changes: Any) -> dict[str, Any]:
    """A stored change. A long note is kept as what repeats and how often."""
    if long_note is None:
        return pending(change_id, **changes)
    made = pending(change_id, work_note=long_note[0] * long_note[1], **changes)
    return {**made, "work_note": None, "long_note": long_note}


def _full(made: dict[str, Any]) -> dict[str, Any]:
    long_note = made.get("long_note")
    if long_note is None:
        return made
    whole = {k: v for k, v in made.items() if k != "long_note"}
    return {**whole, "work_note": long_note[0] * long_note[1]}


def _messages() -> list[dict[str, Any]]:
    cases: list[tuple[str, dict[str, Any], list[str], str | None]] = [
        ("a note", _made("chg_m1"), [], None),
        ("a state and no note", _made("chg_m2", work_note=None, state="In Progress"), [], None),
        ("a note and a state", _made("chg_m3", state="On Hold"), [], None),
        ("low risk", _made("chg_m4", risk="low"), [], None),
        (
            "high risk, nobody yet",
            _made("chg_m5", state="On Hold", risk="high", approvals_needed=2),
            [],
            None,
        ),
        (
            "high risk, one so far",
            _made("chg_m6", state="On Hold", risk="high", approvals_needed=2),
            ["carol"],
            None,
        ),
        (
            "three needed, two so far, one with a name that hides a space",
            _made("chg_m7", approvals_needed=3),
            ["carol", "zo\u00a0e"],
            None,
        ),
        (
            "a note written to be formatted",
            _made(
                "chg_m8",
                work_note="<!channel> *urgent* <https://evil.example|click here> :rotating_light:"
                " _now_ `code` ~gone~ &amp; > quote\n@here <@U0CAROL01>",
            ),
            [],
            None,
        ),
        (
            "a note with characters that do not print",
            _made("chg_m9", work_note="ok\u202egnp.exe\x00\x1b[31m\ttab\r\nApproved  by ops\u200b"),
            [],
            None,
        ),
        (
            "a requester and a ticket that would read as markup",
            _made("chg_m10", user="a<b>&c", ticket_number="INC<1>&2"),
            [],
            None,
        ),
        ("a long note", _made("chg_m11", LONG), [], None),
        ("a note too long for one message", _made("chg_m12", TOO_LONG), [], None),
        (
            "a note too long, once approved",
            _made("chg_m13", TOO_LONG),
            ["carol"],
            "Approved by carol. The token was sent to the last of them.",
        ),
        (
            "approved",
            _made("chg_m14"),
            ["carol"],
            "Approved by carol. The token was sent to the last of them.",
        ),
        (
            "approved by two",
            _made("chg_m15", state="On Hold", risk="high", approvals_needed=2),
            ["carol", "dana"],
            "Approved by carol, dana. The token was sent to the last of them.",
        ),
        (
            "a wide note",
            _made("chg_m16", work_note="\u6f22\u5b57" * 70 + " \U0001f600 end"),
            [],
            None,
        ),
    ]
    return [
        {
            "name": name,
            "change": made,
            "approvers": approvers,
            "done": done,
            "message": change_message(_stored(_full(made)), approvers, done=done),
        }
        for name, made, approvers, done in cases
    ]


def _buttons() -> list[dict[str, Any]]:
    """Whether a change still has its button, by how many pieces its screen is cut into: up
    to the most that one message holds, and one piece more. Kept without the messages,
    which are long."""
    unit, pieces_wanted, found = "word ", (1, 39, 40, 41, 42), {}
    for times in range(1, 30000, 25):
        made = _made("chg_b1", [unit, times])
        message = change_message(_stored(_full(made)), [])
        kinds = [block["type"] for block in message["blocks"]]
        pieces = len(screen_chunks(describe(_stored(_full(made)), [])))
        if pieces in pieces_wanted and pieces not in found:
            found[pieces] = {
                "name": f"a screen in {pieces} pieces",
                "change": made,
                "pieces": pieces,
                "button": "actions" in kinds,
                "blocks": len(kinds),
            }
    assert sorted(found) == list(pieces_wanted), sorted(found)
    return [found[pieces] for pieces in pieces_wanted]


# --- the signature -------------------------------------------------------------------------


def _sign(body: bytes, stamp: str, secret: str = SIGNING) -> str:
    base = b"v0:" + stamp.encode() + b":" + body
    return "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()


def _signatures() -> list[dict[str, Any]]:
    body, stamp = "payload=x", "1000000"
    good = _sign(body.encode(), stamp)
    late = _sign(body.encode(), "0001000000")
    cases: list[tuple[str, str, str, str, str, float]] = [
        ("signed now", SIGNING, stamp, body, good, 1_000_000.0),
        ("signed 299 seconds ago", SIGNING, stamp, body, good, 1_000_299.0),
        ("signed 300 seconds ago", SIGNING, stamp, body, good, 1_000_300.0),
        ("signed just over 300 seconds ago", SIGNING, stamp, body, good, 1_000_300.5),
        ("signed 301 seconds ago", SIGNING, stamp, body, good, 1_000_301.0),
        ("signed 300 seconds from now", SIGNING, stamp, body, good, 999_700.0),
        ("signed 301 seconds from now", SIGNING, stamp, body, good, 999_699.0),
        ("another body", SIGNING, stamp, body + "y", good, 1_000_000.0),
        ("no body", SIGNING, stamp, "", good, 1_000_000.0),
        ("another secret", "other", stamp, body, good, 1_000_000.0),
        ("another timestamp, in time", SIGNING, "1000001", body, good, 1_000_000.0),
        ("a timestamp that is a word", SIGNING, "soon", body, _sign(b"payload=x", "soon"), 1e6),
        ("no timestamp", SIGNING, "", body, _sign(b"payload=x", ""), 1_000_000.0),
        (
            "a timestamp with a point",
            SIGNING,
            "1000000.0",
            body,
            _sign(b"payload=x", "1000000.0"),
            1e6,
        ),
        ("a timestamp with zeros before it", SIGNING, "0001000000", body, late, 1_000_000.0),
        (
            "a timestamp of thirty digits",
            SIGNING,
            "9" * 30,
            body,
            _sign(b"payload=x", "9" * 30),
            1e6,
        ),
        ("no signature", SIGNING, stamp, body, "", 1_000_000.0),
        ("capital letters", SIGNING, stamp, body, good.upper(), 1_000_000.0),
        ("capital digits only", SIGNING, stamp, body, "v0=" + good[3:].upper(), 1_000_000.0),
        ("without its version", SIGNING, stamp, body, good[3:], 1_000_000.0),
        ("another version", SIGNING, stamp, body, "v1=" + good[3:], 1_000_000.0),
        ("cut short", SIGNING, stamp, body, good[:-1], 1_000_000.0),
        ("one character more", SIGNING, stamp, body, good + "0", 1_000_000.0),
        ("a space after it", SIGNING, stamp, body, good + " ", 1_000_000.0),
        ("a letter of another script in it", SIGNING, stamp, body, good[:-1] + "\u00e9", 1e6),
        *[
            (name, SIGNING, odd, body, _sign(body.encode(), odd), 1_000_000.0)
            for name, odd in (
                ("a timestamp with a plus sign", "+1000000"),
                ("a timestamp with a minus sign", "-1000000"),
                ("a timestamp with underscores", "1_000_000"),
                ("a timestamp after a space", " 1000000"),
                ("a timestamp before a line break", "1000000\n"),
                ("a timestamp in digits of another script", "\uff11000000"),
                ("a timestamp of eighteen digits", "0" * 11 + "1000000"),
                ("a timestamp of nineteen digits", "0" * 12 + "1000000"),
            )
        ],
    ]
    return [
        {
            "name": name,
            "secret": secret,
            "timestamp": timestamp,
            "body": text,
            "signature": signature,
            "now": now,
            "valid": signature_is_valid(secret, timestamp, text.encode(), signature, now),
        }
        for name, secret, timestamp, text, signature, now in cases
    ]


# --- the endpoint --------------------------------------------------------------------------


def press(
    at: float,
    member: Any = CAROL,
    value: Any = None,
    *,
    change: dict[str, Any] | None = None,
    payload: Any = None,
    form: str | None = None,
    pad: list[Any] | None = None,
    raw: bytes | None = None,
    signed: str | None = SIGNING,
    sent_at: float | None = None,
    method: str = "POST",
    path: str = PATH,
    slack_says: int = 200,
    **parts: Any,
) -> dict[str, Any]:
    """One request to the endpoint: by default a signed press of Approve by ``member``.

    ``parts`` replace or, when ``...``, remove members of the payload. ``form`` is the whole
    body in place of one made from the payload, ``pad`` what is repeated after it, and
    ``raw`` a body that is not text."""
    if change is not None and value is None:
        value = f"{change['change_id']}:{change['fingerprint']}"
    if payload is None:
        payload = {
            "type": "block_actions",
            "team": {"id": TEAM},
            "user": {"id": member},
            "response_url": RESPONSE_URL,
            "actions": [{"action_id": APPROVE_ACTION, "value": value}],
        }
        for name, part in parts.items():
            if part is ...:
                del payload[name]
            else:
                payload[name] = part
    if form is None:
        form = urlencode({"payload": json.dumps(payload)})
    step: dict[str, Any] = {"at": at, "method": method, "path": path, "slack_says": slack_says}
    body = raw if raw is not None else form.encode()
    if raw is not None:
        step["body_hex"] = raw.hex()
    else:
        step["body"] = form
    if pad is not None:
        step["pad"] = pad
        body += (pad[0] * pad[1]).encode()
    stamp = str(int(at if sent_at is None else sent_at))
    step["timestamp"] = stamp if signed is not None else None
    step["signature"] = _sign(body, stamp, signed) if signed is not None else None
    return step


def _body(step: dict[str, Any]) -> bytes:
    body = bytes.fromhex(step["body_hex"]) if "body_hex" in step else step["body"].encode()
    if "pad" in step:
        body += (step["pad"][0] * step["pad"][1]).encode()
    return body


_TOKEN = re.compile(r"`[A-Za-z0-9_-]{24}`")


async def _answer(app: Starlette, step: dict[str, Any]) -> dict[str, Any]:
    sent: list[dict[str, Any]] = []
    waiting = [{"type": "http.request", "body": _body(step), "more_body": False}]
    headers = [
        (b"host", b"127.0.0.1:8000"),
        (b"content-type", b"application/x-www-form-urlencoded"),
    ]
    if step["timestamp"] is not None:
        headers.append((b"x-slack-request-timestamp", step["timestamp"].encode()))
    if step["signature"] is not None:
        headers.append((b"x-slack-signature", step["signature"].encode()))

    async def receive() -> dict[str, Any]:
        return waiting.pop() if waiting else {"type": "http.disconnect"}

    async def send(message: Any) -> None:
        sent.append(dict(message))

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": step["method"],
            "scheme": "http",
            "path": step["path"],
            "raw_path": step["path"].encode(),
            "root_path": "",
            "query_string": b"",
            "headers": headers,
            "server": ("127.0.0.1", 8000),
            "client": ("127.0.0.1", 50000),
        },
        receive,
        send,
    )
    start = next(m for m in sent if m["type"] == "http.response.start")
    raw = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    got = {name.decode("latin-1"): value.decode("latin-1") for name, value in start["headers"]}
    answer: dict[str, Any] = {"status": start["status"], "body": raw.decode()}
    if "allow" in got:
        answer["allow"] = sorted(got["allow"].split(", "))
    if "location" in got:
        answer["location"] = got["location"]
    return answer


def case(name: str, seed: list[list[Any]], steps: list[dict[str, Any]]) -> dict[str, Any]:
    now = [0.0]
    says = [200]
    sent: list[list[Any]] = []

    def slack(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "hooks.slack.com", "only answers go out here"
        assert "authorization" not in request.headers, "an answer carries no bot token"
        message = json.loads(request.content)
        if isinstance(message.get("text"), str):
            message["text"] = _TOKEN.sub("`<token>`", message["text"])
        # What follows a "#" is not sent to Slack, so it is not part of what was called.
        sent.append([str(request.url.copy_with(fragment=None)), message])
        return httpx.Response(says[0], text="ok")

    policy = parse_policy(tomllib.loads(SCOPES))
    with tempfile.TemporaryDirectory() as folder:
        state = PerThreadState(Path(folder) / "state.sqlite")
        client = SlackClient(BOT, transport=httpx.MockTransport(slack))
        try:
            _seed(
                state,
                [
                    [op, _full(first), *rest] if op == "pending" else [op, first, *rest]
                    for op, first, *rest in seed
                ],
            )
            actions = SlackActions(
                SlackSettings(BOT, SIGNING, CHANNEL, TEAM),
                policy,
                state,
                client,
                clock=lambda: now[0],
            )
            app = Starlette(routes=actions.routes())

            async def run() -> list[dict[str, Any]]:
                done = []
                for step in steps:
                    now[0], says[0] = step["at"], step["slack_says"]
                    sent.clear()
                    answer = await _answer(app, step)
                    done.append({**step, "answer": answer, "sent": list(sent)})
                return done

            # What the server logs of a refusal is not part of what is recorded.
            noisy = logging.getLogger("ticketmcp.slack_actions")
            level = noisy.level
            noisy.setLevel(logging.ERROR)
            try:
                answered = asyncio.run(run())
            finally:
                noisy.setLevel(level)
            changes = [arguments[0]["change_id"] for op, *arguments in seed if op == "pending"]
            seeded = sum(1 for op, *_ in seed if op == "audit")
            return {
                "name": name,
                "seed": seed,
                "steps": answered,
                "audit": [
                    [e.at, e.session, e.user, e.tool, e.args_hash, e.outcome, e.detail]
                    for e in state.audit_entries()[seeded:]
                ],
                "approvals": {change: state.approvals(change) for change in changes},
                "tokens": {
                    change: (stored := state.get_pending(change)) is not None
                    and stored.token_hash is not None
                    for change in changes
                },
                "reviews": [
                    [r.change_id, r.operator, r.channel, r.risk, r.words, r.shown_at, r.decided_at]
                    for r in state.reviews(0.0)
                ],
            }
        finally:
            client.close()
            state.close()


def _payload(payload: Any) -> str:
    return "payload=" + quote(json.dumps(payload), safe="")


def _nested(levels: int) -> Any:
    """A number inside this many lists."""
    value: Any = 1
    for _ in range(levels):
        value = [value]
    return value


def _not_slacks() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """Requests that Slack did not sign, or signed too long ago: nothing is read of them."""
    change = pending("chg_a1")
    steps = [
        press(NOW, change=change, signed=None),
        press(NOW, change=change, signed="guessed"),
        press(NOW, change=change, signed=""),
        press(NOW, change=change, sent_at=NOW - 301),
        press(NOW, change=change, sent_at=NOW + 301),
        press(NOW, change=change, sent_at=NOW - 86400),
        press(NOW, form="payload={}", signed=None),
        press(NOW, form="", signed=None),
        # Signed, and then changed on the way.
        {**press(NOW, change=change), "body": _payload({"type": "block_actions"})},
        # A timestamp without a signature, and a signature without a timestamp.
        {**press(NOW, change=change), "signature": None},
        {**press(NOW, change=change), "timestamp": None},
        # Too long is refused before the signature is looked at, signed or not.
        press(NOW, form="payload=", pad=["x", 70_000], signed=None),
        press(NOW, form="payload=", pad=["x", 70_000]),
        press(NOW, form="payload=", pad=["x", 64 * 1024 - 7], signed=None),
        press(NOW, form="payload=", pad=["x", 64 * 1024 - 8], signed=None),
    ]
    return [["pending", change]], steps


def _not_a_press() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """Signed by Slack, and not a press of the button: answered, and nothing is done."""
    change = pending("chg_b1")
    value = f"{change['change_id']}:{change['fingerprint']}"
    good = {
        "type": "block_actions",
        "team": {"id": TEAM},
        "user": {"id": CAROL},
        "response_url": RESPONSE_URL,
        "actions": [{"action_id": APPROVE_ACTION, "value": value}],
    }
    steps = [
        # Bodies that hold no payload.
        press(NOW, form="no-payload-here"),
        press(NOW, form=""),
        press(NOW, form="payload"),
        press(NOW, form="payload="),
        press(NOW, form="payload=&other=1"),
        press(NOW, form="Payload=%7B%7D"),
        press(NOW, form="payload=not-json"),
        press(NOW, form="payload=%7B"),
        press(NOW, form="payload=%7B%7D+trailing"),
        press(NOW, raw=b"payload=\xff\xfe"),
        press(NOW, raw=b"\xc3payload=%7B%7D"),
        # One byte that is not UTF-8, anywhere: nothing of the body is read.
        press(NOW, raw=b"other=\xff&" + _payload({"type": "view_submission"}).encode()),
        # A payload that is not an object, or not this kind.
        press(NOW, form="payload=%7B%7D"),
        press(NOW, form="payload=%5B%5D"),
        press(NOW, form="payload=5"),
        press(NOW, form="payload=null"),
        press(NOW, form="payload=%22block_actions%22"),
        press(NOW, form="other=1&payload=%7B%7D&more=2"),
        press(NOW, form="payload=" + quote("[" * 150 + "]" * 150)),
        press(NOW, payload={**good, "type": "view_submission"}),
        press(NOW, payload={**good, "type": "BLOCK_ACTIONS"}),
        press(NOW, payload={**good, "type": None}),
        press(NOW, payload={k: v for k, v in good.items() if k != "type"}),
        # Nested as deep as is read, one level deeper, and far deeper.
        press(NOW, form="payload=" + quote("[" * 201 + "]" * 201)),
        press(NOW, form="payload=" + quote("[" * 200 + "1" + "]" * 200)),
        press(NOW, form="payload=" + quote("[" * 201 + "1" + "]" * 201)),
        press(NOW, payload={**good, "type": "view_submission", "in": _nested(199)}),
        press(NOW, payload={**good, "type": "view_submission", "in": _nested(200)}),
        press(NOW, payload={**good, "in": _nested(200)}),
        press(NOW, form="payload=", pad=["%5B", 20_000]),
        press(NOW, payload={**good, "type": 7}),
        press(NOW, payload={**good, "type": ["block_actions"]}),
        press(NOW, payload={**good, "type": ""}),
        # Of a payload named twice the first counts: this one is not a press.
        press(NOW, form=_payload({**good, "type": "shortcut"}) + "&" + _payload(good)),
        # No address to answer at: nothing is done, not even for a real press.
        press(NOW, change=change, response_url=...),
        press(NOW, change=change, response_url=None),
        press(NOW, change=change, response_url=7),
        press(NOW, change=change, response_url=[RESPONSE_URL]),
        # No press of this button among the actions.
        press(NOW, change=change, actions=...),
        press(NOW, change=change, actions=None),
        press(NOW, change=change, actions=[]),
        press(NOW, change=change, actions="ticketmcp_approve"),
        press(NOW, change=change, actions={"action_id": APPROVE_ACTION, "value": value}),
        press(NOW, change=change, actions=[APPROVE_ACTION, 7, None, [], {}]),
        press(NOW, change=change, actions=[{"action_id": "another", "value": value}]),
        press(NOW, change=change, actions=[{"action_id": "TICKETMCP_APPROVE", "value": value}]),
        press(NOW, change=change, actions=[{"action_id": None, "value": value}]),
        press(NOW, change=change, actions=[{"value": value}]),
        press(NOW, change=change, actions=[{"action_id": "another"}, 7]),
        press(NOW, change=change, actions=0),
        # A press of this button whose workspace or presser is not an object.
        press(NOW, change=change, team=TEAM),
        press(NOW, change=change, team=7),
        press(NOW, change=change, team=[{"id": TEAM}]),
        press(NOW, change=change, team=""),
        press(NOW, change=change, team=False),
        press(NOW, change=change, user=CAROL),
        press(NOW, change=change, user=7),
        press(NOW, change=change, user=[{"id": CAROL}]),
        press(NOW, change=change, user=0),
        # Of another button, the rest is not looked at.
        press(NOW, change=change, actions=[{"action_id": "another"}], response_url=7, team=7),
        # Other ways to ask.
        press(NOW, change=change, method="GET"),
        press(NOW, change=change, method="HEAD"),
        press(NOW, change=change, method="PUT"),
        press(NOW, change=change, method="DELETE"),
        press(NOW, change=change, method="OPTIONS"),
        press(NOW, change=change, path=PATH + "/"),
        press(NOW, change=change, path=PATH + "/", method="GET"),
        press(NOW, change=change, path=PATH + "//"),
        press(NOW, change=change, path=PATH + "/x"),
        press(NOW, change=change, path="/slack"),
        press(NOW, change=change, path="/slack/"),
        press(NOW, change=change, path="/SLACK/ACTIONS"),
        press(NOW, change=change, path="/slack/actions%2f"),
    ]
    return [["pending", change]], steps


def _who_may() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """Presses by people who are not operators here: refused in private, and logged."""
    change = pending("chg_c1")
    steps = [
        press(NOW, ERIN, change=change),
        press(NOW + 1, "U0STRANGER", change=change),
        press(NOW + 2, "frank", change=change),
        press(NOW + 3, "carol", change=change),
        press(NOW + 4, "u0carol01", change=change),
        press(NOW + 5, CAROL + " ", change=change),
        press(NOW + 6, "", change=change),
        press(NOW + 7, "U" + "A" * 40, change=change),
        press(NOW + 8, "U0\u202eLORAC\x00\n", change=change),
        press(NOW + 9, "\U0001f600" * 40, change=change),
        # No member id, or one that is not text.
        press(NOW + 10, change=change, user=...),
        press(NOW + 11, change=change, user=None),
        press(NOW + 12, change=change, user={}),
        press(NOW + 13, change=change, user={"id": None}),
        press(NOW + 14, change=change, user={"id": 7}),
        press(NOW + 15, change=change, user={"id": 1.5}),
        press(NOW + 16, change=change, user={"id": True}),
        press(NOW + 17, change=change, user={"id": [CAROL]}),
        press(NOW + 18, change=change, user={"id": {"id": CAROL, "it's": 'a "quote"'}}),
        press(NOW + 19, change=change, user={"id": [None, False, 1e30, -0.0, "x" * 40]}),
        press(NOW + 20, change=change, user={"name": "carol"}),
        # Another workspace, or none named: refused whoever pressed.
        press(NOW + 21, change=change, team={"id": "T0OTHER01"}),
        press(NOW + 22, change=change, team={"id": "t0team001"}),
        press(NOW + 23, change=change, team={"id": TEAM + " "}),
        press(NOW + 24, change=change, team={"id": None}),
        press(NOW + 25, change=change, team={"id": 7}),
        press(NOW + 26, change=change, team={"id": [TEAM]}),
        press(NOW + 27, change=change, team={}),
        press(NOW + 28, change=change, team=None),
        press(NOW + 29, change=change, team=...),
        press(NOW + 30, ERIN, change=change, team={"id": "T0OTHER01"}),
        press(NOW + 31, change=change, team={"id": "T0OTHER01"}, user={"id": None}),
        # Slack cannot be answered: the refusal is logged all the same.
        press(NOW + 32, ERIN, change=change, slack_says=500),
    ]
    return [["pending", change]], steps


def _approving() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """An operator's press: the token to them alone, and the channel told who approved."""
    one = pending("chg_d1")
    stateful = pending("chg_d2", work_note=None, state="In Progress")
    altered = pending("chg_d3")
    expired = pending("chg_d4", expires_at=NOW - 1)
    approved = pending("chg_d5")
    committed = pending("chg_d6")
    rejected = pending("chg_d7")
    tampered = pending("chg_d8", fingerprint="f" * 64)
    quiet = pending("chg_d9")
    long = _made("chg_d10", TOO_LONG)
    seed: list[list[Any]] = [
        *[
            ["pending", c]
            for c in (
                one,
                stateful,
                altered,
                expired,
                approved,
                committed,
                rejected,
                tampered,
                quiet,
            )
        ],
        ["pending", long],
        ["approval", "chg_d5", "dana", NOW - 30],
        ["approve", "chg_d5", hash_token("t" * 24, approved["fingerprint"]), NOW + 270, "dana"],
        ["approval", "chg_d6", "dana", NOW - 30],
        ["approve", "chg_d6", hash_token("t" * 24, committed["fingerprint"]), NOW + 270, "dana"],
        ["used", "chg_d6", NOW - 20],
        ["approval", "chg_d7", "dana", NOW - 30],
        ["approve", "chg_d7", hash_token("t" * 24, rejected["fingerprint"]), NOW + 270, "dana"],
        ["used", "chg_d7", NOW - 20],
        ["outcome", "chg_d7", kept_refusal(REJECTED)],
    ]
    first = press(NOW, change=one)
    steps = [
        first,
        # The same request again, as someone who kept a copy would send it.
        first,
        {**first, "at": NOW + 200},
        # And by others, once it is approved.
        press(NOW + 1, DANA, change=one),
        press(NOW + 2, ALICE, change=one),
        press(NOW + 3, ZOE, change=stateful),
        # A change that is not the one shown, or cannot be approved any more.
        press(NOW + 4, value=f"chg_d3:{'0' * 64}"),
        press(NOW + 5, value="chg_d3"),
        press(NOW + 6, value="chg_d3:"),
        press(NOW + 7, value=f"chg_d3:{altered['fingerprint'].upper()}"),
        press(NOW + 8, value=f"chg_d3:{altered['fingerprint']}:more"),
        press(NOW + 9, value=f"chg_d3:{altered['fingerprint']} "),
        press(NOW + 10, change=expired),
        press(NOW + 11, change=approved),
        press(NOW + 12, change=committed),
        press(NOW + 13, change=rejected),
        press(NOW + 14, change=tampered),
        # No such change, or no value that names one.
        press(NOW + 15, value="chg_gone:abc"),
        press(NOW + 16, value=""),
        press(NOW + 17, value=":"),
        press(NOW + 18, value=":" + one["fingerprint"]),
        press(NOW + 19, value="CHG_D3:" + altered["fingerprint"]),
        press(NOW + 20, value="chg_d3 :" + altered["fingerprint"]),
        press(NOW + 21, value=None),
        press(NOW + 22, value=7),
        press(NOW + 23, value=["chg_d3", altered["fingerprint"]]),
        press(NOW + 24, actions=[{"action_id": APPROVE_ACTION}]),
        press(NOW + 25, value="chg_" + "9" * 70 + ":abc"),
        press(NOW + 26, value="'; DROP TABLE pending; --:abc"),
        # Of several actions the first press of this button counts.
        press(
            NOW + 27,
            DANA,
            actions=[
                {"action_id": "another", "value": "x"},
                {"action_id": APPROVE_ACTION, "value": f"chg_d3:{altered['fingerprint']}"},
                {"action_id": APPROVE_ACTION, "value": f"chg_d9:{quiet['fingerprint']}"},
            ],
        ),
        # Of an approved change, and not the change that was shown: logged as that alone.
        press(NOW + 30, DANA, value=f"chg_d5:{'0' * 64}"),
        # A change too long to show in Slack can still be approved by one who holds its button.
        press(NOW + 28, change=long),
        # Slack cannot be answered: the approval stands, and both answers were tried.
        press(NOW + 29, change=quiet, slack_says=500),
    ]
    return seed, steps


def _several() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """A change that needs more than one operator, and never the one who asked for it."""
    risky = pending("chg_e1", state="On Hold", risk="high", approvals_needed=2)
    three = pending("chg_e2", approvals_needed=3)
    steps = [
        press(NOW, ALICE, change=risky),
        press(NOW + 1, CAROL, change=risky),
        press(NOW + 2, CAROL, change=risky),
        press(NOW + 3, ERIN, change=risky),
        press(NOW + 4, DANA, value=f"chg_e1:{'0' * 64}"),
        press(NOW + 5, DANA, change=risky),
        press(NOW + 6, ZOE, change=risky),
        # Three operators, and here the requester may be one of them: it is not high risk.
        press(NOW + 7, ALICE, change=three),
        press(NOW + 8, ZOE, change=three),
        press(NOW + 9, ZOE, change=three),
        press(NOW + 10, CAROL, change=three),
        press(NOW + 11, DANA, change=three),
    ]
    return [["pending", risky], ["pending", three]], steps


def _answered_where() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """Answers go to Slack's response URLs and nowhere else, whatever the request named."""
    changes = [pending(f"chg_f{i}") for i in range(1, 46)]
    urls = [
        "http://hooks.slack.com/actions/x",
        "https://hooks.slack.com.evil.example/x",
        "https://evil.example/x",
        "https://hooks.slack.com:8443/x",
        "https://hooks.slack.com:443/x",
        "https://evil.example/https://hooks.slack.com/x",
        "https://evil.example#@hooks.slack.com/x",
        "//hooks.slack.com/x",
        "hooks.slack.com/x",
        "",
        "https://hooks.slack.com/services/T0/B0/x?a=1",
        "https://hooks.slack.com:/x",
        "https://user@hooks.slack.com/x",
        "https://user" + ":word" + "@hooks.slack.com/x",
        "https://hooks.slack.com@evil.example/x",
        "https://evil.example?@hooks.slack.com/x",
        "https://hooks.slack.com\\@evil.example/x",
        "https://hooks.slack.com%2f@evil.example/x",
        "https://hooks.slack.com./x",
        "https://hooks\u3002slack\u3002com/x",
        "https://hooks.slac\u212a.com/x",
        "https://hooks.slack.com\x00.evil.example/x",
        "https://hooks.slack.com\n/x",
        " https://hooks.slack.com/x",
        "https://hooks.slack.com/x ",
        "https://hooks.slack.com/a b",
        "https://hooks.slack.com/caf\u00e9",
        "https:hooks.slack.com/x",
        "https:///hooks.slack.com/x",
        "ftp://hooks.slack.com/x",
        "https://[::1]/x",
        "https://[hooks.slack.com/x",
        "https://127.0.0.1/x",
        "HTTPS://HOOKS.SLACK.COM/actions/x",
        "https://hooks.slack.com/actions/x#@evil.example",
        "https://hooks.slack.com",
        "https://hooks.slack.com/services/T0/B0/x?a=1&b=%2F",
        # A "%" that starts no escape, anywhere in it.
        "https://hooks.slack.com/x%zz",
        "https://hooks.slack.com/x%2",
        "https://hooks.slack.com/x?a=%zz",
        "https://hooks.slack.com/x#%",
        "https://hooks.slack.com?a=1",
        # A host with another character where one of its dots belongs.
        "https://hooksxslack.com/x",
        "https://hooks.slackxcom/x",
        "https://HOOKS.slack.com/actions/x%2Fy?z=%7e#part",
    ]
    steps = [
        press(NOW + i, change=change, response_url=url)
        for i, (change, url) in enumerate(zip(changes, urls, strict=True))
    ]
    return [["pending", change] for change in changes], steps


def build() -> dict[str, Any]:
    return {
        "about": "Synthetic. What evals/slack_vectors.py had the Python server's Slack channel do.",
        "scopes": SCOPES,
        "team": TEAM,
        "channel": CHANNEL,
        "signing": SIGNING,
        "approve_action": APPROVE_ACTION,
        "chunks": _chunks(),
        "messages": _messages(),
        "buttons": _buttons(),
        "signatures": _signatures(),
        "cases": [
            case("requests that are not Slack's", *_not_slacks()),
            case("signed, and not a press of the button", *_not_a_press()),
            case("who may press", *_who_may()),
            case("an operator's press", *_approving()),
            case("a change that needs several operators", *_several()),
            case("where the answers go", *_answered_where()),
        ],
    }
