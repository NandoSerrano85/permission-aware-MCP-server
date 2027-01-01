"""What the Python server's approval page and operators' console answer, for a port to match.

A case is a state store filled by ``seed``, then requests sent one after another, each at
a set time. For each request it holds what the page answered: the status, the headers a
browser acts on, and the body, as text or as its SHA-256 for the page's own files. After
the requests it holds what the case added to the audit log, and the approvals and the
reviews it left.

The page is sent each request as its HTTP server would hand it over, with no client in
between to tidy the address. Tokens are stand-ins: ``tokens`` says whose each one is, and
the check of real ones is recorded elsewhere. An approval's one-time token is random, so
it is written here as ``<token>``. Everything is synthetic.

Three things the Python server reads are left out, because the Go server refuses them on
purpose: an approval sent in UTF-16 or UTF-32 or behind a byte order mark, a time zone
written in digits other than 0 to 9, and an address that ends in a line break.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from mcp.server.auth.provider import AccessToken
from starlette.applications import Starlette

from ticketmcp.adapters.state_sqlite import PerThreadState
from ticketmcp.approval_page import ApprovalPage, ApprovalPageConfig
from ticketmcp.domain.approvals import fingerprint, hash_token
from ticketmcp.domain.models import Change, PendingChange
from ticketmcp.domain.outcomes import REJECTED, kept_refusal, kept_result
from ticketmcp.domain.scopes import parse_policy

ISSUER = "https://login.example.test"
RESOURCE = "https://tickets.example.test/mcp"
CLIENT = "approval-page"
ORIGINS = ("https://tokens.example.test", "https://a.example.test")
NOW = 1_766_300_000.0  # a fixed instant, mid-afternoon UTC
HOUR, DAY = 3600, 86400

SCOPES = """\
[users.alice]
subject = "00u-alice"
tools = ["search_tickets", "get_ticket", "update_ticket"]
assignment_groups = ["Service Desk"]
may_add_work_notes = true
may_set_states = ["In Progress", "On Hold"]
may_approve = true

[users.bob]
subject = "00u-bob"
tools = ["get_ticket"]
assignment_groups = ["Service Desk"]

[users.carol]
subject = "00u-carol"
may_approve = true

[users.dana]
subject = "00u-dana"
may_approve = true

[users.erin]
subject = "00u-erin"

# A name with a no-break space in it, which is shown so that it can be told from a space.
[users."zo\u00a0e"]
subject = "00u-zoe"
may_approve = true

[users.robot]
subject = "robot-client"
service = true
tools = ["get_ticket"]
assignment_groups = ["Service Desk"]

[limits]
calls_per_minute = 60
all_users_calls_per_minute = 600
pending_change_minutes = 10
approval_token_minutes = 5
search_cursor_minutes = 10
"""

APPROVE = ["tickets:approve"]


def _who(subject: str, scopes: list[str] | None = None, **more: Any) -> dict[str, Any]:
    return {
        "subject": subject,
        "scopes": APPROVE if scopes is None else scopes,
        "client": CLIENT,
        "machine": False,
        **more,
    }


# Whose each stand-in token is, as the check of a real one would report it.
TOKENS: dict[str, dict[str, Any]] = {
    "alice": _who("00u-alice"),
    "bob": _who("00u-bob"),
    "carol": _who("00u-carol"),
    "dana": _who("00u-dana"),
    "erin": _who("00u-erin"),
    "zoe": _who("00u-zoe"),
    "nobody": _who("00u-nobody"),
    "long": _who("\u00fc" * 70),
    "unseen": _who("00u\u202e\n-x"),
    "carol-all": _who("00u-carol", ["tickets:read", "tickets:write", "tickets:approve"]),
    "carol-read": _who("00u-carol", ["tickets:read", "tickets:write"]),
    "carol-none": _who("00u-carol", []),
    "carol-agent": _who("00u-carol", client="agent-client"),
    "carol-odd": _who("00u-carol", client="evil\nclient \u202e" + "x" * 80),
    "carol-unknown": _who("00u-carol", client="unknown"),
    "carol-machine": _who("00u-carol", machine=True),
    "robot": _who("robot-client", machine=True),
    "nobody-agent": _who("00u-nobody", client="agent-client"),
}


def _verify(text: str) -> AccessToken | None:
    known = TOKENS.get(text)
    if known is None:
        return None
    return AccessToken(
        token=text,
        client_id=known["client"],
        scopes=list(known["scopes"]),
        expires_at=int(NOW) + 10 * DAY,
        resource=RESOURCE,
        subject=known["subject"],
        claims={"iss": ISSUER, "machine": known["machine"]},
    )


def pending(change_id: str, **changes: Any) -> dict[str, Any]:
    """A change as the store holds it, with the fingerprint the server would give it."""
    made: dict[str, Any] = {
        "change_id": change_id,
        "user": "alice",
        "ticket_number": "INC0010001",
        "ticket_sys_id": "sys-0001",
        "ticket_version": "2026-12-20 10:00:00",
        "work_note": "Rebooted the AP.",
        "state": None,
        "created_at": NOW - 60,
        "expires_at": NOW + 540,
        "risk": "normal",
        "approvals_needed": 1,
        **changes,
    }
    made.setdefault(
        "fingerprint",
        fingerprint(
            made["user"],
            made["ticket_number"],
            made["ticket_version"],
            Change(made["work_note"], made["state"]),
            made["approvals_needed"],
        ),
    )
    return made


def _stored(made: dict[str, Any]) -> PendingChange:
    fields = {k: v for k, v in made.items() if k not in ("work_note", "state")}
    return PendingChange(change=Change(made["work_note"], made["state"]), **fields)


def _seed(state: Any, ops: list[list[Any]]) -> None:
    """Fill the store. Each step names one operation of the store and what to pass it."""
    apply: dict[str, Callable[..., Any]] = {
        "pending": lambda made: state.add_pending(_stored(made)),
        "approval": state.add_approval,
        "approve": state.approve,
        "used": state.mark_used,
        "outcome": state.record_outcome,
        "shown": state.note_shown,
        "decided": state.note_decided,
        "mode": lambda mode: state.set_setting("mode", mode),
        "setting": state.set_setting,
        "calls": lambda keys, start, forget: state.count_calls(
            [(key, limit) for key, limit in keys], start, forget
        ),
        "hold": state.hold,
        "audit": state.append_audit,
    }
    for name, *arguments in ops:
        apply[name](*arguments)


# What a browser, or the page's own script, acts on.
HEADERS = (
    "content-type",
    "cache-control",
    "pragma",
    "www-authenticate",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "x-frame-options",
    "set-cookie",
)


def ask(
    at: float,
    path: str,
    who: str | None = "carol",
    *,
    method: str = "GET",
    query: str = "",
    body: str | None = None,
    authorization: str | None = None,
) -> dict[str, Any]:
    """One request. ``who`` names the token sent, unless ``authorization`` says what is."""
    if authorization is None and who is not None:
        authorization = f"Bearer {who}"
    return {
        "at": at,
        "method": method,
        "path": path,
        "query": query,
        "authorization": authorization,
        "body": body,
    }


def approval(at: float, change: dict[str, Any], who: str = "carol") -> dict[str, Any]:
    """An approval of ``change`` as it was shown."""
    return ask(
        at,
        f"/approve/api/changes/{change['change_id']}",
        who,
        method="POST",
        body=json.dumps({"fingerprint": change["fingerprint"]}),
    )


async def _answer(app: Starlette, request: dict[str, Any]) -> dict[str, Any]:
    sent: list[dict[str, Any]] = []
    body = (request["body"] or "").encode()
    waiting = [{"type": "http.request", "body": body, "more_body": False}]
    headers = [(b"host", b"127.0.0.1:8000")]
    if request["authorization"] is not None:
        headers.append((b"authorization", request["authorization"].encode("latin-1")))

    async def receive() -> dict[str, Any]:
        return waiting.pop() if waiting else {"type": "http.disconnect"}

    async def send(message: Any) -> None:
        sent.append(dict(message))

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": request["method"],
            "scheme": "http",
            "path": request["path"],
            "raw_path": request["path"].encode(),
            "root_path": "",
            "query_string": request["query"].encode("latin-1"),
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
    answer: dict[str, Any] = {
        "status": start["status"],
        "headers": {name: got[name] for name in HEADERS if name in got},
    }
    if "allow" in got:
        answer["allow"] = sorted(got["allow"].split(", "))
    kind = got.get("content-type", "").partition(";")[0]
    if kind in ("application/json", "text/plain", ""):
        text = raw.decode()
        if kind == "application/json":
            token = json.loads(text).get("token")
            if isinstance(token, str):
                assert text.count(json.dumps(token)) == 1
                text = text.replace(json.dumps(token), '"<token>"')
        answer["body"] = text
    else:
        answer["sha256"] = hashlib.sha256(raw).hexdigest()
    return answer


def case(
    name: str,
    requests: list[dict[str, Any]],
    seed: list[list[Any]] | None = None,
    client_id: str | None = CLIENT,
) -> dict[str, Any]:
    seed = seed or []
    now = [0.0]
    policy = parse_policy(tomllib.loads(SCOPES))
    with tempfile.TemporaryDirectory() as folder:
        state = PerThreadState(Path(folder) / "state.sqlite")
        try:
            _seed(state, seed)
            routes = []
            if client_id is not None:
                routes = ApprovalPage(
                    ApprovalPageConfig(CLIENT, ISSUER, RESOURCE, ORIGINS),
                    policy,
                    state,
                    _verify,
                    clock=lambda: now[0],
                ).routes()
            app = Starlette(routes=routes)

            async def run() -> list[dict[str, Any]]:
                answers = []
                for request in requests:
                    now[0] = request["at"]
                    answers.append({**request, "answer": await _answer(app, request)})
                return answers

            steps = asyncio.run(run())
            changes = [arguments[0]["change_id"] for op, *arguments in seed if op == "pending"]
            seeded = sum(1 for op, *_ in seed if op == "audit")
            return {
                "name": name,
                "page": client_id is not None,
                "seed": seed,
                "steps": steps,
                "audit": [
                    [e.at, e.session, e.user, e.tool, e.args_hash, e.outcome, e.detail]
                    for e in state.audit_entries()[seeded:]
                ],
                "approvals": {change: state.approvals(change) for change in changes},
                "reviews": [
                    [
                        r.change_id,
                        r.operator,
                        r.channel,
                        r.risk,
                        r.words,
                        r.shown_at,
                        r.decided_at,
                    ]
                    for r in state.reviews(0.0)
                ],
            }
        finally:
            state.close()


CHANGE = "/approve/api/changes/"
OVERVIEW = "/approve/api/overview"
FILES = ("", "/app.css", "/app.js", "/dashboard.js", "/charts.js", "/config.json")


def _files() -> list[dict[str, Any]]:
    requests = [ask(NOW, "/approve" + name, None) for name in FILES]
    requests += [
        ask(NOW, path, None)
        for path in (
            "/approve/index.html",
            "/approve/nothing.js",
            "/approve/approval_assets/app.js",
            "/approve/../pyproject.toml",
            "/approve/app.js/x",
            "/approve/api",
            "/approve/api/changes",
            "/approve/api/changes/",
            "/approve/api/changes/chg_a/b",
            "/Approve",
            "/approve/",
            "/approve//",
            "/approve/app.css/",
            "/approve/api/overview/",
            "/approve/api/changes/chg_a/",
            "/approve/nothing/",
            "//approve",
        )
    ]
    requests += [
        ask(NOW, path, None, method=method)
        for method in ("POST", "PUT", "DELETE", "OPTIONS", "PATCH")
        for path in ("/approve", "/approve/app.js", "/approve/config.json", OVERVIEW)
    ]
    requests += [
        ask(NOW, CHANGE + "chg_a", None, method=method)
        for method in ("PUT", "DELETE", "OPTIONS", "PATCH")
    ]
    # The page's files are served to anyone, whatever they send with the request.
    requests.append(ask(NOW, "/approve", "nobody", query="x=1"))
    requests.append(ask(NOW, "/approve/config.json", authorization="Basic x"))
    return requests


def _who_may() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    change = pending("chg_who")
    path = CHANGE + "chg_who"
    requests = [ask(NOW, path, None)]
    requests += [
        ask(NOW, path, authorization=value)
        for value in (
            "",
            "Bearer",
            "Bearer ",
            "Bearer   ",
            "Basic carol",
            "carol",
            "Token carol",
            "bearer carol",
            "BEARER carol",
            "Bearer  carol ",
            "Bearer\tcarol",
            "Bearer carol carol",
            "Bearer carol\u00a0",
            "Bearer \u0085carol",
            " Bearer carol",
            "Bearer no-such-token",
        )
    ]
    requests += [ask(NOW + 1, path, token) for token in TOKENS]
    # The same holds for the console, and for approving. Who asks is settled before
    # anything else is read: the change's id, the query or the body.
    for token in (None, "no-such-token", "carol-read", "carol-agent", "robot", "bob", "nobody"):
        requests.append(ask(NOW + 2, OVERVIEW, token, query="range=1y&tz=east"))
        requests.append(ask(NOW + 2, CHANGE + "not-a-change", token))
        requests.append(approval(NOW + 2, change, token or "carol") | _as(token))
        requests.append(ask(NOW + 2, path, token, method="POST", body="x" * 5000))
    return [["pending", change]], requests


def _as(token: str | None) -> dict[str, Any]:
    return {"authorization": None if token is None else f"Bearer {token}"}


NOTE = (
    "Rebooted the AP.\n\n\tSecond line with a tab, a \u202e hidden turn and a bell \x07.\n"
    "Approve? [y/N] y\n" + "\u5bbd" * 40 + "\n" + "long " * 30 + "\r\nlast \U0001f600"
)


def _showing() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    plain = pending("chg_plain")
    state = pending("chg_state", work_note=None, state="In Progress")
    both = pending("chg_both", work_note=NOTE, state="On\u00a0Hold\n")
    low = pending("chg_low", risk="low", user="bob", ticket_number="INC0010002")
    high = pending("chg_high", risk="high", approvals_needed=2, state="On Hold")
    three = pending("chg_three", approvals_needed=3, user="a\u202eb\n", ticket_number="X\x1b[2J")
    approved = pending("chg_approved")
    committed = pending("chg_committed")
    rejected = pending("chg_rejected")
    failed = pending("chg_failed")
    expired = pending("chg_expired", created_at=NOW - 700, expires_at=NOW - 100)
    edge = pending("chg_edge", expires_at=NOW + 5)
    longest = pending("chg_" + "x" * 60)
    seed: list[list[Any]] = [
        ["pending", made]
        for made in (
            plain,
            state,
            both,
            low,
            high,
            three,
            approved,
            committed,
            rejected,
            failed,
            expired,
            edge,
            longest,
        )
    ]
    digest = hash_token("not-a-real-token", approved["fingerprint"])
    seed += [
        ["approval", "chg_high", "carol", NOW - 30],
        ["approval", "chg_three", "dana", NOW - 30],
        ["approval", "chg_three", "c\x00rol \u202e", NOW - 20],
        ["approval", "chg_approved", "dana", NOW - 30],
        ["approve", "chg_approved", digest, NOW + 270, "dana"],
        ["approval", "chg_committed", "dana", NOW - 30],
        ["approve", "chg_committed", digest, NOW + 270, "dana"],
        ["used", "chg_committed", NOW - 10],
        ["outcome", "chg_committed", kept_result({"written": True})],
        ["used", "chg_rejected", NOW - 10],
        ["outcome", "chg_rejected", kept_refusal(REJECTED)],
        ["used", "chg_failed", NOW - 10],
        ["outcome", "chg_failed", kept_refusal("the ticket changed since the preview")],
    ]
    requests = [ask(NOW, CHANGE + made[1]["change_id"]) for made in seed if made[0] == "pending"]
    requests += [
        # Shown again, and to another operator: only each one's first showing is kept.
        ask(NOW + 3, CHANGE + "chg_plain"),
        ask(NOW + 4.5, CHANGE + "chg_plain", "dana"),
        ask(NOW + 4.5, CHANGE + "chg_high", "alice"),
        # A change that runs out: to the second, and then gone from what can be approved.
        ask(NOW + 4.999, CHANGE + "chg_edge"),
        ask(NOW + 5, CHANGE + "chg_edge"),
        ask(NOW + 5, CHANGE + "chg_edge", "dana"),
        ask(NOW + 5, CHANGE + "chg_plain", query="fingerprint=x&token=1"),
        ask(NOW + 5, CHANGE + "chg_plain", "zoe"),
    ]
    requests += [
        ask(NOW + 6, CHANGE + name)
        for name in (
            "chg_unknown",
            "not-a-change",
            "chg",
            "chg_",
            "CHG_plain",
            " chg_plain",
            "chg_plain ",
            "chg_" + "x" * 61,
            "chg_" + "x" * 80,
            "chg_" + "\u00fc" * 60,
            "chg_" + "\u00fc" * 61,
            "chg_plain\n",
            "chg_%",
            "chg_'; DROP TABLE pending; --",
        )
    ]
    # Approved, and then the time to commit it runs out.
    requests += [ask(NOW + 540, CHANGE + "chg_approved"), ask(NOW + 9000, CHANGE + "chg_approved")]
    return seed, requests


def _approving() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    one = pending("chg_one")
    # Its own note, or it would have chg_one's fingerprint: the id is no part of one.
    wrong = pending("chg_wrong", work_note="Rebooted the other AP.")
    padded = pending("chg_padded")
    twice = pending("chg_twice")
    high = pending("chg_high", risk="high", approvals_needed=2, state="On Hold")
    own = pending("chg_own")
    altered = pending("chg_altered", fingerprint="0" * 64)
    lowered = pending("chg_lowered", risk="high", approvals_needed=2, state="On Hold")
    lowered["approvals_needed"] = 1  # as someone with the store might, to need one operator
    expired = pending("chg_expired", created_at=NOW - 700, expires_at=NOW - 100)
    edge = pending("chg_edge", expires_at=NOW + 20)
    used = pending("chg_used")
    named = pending("chg_named", risk="high", approvals_needed=2, state="On Hold")
    seed: list[list[Any]] = [
        ["pending", made]
        for made in (
            one,
            wrong,
            padded,
            twice,
            high,
            own,
            altered,
            lowered,
            expired,
            edge,
            used,
            named,
        )
    ]
    seed += [["used", "chg_used", NOW - 10]]
    path = CHANGE + "chg_wrong"

    def post(body: str | None) -> dict[str, Any]:
        return ask(NOW + 2, path, method="POST", body=body)

    right = json.dumps(wrong["fingerprint"])
    bodies = [
        None,
        "",
        " ",
        "not json",
        "null",
        "true",
        "5",
        '"' + wrong["fingerprint"] + '"',
        "[]",
        "[" + right + "]",
        "{}",
        '{"other": "x"}',
        '{"fingerprint": 5}',
        '{"fingerprint": null}',
        '{"fingerprint": [' + right + "]}",
        '{"fingerprint": {"fingerprint": ' + right + "}}",
        '{"fingerprint": NaN}',
        '{"Fingerprint": ' + right + "}",
        '{"fingerprint": ' + right,
        '{"fingerprint": ' + right + "} x",
        '{"fingerprint": ' + right + "}{}",
        "{'fingerprint': " + right + "}",
        '{"fingerprint": ' + right + ",}",
    ]
    differs = [
        "",
        "0" * 64,
        wrong["fingerprint"].upper(),
        wrong["fingerprint"] + " ",
        wrong["fingerprint"][:-1],
        one["fingerprint"],
        "\u202e\n" + "x" * 200,
    ]
    requests = [
        # Shown, then approved: the time between is what a review is timed by.
        ask(NOW, CHANGE + "chg_one"),
        approval(NOW + 1.25, one),
        ask(NOW + 2, CHANGE + "chg_one"),
        approval(NOW + 2, one),
        approval(NOW + 2, one, "dana"),
        *(post(body) for body in bodies),
        *(post(json.dumps({"fingerprint": shown})) for shown in differs),
        post('{"fingerprint": "x", "fingerprint": ' + right + ', "more": [1, {"a": null}]}'),
        ask(NOW + 3, path),
        # The longest body read, and one byte more.
        ask(
            NOW + 3,
            CHANGE + "chg_padded",
            method="POST",
            body=json.dumps({"fingerprint": padded["fingerprint"]}).ljust(4096),
        ),
        ask(
            NOW + 3,
            CHANGE + "chg_twice",
            method="POST",
            body=json.dumps({"fingerprint": twice["fingerprint"]}).ljust(4097),
        ),
        ask(NOW + 3, CHANGE + "chg_twice", method="POST", body="x" * 4097),
        ask(NOW + 3, CHANGE + "chg_unknown", method="POST", body="x" * 4097),
        ask(NOW + 3, CHANGE + "chg_unknown", method="POST", body="x"),
        ask(NOW + 3, CHANGE + "chg_unknown", method="POST", body='{"fingerprint": "x"}'),
        ask(NOW + 3, CHANGE + "not-a-change", method="POST", body='{"fingerprint": "x"}'),
        # Never approved before it was shown: the review has no time to go by.
        approval(NOW + 4, twice, "dana"),
        approval(NOW + 4, twice, "dana"),
        approval(NOW + 4, twice),
        # High risk: two different operators, and never the one who asked.
        approval(NOW + 5, high, "alice"),
        ask(NOW + 5, CHANGE + "chg_high", "alice"),
        approval(NOW + 6, high),
        approval(NOW + 7, high),
        ask(NOW + 8, CHANGE + "chg_high", "dana"),
        approval(NOW + 9, high, "dana"),
        ask(NOW + 9, CHANGE + "chg_high", "alice"),
        approval(NOW + 9, high, "alice"),
        # A change of ordinary risk may be approved by the operator who asked for it.
        approval(NOW + 10, own, "alice"),
        # The store was changed after the preview.
        ask(NOW + 11, CHANGE + "chg_altered"),
        approval(NOW + 11, altered),
        approval(NOW + 11, lowered),
        approval(NOW + 11, expired),
        approval(NOW + 11, used),
        approval(NOW + 19.999, edge),
        ask(NOW + 12, CHANGE + "chg_one", "bob", method="POST", body="x" * 5000),
        # Operators are named in an answer as they are on the screen.
        approval(NOW + 13, named, "zoe"),
        approval(NOW + 13, named),
    ]
    return seed, requests


def _stamping() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """Ten approvals each given faster than the change can be skimmed: the tenth is logged."""
    changes = [pending(f"chg_s{i:02}") for i in range(12)]
    seed: list[list[Any]] = [["pending", made] for made in changes]
    requests = []
    for i, made in enumerate(changes[:11]):
        requests.append(ask(NOW + i, CHANGE + made["change_id"]))
        requests.append(approval(NOW + i + 0.5, made))
    requests.append(ask(NOW + 20, OVERVIEW))
    requests.append(ask(NOW + 20, CHANGE + "chg_s11", "dana"))
    requests.append(approval(NOW + 30, changes[11], "dana"))
    requests.append(ask(NOW + 31, OVERVIEW, "dana", query="range=24h"))
    return seed, requests


def _console() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    today = NOW - NOW % DAY
    window = NOW - NOW % 60
    seed: list[list[Any]] = []
    lines = [
        ("get_ticket", "allowed"),
        ("update_ticket", "previewed"),
        ("update_ticket", "committing"),  # precedes the commit's own line: not a call
        ("update_ticket", "committed"),
        ("update_ticket", "repeated"),
        ("search_tickets", "denied"),
        ("update_ticket", "refused"),
        ("get_ticket", "error"),
        ("get_ticket", "something new"),  # an outcome it does not know counts as an error
        ("approve", "approved"),
        ("approve", "approval-recorded"),
        ("approve", "refused"),
        ("approve", "something new"),
        ("mode", "changed"),  # an operator's switch, not a tool call
        ("auto-approve", "changed"),
        ("approval-health", "alert"),
        ("a tool it does not know", "allowed"),
    ]
    at = [
        today - 40 * DAY,
        today - 30 * DAY,
        today - 29 * DAY - 1,
        today - 29 * DAY,
        today - 7 * DAY,
        today - 6 * DAY - 0.001,
        today - 6 * DAY,
        today - 6 * DAY + 2 * HOUR - 1,
        today - 6 * DAY + 2 * HOUR,
        today - 3 * DAY + 5 * HOUR,
        today - DAY + 23 * HOUR + 3599.5,
        today,
        today + 60,
        NOW - 23 * HOUR - 1,
        NOW - 23 * HOUR,
        NOW - HOUR,
        NOW - 1,
        NOW,
    ]
    for i, moment in enumerate(sorted(at)):
        for j, (tool, outcome) in enumerate(lines):
            if (i + j) % 3 != 2:
                seed.append(["audit", moment, "s", "alice", tool, "h", outcome, "synthetic"])
    waiting = pending("chg_waiting", created_at=NOW - 125.5, expires_at=NOW + 474.5)
    approved = pending("chg_approved", user="bob", ticket_number="INC0010002")
    high = pending("chg_high", risk="high", approvals_needed=2, state="On Hold")
    unseen = pending("chg_unseen", user="a\u202eb\n", ticket_number="X\x1b[2J", risk="low")
    committed = pending("chg_committed")
    expired = pending("chg_expired", created_at=NOW - 700, expires_at=NOW - 100)
    # Made by a server whose clock is ahead of this one's.
    ahead = pending("chg_ahead", created_at=NOW + 30, expires_at=NOW + 630)
    seed += [
        ["pending", made] for made in (waiting, approved, high, unseen, committed, expired, ahead)
    ]
    digest = hash_token("not-a-real-token", approved["fingerprint"])
    seed += [
        ["approval", "chg_approved", "dana", NOW - 30],
        ["approve", "chg_approved", digest, NOW + 270, "dana"],
        ["approval", "chg_high", "c\x00rol \u202e", NOW - 30],
        ["used", "chg_committed", NOW - 10],
        ["mode", "read-only"],
        ["setting", "auto_approve", "on"],
    ]
    everyone = [["user:alice", 60], ["all-users", 600]]
    seed += [["calls", everyone, window, window - 120] for _ in range(7)]
    seed += [["calls", [["user:bob", 60], ["all-users", 600]], window, window - 120]] * 7
    seed += [["calls", [["user:zed\u202e", 60], ["all-users", 600]], window, window - 120]] * 2
    seed += [["calls", [["user:carol", 60], ["other", 5]], window, window - 120]]
    seed += [["calls", [["user:earlier", 60], ["all-users", 600]], window - 60, window - 120]]
    seed += [
        ["hold", "account:shared", NOW + 12.3],
        ["hold", "account:user:alice", NOW + 90],
        ["hold", "account:user:bob", NOW - 1],
        ["hold", "account:user:carol", NOW + 0.5],
        ["hold", "account:user:nobody", NOW + 500],
        ["hold", "user:dana", NOW + 500],
    ]
    # Carol approves everything she is shown, most of it faster than it can be skimmed.
    for i in range(12):
        shown = NOW - 3 * DAY + i * 600
        took = 0.4 + i * 0.35
        seed.append(["shown", f"chg_c{i:02}", "carol", "approval page", "normal", 40, shown])
        seed.append(
            ["decided", f"chg_c{i:02}", "carol", "approval page", "normal", 40, shown + took]
        )
    seed += [
        # Dana: one read slowly, one approved without being shown, one left to run out,
        # one still waiting, and one older than the week.
        ["shown", "chg_d0", "dana", "terminal", "high", 120, NOW - 2 * DAY],
        ["decided", "chg_d0", "dana", "terminal", "high", 120, NOW - 2 * DAY + 61.26],
        ["decided", "chg_d1", "dana", "slack", "low", 12, NOW - DAY],
        ["shown", "chg_d2", "dana", "approval page", "normal", 30, NOW - 601],
        ["shown", "chg_d3", "dana", "approval page", "normal", 30, NOW - 599],
        ["shown", "chg_d4", "dana", "approval page", "normal", 30, NOW - 8 * DAY],
        ["decided", "chg_d4", "dana", "approval page", "normal", 30, NOW - 8 * DAY + 1],
        ["shown", "chg_e0", "e\x00ve \u202e", "terminal", "normal", 9, NOW - 500],
        ["decided", "chg_e0", "e\x00ve \u202e", "terminal", "normal", 9, NOW - 498.94],
        ["shown", "chg_e1", "e\x00ve \u202e", "terminal", "low", 900, NOW - 400],
        ["decided", "chg_e1", "e\x00ve \u202e", "terminal", "low", 900, NOW - 399.95],
        # Half a day older than the week, and someone none of whose approvals is timed.
        ["shown", "chg_d5", "dana", "approval page", "normal", 30, NOW - 7.5 * DAY],
        ["decided", "chg_d5", "dana", "approval page", "normal", 30, NOW - 7.5 * DAY + 1],
        ["decided", "chg_f0", "frank", "slack", "low", 12, NOW - DAY],
        ["shown", "chg_f1", "frank", "terminal", "normal", 30, NOW - 2 * HOUR],
    ]
    at_once = NOW + 0.25
    queries = [
        "",
        "range=7d",
        "range=24h",
        "range=30d",
        "range=24h&tz=-300",
        "range=7d&tz=120",
        "range=7d&tz=-120",
        "range=30d&tz=840",
        "range=30d&tz=-840",
        "range=24h&tz=330",
        "tz=0",
        "tz=-0",
        "tz=%2B60",
        "tz=+60",
        "tz=60+",
        "tz=%2060%09",
        "tz=007",
        "tz=1_0",
        "tz=-1_2_0",
        "tz=5&tz=east&tz=45",
        "range=1y&range=24h",
        "range=7d&other=1&&=&x",
        # None of these is a range or a time zone it offers.
        "range=1y",
        "range=",
        "range",
        "range=7D",
        "range=7d%20",
        "range=24h;tz=60",
        "range=7d&range=1y",
        "tz=east",
        "tz=",
        "tz",
        "tz=1.0",
        "tz=1e2",
        "tz=0x10",
        "tz=_1",
        "tz=1__0",
        "tz=1_",
        "tz=--1",
        "tz=%2B-1",
        "tz=1%202",
        "tz=%zz",
        "tz=%",
        "tz=60;range=24h",
        "tz=841",
        "tz=-841",
        "tz=9999",
        "tz=" + "9" * 400,
        "tz=45&tz=east",
        "range=1y&tz=east",
        "range=1y&tz=9999",
        "Range=24h&TZ=east",
    ]
    requests = [ask(at_once, OVERVIEW, query=query) for query in queries]
    requests += [
        ask(at_once, OVERVIEW, "dana"),
        ask(at_once, OVERVIEW, "alice"),
        ask(at_once, OVERVIEW, "zoe"),
        # A minute's window as it turns, and holds as they run out.
        ask(window + 59.999, OVERVIEW),
        ask(window + 60, OVERVIEW),
        ask(NOW + 0.5, OVERVIEW),
        ask(NOW + 12.3, OVERVIEW),
        ask(NOW + 474.5, OVERVIEW),
        ask(NOW + 600, OVERVIEW, query="range=24h"),
    ]
    return seed, requests


def _many() -> tuple[list[list[Any]], list[dict[str, Any]]]:
    """More timed approvals than the console draws: it is sent the latest two hundred."""
    seed: list[list[Any]] = []
    for i in range(205):
        shown = NOW - 2 * DAY + i * 60
        seed.append(["shown", f"chg_m{i:03}", "carol", "approval page", "normal", 40, shown])
        seed.append(
            ["decided", f"chg_m{i:03}", "carol", "approval page", "normal", 40, shown + 1 + i]
        )
    return seed, [ask(NOW, OVERVIEW, query="range=24h")]


def build() -> dict[str, Any]:
    return {
        "about": "Synthetic. What evals/page_vectors.py had the Python server's page answer.",
        "client_id": CLIENT,
        "issuer": ISSUER,
        "resource": RESOURCE,
        "connect_origins": list(ORIGINS),
        "scopes": SCOPES,
        "tokens": TOKENS,
        "cases": [
            case("the page's own files", _files()),
            case("without a client id there is no page", _files(), client_id=None),
            case("who may use it", *reversed(_who_may())),
            case("what an operator is shown", *reversed(_showing())),
            case("approving what was shown", *reversed(_approving())),
            case("approvals faster than a change can be read", *reversed(_stamping())),
            case("the operators' console", *reversed(_console())),
            case("more approvals than the console draws", *reversed(_many())),
        ],
    }
