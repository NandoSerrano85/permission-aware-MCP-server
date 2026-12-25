"""What the Python server's ServiceNow adapter sends and reads, for a port to match.

Each case is one call to the adapter against a stand-in instance: the answers the
instance gives, the requests the adapter then sent, and what the call returned. A port
passes when it sends the same requests and returns the same from the same answers.

Everything here is synthetic: the instance, the accounts and the tokens do not exist.
"""

from __future__ import annotations

import base64
import dataclasses
import json
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from ticketmcp.adapters.http import retry_after
from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.adapters.servicenow_auth import PerUserServiceNow
from ticketmcp.domain.models import Change, Ticket
from ticketmcp.ports import BackendError, RateLimitedError

URL = "https://dev00000.service-now.com"
ACCOUNT = {"user": "svc_user", "password": "not-a-real-password"}
CLIENT = {"id": "client-0001", "secret": "not-a-real-secret", "key_id": "key-1"}
PEOPLE = {"alice": "alice.smith@example.com", "bob": "bob.jones@example.com"}
NOW = 1_800_000_000.0

ROW = {
    "number": "INC0010001",
    "sys_id": "abc123",
    "short_description": "Wi-Fi down",
    "description": "No internet",
    "state": "New",
    "assignment_group": {"display_value": "Service Desk", "link": "https://example.invalid/g"},
    "priority": "3 - Moderate",
    "sys_mod_count": "4",
}
TICKET = {
    "number": "INC0010001",
    "sys_id": "abc123",
    "short_description": "s",
    "description": "d",
    "state": "New",
    "assignment_group": "Service Desk",
    "priority": "3",
    "version": "4",
}
# Fields as an instance may send them: a reference with and without a display value,
# nothing, a number and a truth value.
ODD_ROW = {
    "number": "INC0010002",
    "sys_id": {"display_value": "def456", "value": "def456"},
    "short_description": None,
    "state": {"display_value": "", "link": "x"},
    "assignment_group": {"link": "https://example.invalid/g"},
    "priority": {"display_value": None},
    "sys_mod_count": 12,
    "description": True,
}
NOTE = 'Rebooted the AP.\nSaid "ok" <b>&amp;</b> café \u2028 \U0001f600'
JOURNAL = (
    "2026-12-21 10:01:00 - Alice Smith (Work notes)\nRebooted the AP.\n\n[ticket-mcp] "
    "Requested by alice through an AI agent; approved by bob. Change chg_Ab-9_x.\n\n"
)
TOKEN = {"token_type": "Bearer", "expires_in": 1800}


def _answer(status: int = 200, body: Any = None, **headers: str) -> dict[str, Any]:
    text = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
    return {"status": status, "headers": headers, "body": "" if body is None else text}


def _rows(*rows: Any) -> dict[str, Any]:
    return _answer(200, {"result": list(rows)})


def _token(number: int, **changes: Any) -> dict[str, Any]:
    return _answer(200, {"access_token": f"tok-{number}", **TOKEN, **changes})


def _search(text: str, limit: int, groups: list[str], offset: int = 0) -> dict[str, Any]:
    return {
        "operation": "search_tickets",
        "arguments": {"text": text, "limit": limit, "groups": groups, "offset": offset},
    }


def _get(number: str = "INC0010001") -> dict[str, Any]:
    return {"operation": "get_ticket", "arguments": {"number": number}}


def _update(work_note: str | None, state: str | None) -> dict[str, Any]:
    return {
        "operation": "update_ticket",
        "arguments": {"ticket": TICKET, "work_note": work_note, "state": state},
    }


def _read_back(marker: str) -> dict[str, Any]:
    return {"operation": "read_back", "arguments": {"ticket": TICKET, "marker": marker}}


def _knowledge(text: str, limit: int) -> dict[str, Any]:
    return {"operation": "search_knowledge", "arguments": {"text": text, "limit": limit}}


ARTICLE = {"number": "KB0001001", "short_description": "Reconnect Wi-Fi", "text": "Forget it."}

# name, who calls ("shared" or a user), the call, the table's answers in turn, and the
# token endpoint's. The last answer of each repeats.
CASES: list[tuple[str, str, dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]] = [
    (
        "search in two groups",
        "shared",
        _search("wi-fi", 5, ["Network", "Service Desk"]),
        [_rows(ROW)],
        [],
    ),
    ("a later page", "shared", _search("wi-fi", 11, ["Service Desk"], 40), [_rows(ROW, ROW)], []),
    ("search with no groups", "shared", _search("wi-fi", 5, []), [_rows(ROW)], []),
    (
        "a group with other letters",
        "shared",
        _search("caf\u00e9", 5, ["R\u00e9seau & Co +1"]),
        [_rows()],
        [],
    ),
    ("get a ticket", "shared", _get(), [_rows(ROW)], []),
    ("get one that is not there", "shared", _get("INC0099999"), [_rows()], []),
    ("fields of other kinds", "shared", _get("INC0010002"), [_rows(ODD_ROW)], []),
    ("knowledge", "shared", _knowledge("wi-fi", 3), [_rows(ARTICLE)], []),
    ("no knowledge", "shared", _knowledge("zzz", 1), [_rows()], []),
    (
        "write a note and a state",
        "shared",
        _update(NOTE, "In Progress"),
        [_answer(200, {"result": {**ROW, "state": "In Progress", "sys_mod_count": "5"}})],
        [],
    ),
    (
        "write a note only",
        "shared",
        _update("only a note", None),
        [_answer(200, {"result": ROW})],
        [],
    ),
    (
        "write a state only",
        "shared",
        _update(None, "Resolved"),
        [_answer(200, {"result": ROW})],
        [],
    ),
    (
        "read back and find the note",
        "shared",
        _read_back("chg_Ab-9_x"),
        [_rows({**ROW, "work_notes": JOURNAL})],
        [],
    ),
    (
        "read back and find no note",
        "shared",
        _read_back("chg_other"),
        [_rows({**ROW, "work_notes": JOURNAL})],
        [],
    ),
    ("read back with no journal", "shared", _read_back("chg_Ab-9_x"), [_rows(ROW)], []),
    ("read back a ticket that is gone", "shared", _read_back("chg_Ab-9_x"), [_rows()], []),
    (
        "credentials refused",
        "shared",
        _get(),
        [_answer(401, {"error": {"message": "User Not Authenticated"}})],
        [],
    ),
    ("role refused", "shared", _get(), [_answer(403)], []),
    ("no such table", "shared", _get(), [_answer(404, {"error": {"message": "x"}})], []),
    ("instance error", "shared", _update("n", None), [_answer(500, "<html>error</html>")], []),
    ("a login page", "shared", _get(), [_answer(200, "<html>login</html>")], []),
    ("no result", "shared", _get(), [_answer(200, {"error": "x"})], []),
    ("a list for an answer", "shared", _get(), [_answer(200, ["result"])], []),
    ("no body", "shared", _get(), [_answer(204)], []),
    (
        "a redirect",
        "shared",
        _get(),
        [_answer(302, None, Location="https://evil.example.test/")],
        [],
    ),
    (
        "too fast, wait 42",
        "shared",
        _get(),
        [_answer(429, {"error": "x"}, **{"Retry-After": "42"})],
        [],
    ),
    (
        "too fast, spaces",
        "shared",
        _search("x", 1, ["A"]),
        [_answer(429, None, **{"Retry-After": " 7 "})],
        [],
    ),
    (
        "too fast, a fraction",
        "shared",
        _knowledge("x", 1),
        [_answer(429, None, **{"Retry-After": "1.5"})],
        [],
    ),
    (
        "too fast, a negative",
        "shared",
        _update("n", None),
        [_answer(429, None, **{"Retry-After": "-5"})],
        [],
    ),
    ("too fast, no time", "shared", _read_back("m"), [_answer(429)], []),
    ("too fast, a word", "shared", _get(), [_answer(429, None, **{"Retry-After": "soon"})], []),
    (
        "too fast, not a number",
        "shared",
        _get(),
        [_answer(429, None, **{"Retry-After": "nan"})],
        [],
    ),
    (
        "too fast, an underscore",
        "shared",
        _get(),
        [_answer(429, None, **{"Retry-After": "2_0"})],
        [],
    ),
    ("too fast, an exponent", "shared", _get(), [_answer(429, None, **{"Retry-After": "1e2"})], []),
    (
        "too fast, a hex number",
        "shared",
        _get(),
        [_answer(429, None, **{"Retry-After": "0x1p4"})],
        [],
    ),
    ("as alice", "alice", _get(), [_rows(ROW)], [_token(1)]),
    (
        "as bob, writing",
        "bob",
        _update("n", "Resolved"),
        [_answer(200, {"result": ROW})],
        [_token(1)],
    ),
    (
        "a refused token is exchanged once",
        "alice",
        _get(),
        [_answer(401), _rows(ROW)],
        [_token(1), _token(2)],
    ),
    (
        "refused twice is refused",
        "alice",
        _get(),
        [_answer(401)],
        [_token(1), _token(2), _token(3)],
    ),
    (
        "no token for this user",
        "alice",
        _get(),
        [_rows(ROW)],
        [_answer(401, {"error": "echo not-a-real-secret"})],
    ),
    ("a token endpoint in trouble", "alice", _get(), [_rows(ROW)], [_answer(503, "<html></html>")]),
    (
        "a login page for a token",
        "alice",
        _get(),
        [_rows(ROW)],
        [_answer(200, "<html>login</html>")],
    ),
    (
        "no token in the reply",
        "alice",
        _get(),
        [_rows(ROW)],
        [_answer(200, {"token_type": "Bearer"})],
    ),
    ("an empty token", "alice", _get(), [_rows(ROW)], [_token(1, access_token="")]),
    ("a token that is a number", "alice", _get(), [_rows(ROW)], [_token(1, access_token=7)]),
    ("a token that lasts no time", "alice", _get(), [_rows(ROW)], [_token(1, expires_in=0)]),
    ("a lifetime written as text", "alice", _get(), [_rows(ROW)], [_token(1, expires_in="1800")]),
    ("a lifetime that is a word", "alice", _get(), [_rows(ROW)], [_token(1, expires_in="soon")]),
    ("a list for a token", "alice", _get(), [_rows(ROW)], [_answer(200, ["not", "an", "object"])]),
    ("a user with no account", "carol", _search("wifi", 5, ["Service Desk"]), [_rows(ROW)], []),
    ("a user with no account, writing", "carol", _update("x", None), [_rows(ROW)], []),
]


# What a Retry-After header may hold, read at NOW. A date with no zone is left out: the
# Python server reads one in the machine's own zone.
WAITS = (
    "42", " 7 ", "1.5", "-5", "0", "+3", "1e2", ".5", "5.", "2_0", "2__0", "_2", "2_", "0x10",
    "1,5", "soon", "nan", "NaN", "-nan", "", "  ", "1 2", "12s",
    "\uff11\uff12", "\u0664\u0662.\u0665", "\U0001d7dc\U0001d7da", "\u00b2", "\u2167",
    "Fri, 15 Jan 2027 08:01:00 GMT",
    "Fri, 15 Jan 2027 08:01:00 +0000",
    "Fri, 15 Jan 2027 10:01:00 +0200",
    "Fri, 15 Jan 2027 08:00:00 GMT",
    "Fri, 15 Jan 2027 07:00:00 GMT",
    "15 Jan 2027 08:00:30 GMT",
    "Friday, 15-Jan-27 08:02:00 GMT",
    "2027-01-15T08:01:00Z",
    "Fri, 32 Jan 2027 08:01:00 GMT",
)  # fmt: skip


def _waits() -> list[dict[str, Any]]:
    return [{"header": value, "seconds": retry_after(value, NOW)} for value in WAITS]


def _authorization(request: httpx.Request) -> str | None:
    header: str | None = request.headers.get("Authorization")
    if header is not None and header.startswith("Basic "):
        return "Basic " + base64.b64decode(header.removeprefix("Basic ")).decode()
    return header


def _sent(request: httpx.Request, key: Any) -> dict[str, Any]:
    """A request as far as a port must send the same."""
    content = request.content.decode()
    sent: dict[str, Any] = {
        "method": request.method,
        "path": request.url.path,
        "query": dict(request.url.params),
        "accept": request.headers.get("Accept"),
        "content_type": request.headers.get("Content-Type"),
        "authorization": _authorization(request),
        "body": content,
    }
    if request.url.path == "/oauth_token.do":
        form = {name: values[0] for name, values in parse_qs(content).items()}
        assertion = form.pop("assertion")
        claims = jwt.decode(
            assertion,
            key.public_key(),
            algorithms=["RS256"],
            audience=CLIENT["id"],
            options={"verify_exp": False, "verify_iat": False},
        )
        # Its id is random, and must only be there.
        claims["jti"] = bool(claims.get("jti"))
        sent["body"] = ""
        sent["form"] = form
        sent["assertion"] = {"header": jwt.get_unverified_header(assertion), "claims": claims}
    return sent


def _shown(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    if isinstance(value, list):
        return [_shown(item) for item in value]
    return value


def _run(
    who: str,
    call: dict[str, Any],
    answers: list[dict[str, Any]],
    tokens: list[dict[str, Any]],
    key: Any,
) -> dict[str, Any]:
    requests: list[dict[str, Any]] = []
    served = {"table": 0, "token": 0}

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(_sent(request, key))
        kind, queue = (
            ("token", tokens) if request.url.path == "/oauth_token.do" else ("table", answers)
        )
        answer = queue[min(served[kind], len(queue) - 1)]
        served[kind] += 1
        return httpx.Response(answer["status"], headers=answer["headers"], text=answer["body"])

    transport = httpx.MockTransport(handle)
    if who == "shared":
        backend: Any = ServiceNowBackend(
            URL, ACCOUNT["user"], ACCOUNT["password"], transport=transport
        )
    else:
        backend = PerUserServiceNow(
            URL, CLIENT["id"], CLIENT["secret"], key, CLIENT["key_id"], PEOPLE,
            transport=transport, clock=lambda: NOW,
        ).for_user(who)  # fmt: skip
    arguments = dict(call["arguments"])
    if "ticket" in arguments:
        arguments["ticket"] = Ticket(**arguments["ticket"])
    if call["operation"] == "update_ticket":
        arguments = {
            "ticket": arguments["ticket"],
            "change": Change(work_note=arguments["work_note"], state=arguments["state"]),
        }
    outcome: dict[str, Any] = {}
    try:
        outcome["result"] = _shown(getattr(backend, call["operation"])(**arguments))
    except RateLimitedError as exc:
        outcome["error"] = str(exc)
        outcome["retry_after"] = exc.retry_after
    except BackendError as exc:
        outcome["error"] = str(exc)
    return {"requests": requests, **outcome}


def build() -> dict[str, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return {
        "instance": URL,
        "account": ACCOUNT,
        "client": CLIENT,
        "people": PEOPLE,
        "now": NOW,
        "retry_after": _waits(),
        "cases": [
            {
                "name": name,
                "as": who,
                **call,
                "answers": answers,
                "tokens": tokens,
                **_run(who, call, answers, tokens, key),
            }
            for name, who, call, answers, tokens in CASES
        ],
    }
