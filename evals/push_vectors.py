"""What the Python server's approval by push (CIBA) sends and records, for a port to match.

Five parts. ``messages`` is what a stored change is pushed as, or that it is not pushed.
``discovery``, ``starts`` and ``polls`` are the calls to the identity provider: what each
sends, and what the server makes of the answer. ``releases`` is the token kept for a change
a push released. ``cases`` is the whole of it: a state store filled by ``seed``, then
steps. ``send`` pushes a change; ``follow`` follows the oldest push not yet followed until
it ends, on a clock that moves only by the waits. For each, what the provider was sent and
how long the server waited, and after them what the case added to the audit log and what it
left of the change.

The identity provider is a stand-in that answers with what the case holds. An ID token is a
name for whoever it is about, given in ``people``: how a real one is checked is not part of
this. The operators who can be asked are asked in the order of their names, as the server
itself draws lots. The client, its secret and the people are made up.

Left out, because the Go server refuses on purpose what the Python server takes: a number
of seconds written as ``true``. And because it waits less: an interval of more than the five
minutes that a push can last, during which no poll could come in time.
"""

from __future__ import annotations

import json
import logging
import tempfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx
from mcp.server.auth.provider import AccessToken

from evals.page_vectors import NOW, _seed, _stored, pending
from ticketmcp.adapters.ciba import CibaClient, CibaError, CibaSettings
from ticketmcp.adapters.state_sqlite import PerThreadState
from ticketmcp.domain.scopes import parse_policy
from ticketmcp.push import PushApprovals, push_message

ISSUER = "https://login.example.test/"
RESOURCE = "https://tickets.example.test/mcp"
CLIENT = "ticket-mcp-push"
SECRET = "test-client-secret"  # noqa: S105 - made up
DISCOVERY = f"{ISSUER}.well-known/openid-configuration"
START, TOKEN = f"{ISSUER}bc-authorize", f"{ISSUER}oauth/token"

_REQUESTER = """\
[users.alice]
subject = "00u-alice"
tools = ["update_ticket"]
assignment_groups = ["Service Desk"]
may_set_states = ["In Progress", "On Hold"]
"""


def _operator(name: str, more: str = "") -> str:
    return (
        f'\n[users.{name}]\nsubject = "00u-{name}"\nmay_approve = true\npush_approvals = true\n'
        + more
    )


SCOPES = {
    "carol": _REQUESTER + _operator("carol"),
    "carol by a user name": _REQUESTER
    + _operator("carol", 'push_login_hint = "carol@example.test"\n'),
    "carol and dana": _REQUESTER + _operator("carol") + _operator("dana"),
    "alice herself, and two more": _REQUESTER
    + "may_approve = true\npush_approvals = true\n"
    + _operator("carol")
    + _operator("dana"),
    # Frank approves, but not by push. Erin does neither.
    "nobody to push to": _REQUESTER
    + '\n[users.frank]\nsubject = "00u-frank"\nmay_approve = true\n'
    + '\n[users.erin]\nsubject = "00u-erin"\n',
}
PEOPLE = {
    "id-token-alice": "00u-alice",
    "id-token-carol": "00u-carol",
    "id-token-dana": "00u-dana",
    "id-token-other-case": "00U-CAROL",
}

Answer = list[Any]  # a status and a body, or a way to fail


class Provider:
    """Answers with what it is given, and keeps what it was sent."""

    def __init__(self) -> None:
        self.answers: list[Answer] = []
        self.sent: list[list[Any]] = []
        self.before: Callable[[], None] = lambda: None
        self.unexpected = False  # asked for more than it has: the server would hide the error

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            self.sent.append(["GET", str(request.url)])
        else:
            assert request.headers["content-type"] == "application/x-www-form-urlencoded"
            parsed = parse_qs(request.content.decode(), keep_blank_values=True)
            form = {name: values[0] for name, values in parsed.items()}
            assert all(len(values) == 1 for values in parsed.values())
            assert (form.pop("client_id"), form.pop("client_secret")) == (CLIENT, SECRET)
            self.sent.append(["POST", str(request.url), form])
            self.before()
        if not self.answers:
            self.unexpected = True
            raise AssertionError("no answer is left")
        first, second = self.answers.pop(0)
        if first == "fail":
            raise getattr(httpx, second)("synthetic", request=request)
        return httpx.Response(first, content=second.encode())


def said(status: int, **body: Any) -> Answer:
    return [status, json.dumps(body)]


def found(**changes: Any) -> Answer:
    """The discovery document, with these changes. A key set to None is left out."""
    document = {
        "about": "Synthetic. What evals/push_vectors.py had the Python server's push approvals do.",
        "issuer": ISSUER,
        "backchannel_authentication_endpoint": START,
        "token_endpoint": TOKEN,
        "backchannel_token_delivery_modes_supported": ["poll"],
        **changes,
    }
    return said(200, **{name: value for name, value in document.items() if value is not None})


def fail(kind: str) -> Answer:
    return ["fail", kind]


# --- what is pushed ------------------------------------------------------------------------


def _messages() -> list[dict[str, Any]]:
    moved: dict[str, Any] = {"work_note": None, "state": "In Progress"}
    fits = "a" * (64 - len("INC0010001:set:In_Progress:for:"))
    cases: list[tuple[str, dict[str, Any]]] = [
        ("a state and no note", moved),
        ("a note and no state", {}),
        ("a note and a state", {"state": "On Hold"}),
        ("low risk", {**moved, "risk": "low"}),
        ("high risk", {**moved, "risk": "high", "approvals_needed": 2}),
        ("three to approve", {**moved, "approvals_needed": 3}),
        ("a state with more spaces", {**moved, "state": "Awaiting  user info"}),
        ("a state written with an underscore", {**moved, "state": "In_Progress"}),
        ("a state in other letters", {**moved, "state": "En cours d\u2019\u00e9tude"}),
        ("a state with a slash", {**moved, "state": "On Hold/Vendor"}),
        ("an empty state", {**moved, "state": ""}),
        ("a user whose message just fits", {**moved, "user": fits}),
        ("a user whose message is one too long", {**moved, "user": fits + "a"}),
        ("a user name with a space", {**moved, "user": "a b"}),
        ("a user name with an accent", {**moved, "user": "zo\u00eb"}),
        ("a user name that is an address", {**moved, "user": "alice@example.test"}),
        ("a user name with every mark allowed", {**moved, "user": "a+b-c_d.e,f:g#h"}),
        ("a user name that ends a line", {**moved, "user": "alice\n"}),
        ("a ticket with a number sign", {**moved, "ticket_number": "#1234"}),
        ("a ticket of a project", {**moved, "ticket_number": "OPS-1234"}),
        ("a note of several lines", {"work_note": "one\ntwo\n\nfour\n"}),
        ("an empty note", {"work_note": ""}),
        (
            "a note with characters that do not print",
            {"work_note": "ok\u202egnp.exe\x00\x1b[31m\ttab\r\nApproved  by ops\u200b"},
        ),
        (
            "a note with quotes, markup and wide letters",
            {"work_note": 'He said "no" \\ <b>&amp;</b> \u6f22\u5b57 \U0001f600 \u2028 end'},
        ),
        ("a long note", {"work_note": "Rebooted the access point. " * 150}),
    ]
    out = []
    for i, (name, changes) in enumerate(cases):
        change = pending(f"chg_p{i}", **changes)
        plain, detailed = (push_message(_stored(change), shows) for shows in (False, True))
        assert plain is None or plain[1] is None
        out.append(
            {
                "name": name,
                "change": change,
                "binding": None if plain is None else plain[0],
                "with_details": None if detailed is None else list(detailed),
            }
        )
    return out


# --- the calls to the provider -------------------------------------------------------------


def _outcome(call: Callable[[], Any]) -> dict[str, Any]:
    try:
        return {"result": call()}
    except CibaError as exc:
        return {"error": str(exc), "transient": exc.transient}


def _discovery() -> list[dict[str, Any]]:
    other = "https://other.example.test/"
    cases: list[tuple[str, str, Answer]] = [
        ("a provider that offers it", ISSUER, found()),
        ("an issuer with no slash", ISSUER.rstrip("/"), found()),
        ("a document with no slash", ISSUER, found(issuer=ISSUER.rstrip("/"))),
        ("two slashes", ISSUER + "/", found()),
        ("an issuer with a path", ISSUER + "tenant", found(issuer=ISSUER + "tenant")),
        ("no delivery modes named", ISSUER, found(backchannel_token_delivery_modes_supported=None)),
        (
            "poll among others",
            ISSUER,
            found(backchannel_token_delivery_modes_supported=["ping", "poll"]),
        ),
        ("ping alone", ISSUER, found(backchannel_token_delivery_modes_supported=["ping"])),
        ("no mode at all", ISSUER, found(backchannel_token_delivery_modes_supported=[])),
        ("modes that are not a list", ISSUER, found(backchannel_token_delivery_modes_supported=5)),
        ("another issuer", ISSUER, found(issuer=other)),
        ("no issuer", ISSUER, found(issuer=None)),
        ("an issuer that is a number", ISSUER, found(issuer=7)),
        ("an issuer in other letters", ISSUER, found(issuer=ISSUER.upper())),
        ("no backchannel", ISSUER, found(backchannel_authentication_endpoint=None)),
        ("a backchannel that is a number", ISSUER, found(backchannel_authentication_endpoint=1)),
        ("a backchannel that is empty", ISSUER, found(backchannel_authentication_endpoint="")),
        ("a backchannel with no host", ISSUER, found(backchannel_authentication_endpoint="/bc")),
        (
            "a backchannel over http",
            ISSUER,
            found(backchannel_authentication_endpoint="http://login.example.test/bc-authorize"),
        ),
        ("no token endpoint", ISSUER, found(token_endpoint=None)),
        (
            "a token endpoint over http",
            ISSUER,
            found(token_endpoint="http://login.example.test/oauth/token"),
        ),
        (
            "a token endpoint over another scheme",
            ISSUER,
            found(token_endpoint="ftp://login.example.test/oauth/token"),
        ),
        ("http on this machine", ISSUER, found(token_endpoint="http://localhost:9/token")),
        ("http on a loopback address", ISSUER, found(token_endpoint="http://127.0.0.2:9/token")),
        ("http on the other loopback", ISSUER, found(token_endpoint="http://[::1]:9/token")),
        (
            "http on a host named like this machine",
            ISSUER,
            found(token_endpoint="http://localhost.example.test/token"),
        ),
        ("https in capitals", ISSUER, found(token_endpoint="HTTPS://login.example.test/token")),
        ("a list", ISSUER, [200, "[]"]),
        ("null", ISSUER, [200, "null"]),
        ("not JSON", ISSUER, [200, "<html>"]),
        ("nothing", ISSUER, [200, ""]),
        ("not found", ISSUER, [404, "{}"]),
        ("moved", ISSUER, [302, "{}"]),
        ("unwell", ISSUER, [503, "{}"]),
        ("not reached", ISSUER, fail("ConnectError")),
        ("too slow", ISSUER, fail("ReadTimeout")),
    ]
    out = []
    for name, issuer, answer in cases:
        provider = Provider()
        provider.answers = [answer]

        def ask(provider: Provider = provider, issuer: str = issuer) -> list[str]:
            settings = CibaSettings(CLIENT, SECRET)
            client = CibaClient(settings, issuer, RESOURCE, provider.client())
            return [client._start_url, client._token_url]

        got = _outcome(ask)
        out.append({"name": name, "issuer": issuer, "answer": answer, "sent": provider.sent, **got})
    return out


def _client(provider: Provider) -> CibaClient:
    provider.answers = [found()]
    client = CibaClient(CibaSettings(CLIENT, SECRET), ISSUER, RESOURCE, provider.client())
    provider.sent.clear()
    return client


# What every call makes of an answer that is not the one it wants.
_FAULTS: list[tuple[str, Answer]] = [
    ("refused with a code", said(400, error="invalid_request", error_description="who?")),
    ("refused with no code", said(400)),
    ("a code that is not one", said(400, error="Not A Code <b>")),
    ("a code with a line after it", said(400, error="invalid_request\n")),
    ("a code of 64 letters", said(400, error="a" * 64)),
    ("a code of 65 letters", said(400, error="a" * 65)),
    ("an empty code", said(400, error="")),
    ("a code that is a number", said(400, error=5)),
    ("the client refused", said(401, error="invalid_client")),
    ("too many requests", said(429, error="too_many")),
    ("unwell", [500, "<html>"]),
    ("a proxy's answer", [502, ""]),
    ("not JSON", [200, "<html>"]),
    ("a list", [200, "[1]"]),
    ("moved", [302, "{}"]),
    ("not reached", fail("ConnectError")),
    ("no answer in time", fail("ReadTimeout")),
    ("the line went dead", fail("RemoteProtocolError")),
]


def _starts() -> list[dict[str, Any]]:
    ok: dict[str, Any] = {"auth_req_id": "req-1", "expires_in": 300}
    detail = [
        {"type": "ticket_change", "work_note": 'a "note"\n\u6f22 & <b>=+%', "set_state": None}
    ]
    cases: list[tuple[str, list[dict[str, Any]] | None, Answer]] = [
        ("begun", None, said(200, **ok, interval=5)),
        ("begun, with details", detail, said(200, **ok, interval=5)),
        ("another interval", None, said(200, **ok, interval=2)),
        ("no interval", None, said(200, **ok)),
        ("an interval of nothing", None, said(200, **ok, interval=0)),
        ("an interval below nothing", None, said(200, **ok, interval=-5)),
        ("an interval that is text", None, said(200, **ok, interval="5")),
        ("an interval with a fraction", None, said(200, **ok, interval=7.0)),
        ("an interval that is null", None, said(200, **ok, interval=None)),
        ("it lasts a moment", None, said(200, auth_req_id="req-1", expires_in=1)),
        ("it lasts no time", None, said(200, auth_req_id="req-1", expires_in=0)),
        ("it is over already", None, said(200, auth_req_id="req-1", expires_in=-1)),
        ("it lasts a year", None, said(200, auth_req_id="req-1", expires_in=31536000)),
        ("an empty id", None, said(200, auth_req_id="", expires_in=300)),
        ("no id", None, said(200, expires_in=300)),
        ("an id that is a number", None, said(200, auth_req_id=1, expires_in=300)),
        ("no lifetime", None, said(200, auth_req_id="req-1")),
        ("a lifetime that is text", None, said(200, auth_req_id="req-1", expires_in="300")),
        ("a lifetime with a fraction", None, said(200, auth_req_id="req-1", expires_in=300.0)),
        ("created", None, said(201, **ok)),
        ("begun, and an error too", None, said(200, **ok, error="invalid_request")),
        *((name, None, answer) for name, answer in _FAULTS),
    ]
    out = []
    for name, details, answer in cases:
        provider = Provider()
        client = _client(provider)
        provider.answers = [answer]

        def ask(
            client: CibaClient = client, details: list[dict[str, Any]] | None = details
        ) -> dict[str, Any]:
            begun = client.start("carol@example.test", "INC1:set:x:for:a+b", 300, details)
            return {
                "id": begun.auth_req_id,
                "expires": begun.expires_in,
                "interval": begun.interval,
            }

        got = _outcome(ask)
        out.append(
            {"name": name, "details": details, "answer": answer, "sent": provider.sent, **got}
        )
    return out


def _polls() -> list[dict[str, Any]]:
    cases: list[tuple[str, Answer]] = [
        ("approved", said(200, id_token="id-token-carol", access_token="unused")),
        ("approved, with no ID token", said(200, access_token="unused")),
        ("an ID token that is a number", said(200, id_token=5)),
        ("an empty ID token", said(200, id_token="")),
        ("approved, and an error too", said(200, id_token="id-token-carol", error="access_denied")),
        ("not answered yet", said(400, error="authorization_pending")),
        ("asked too often", said(400, error="slow_down")),
        ("rejected", said(400, error="access_denied")),
        ("run out", said(400, error="expired_token")),
        ("rejected, with another status", said(403, error="access_denied")),
        ("not answered yet, with another status", said(500, error="authorization_pending")),
        ("unknown", said(400, error="invalid_grant")),
        *_FAULTS,
    ]
    out = []
    for name, answer in cases:
        provider = Provider()
        client = _client(provider)
        provider.answers = [answer]

        def ask(client: CibaClient = client) -> dict[str, Any]:
            heard = client.poll("req/1+2 3")
            return {"status": heard.status, "id_token": heard.id_token}

        out.append({"name": name, "answer": answer, "sent": provider.sent, **_outcome(ask)})
    return out


# --- the whole of it -----------------------------------------------------------------------

PENDING = said(400, error="authorization_pending")
REJECTED = said(400, error="access_denied")
RUN_OUT = said(400, error="expired_token")
SLOW_DOWN = said(400, error="slow_down")
UNWELL: Answer = [503, "{}"]


def begun(number: int = 1, expires_in: int = 300, interval: int = 5) -> Answer:
    return said(200, auth_req_id=f"req-{number}", expires_in=expires_in, interval=interval)


def approved(who: str) -> Answer:
    return said(200, id_token=f"id-token-{who}")


def send(change: str, *answers: Answer, at: float | None = None) -> dict[str, Any]:
    """Push a change; ``answers`` are what the provider says to each request."""
    return {"do": "send", "change": change, "at": at, "answers": list(answers)}


def follow(
    *answers: Answer,
    pending_first: int = 0,
    meanwhile: dict[int, list[list[Any]]] | None = None,
) -> dict[str, Any]:
    """Follow the oldest push. It is first answered ``pending_first`` times that nobody
    has answered yet. ``meanwhile`` is what happens to the store as a poll is under way,
    by which poll it is, counted from 0."""
    return {
        "do": "follow",
        "pending_first": pending_first,
        "answers": list(answers),
        "meanwhile": [[at, ops] for at, ops in (meanwhile or {}).items()],
    }


def case(
    name: str,
    scopes: str,
    seed: list[list[Any]],
    steps: list[dict[str, Any]],
    *,
    details: bool = False,
) -> dict[str, Any]:
    provider, now, waited = Provider(), [NOW], list[float]()
    jobs: list[Callable[[], None]] = []

    def wait(seconds: float) -> bool:
        waited.append(seconds)
        now[0] += seconds
        return False

    def verify(text: str) -> AccessToken | None:
        subject = PEOPLE.get(text)
        if subject is None:
            return None
        return AccessToken(token="", client_id="", scopes=[], subject=subject)

    with tempfile.TemporaryDirectory() as folder:
        state = PerThreadState(Path(folder) / "state.sqlite")
        client = _client(provider)
        client._settings = settings = CibaSettings(CLIENT, SECRET, details)
        try:
            _seed(state, seed)
            push = PushApprovals(
                settings,
                client,
                parse_policy(tomllib.loads(SCOPES[scopes])),
                state,
                ISSUER,
                verify,
                clock=lambda: now[0],
                spawn=jobs.append,
                wait=wait,
            )
            done = []
            noisy = logging.getLogger("ticketmcp.push")
            level = noisy.level
            noisy.setLevel(logging.CRITICAL)
            try:
                for step in steps:
                    provider.sent.clear()
                    waited.clear()
                    if step["do"] == "send":
                        if step["at"] is not None:
                            now[0] = step["at"]
                        provider.answers = list(step["answers"])
                        provider.before = lambda: None
                        change = state.get_pending(step["change"])
                        assert change is not None
                        with patch("ticketmcp.push.random.shuffle", lambda names: names.sort()):
                            count = push.send(change)
                        got: dict[str, Any] = {"asked": count, "sent": list(provider.sent)}
                    else:
                        provider.answers = [PENDING] * step["pending_first"] + step["answers"]
                        polls = [0]
                        happens = dict(step["meanwhile"])

                        def before(
                            polls: list[int] = polls, happens: dict[int, Any] = happens
                        ) -> None:
                            _seed(state, happens.get(polls[0], []))
                            polls[0] += 1

                        provider.before = before
                        jobs.pop(0)()
                        # Every poll of one push is the same request.
                        same = [sent for i, sent in enumerate(provider.sent) if i == 0]
                        assert all(sent == same[0] for sent in provider.sent)
                        got = {"polls": len(provider.sent), "sent": same, "waited": list(waited)}
                    assert not provider.answers, (name, "answers nobody asked for")
                    assert not provider.unexpected, (name, "asked more often than expected")
                    done.append({**step, **got, "ended": now[0]})
            finally:
                noisy.setLevel(level)
            assert not jobs, (name, "a push nobody followed")
            changes = [arguments[0]["change_id"] for op, *arguments in seed if op == "pending"]
            seeded = sum(1 for op, *_ in seed if op == "audit")
            left = {}
            for change_id in changes:
                kept = state.get_pending(change_id)
                assert kept is not None
                left[change_id] = {
                    "approvals": state.approvals(change_id),
                    "approved_by": kept.approved_by,
                    "token_hash": kept.token_hash,
                    "token_expires_at": kept.token_expires_at,
                    "released": push.released(kept),
                    "used_at": kept.used_at,
                    "outcome": kept.outcome,
                }
            return {
                "name": name,
                "scopes": scopes,
                "details": details,
                "seed": seed,
                "steps": done,
                "audit": [
                    [e.at, e.session, e.user, e.tool, e.args_hash, e.outcome, e.detail]
                    for e in state.audit_entries()[seeded:]
                ],
                "changes": left,
                "held": state.held_until("push:alice"),
                "reviews": [
                    [r.change_id, r.operator, r.channel, r.risk, r.words, r.shown_at, r.decided_at]
                    for r in state.reviews(0)
                ],
            }
        finally:
            push.close()
            state.close()


def _moved(change_id: str, **changes: Any) -> list[Any]:
    return ["pending", pending(change_id, **{"work_note": None, "state": "In Progress", **changes})]


def _cases() -> list[dict[str, Any]]:
    one, both, three = "carol", "carol and dana", "alice herself, and two more"
    first = _moved("chg_c1")
    several = [_moved(f"chg_c{i}") for i in range(1, 6)]
    high = _moved("chg_c1", state="On Hold", risk="high", approvals_needed=2)
    typed = [
        ["approval", "chg_c1", "carol", NOW + 4],
        ["approve", "chg_c1", "hash-of-a-token", NOW + 304, "carol"],
    ]
    return [
        case(
            "approved after a while",
            one,
            [first],
            [send("chg_c1", begun()), follow(PENDING, SLOW_DOWN, PENDING, approved("carol"))],
        ),
        case(
            "asked by a user name",
            "carol by a user name",
            [first],
            [send("chg_c1", begun()), follow(approved("carol"))],
        ),
        case(
            "the whole change, on an app that shows it",
            one,
            [["pending", pending("chg_c1", state="On Hold", work_note="One.\nTwo\u200b.")]],
            [send("chg_c1", begun()), follow(approved("carol"))],
            details=True,
        ),
        case(
            "a note is not pushed to an app that shows no details",
            one,
            [["pending", pending("chg_c1")]],
            [send("chg_c1")],
        ),
        case("nobody can be pushed to", "nobody to push to", [first], [send("chg_c1")]),
        case(
            "an ID token for another person",
            both,
            [first],
            [send("chg_c1", begun()), follow(approved("dana"))],
        ),
        case(
            "an ID token for a name in other letters",
            one,
            [first],
            [send("chg_c1", begun()), follow(approved("other-case"))],
        ),
        case(
            "an ID token that is not valid",
            one,
            [first],
            [send("chg_c1", begun()), follow(approved("nobody"))],
        ),
        case(
            "the person waiting is asked first",
            three,
            [first],
            [send("chg_c1", begun()), follow(approved("alice"))],
        ),
        case(
            "high risk: both others are asked, and both approve",
            three,
            [high],
            [
                send("chg_c1", begun(1), begun(2)),
                follow(PENDING, approved("carol")),
                follow(approved("dana")),
            ],
            details=True,
        ),
        case(
            "high risk: one approves and one rejects",
            three,
            [high],
            [
                send("chg_c1", begun(1), begun(2)),
                follow(approved("carol")),
                follow(REJECTED),
            ],
            details=True,
        ),
        case(
            "high risk: the second has approved elsewhere",
            three,
            [high, ["approval", "chg_c1", "dana", NOW - 30]],
            [
                send("chg_c1", begun(1), begun(2)),
                follow(approved("carol")),
                follow(),
            ],
            details=True,
        ),
        case(
            "one unanswered push for each operator",
            one,
            several,
            [
                send("chg_c1", begun(1)),
                send("chg_c2"),
                follow(approved("carol")),
                send("chg_c2", begun(2)),
                follow(RUN_OUT),
            ],
        ),
        case(
            "another operator is asked while one has not answered",
            both,
            several,
            [
                send("chg_c1", begun(1)),
                send("chg_c2", begun(2)),
                send("chg_c3"),
                follow(RUN_OUT),
                follow(RUN_OUT),
            ],
        ),
        case(
            "two a minute for one operator",
            one,
            several,
            [
                send("chg_c1", begun(1)),
                follow(RUN_OUT),
                send("chg_c2", begun(2)),
                follow(RUN_OUT),
                send("chg_c3"),
                send("chg_c4", begun(3), at=NOW + 60),
                follow(RUN_OUT),
            ],
        ),
        case(
            "three a minute from one requester",
            three,
            several,
            [
                send("chg_c1", begun(1)),
                send("chg_c2", begun(2)),
                send("chg_c3", begun(3)),
                follow(RUN_OUT),
                send("chg_c4"),
                follow(RUN_OUT),
                follow(RUN_OUT),
                send("chg_c5", begun(4), at=NOW + 60),
                follow(RUN_OUT),
            ],
        ),
        case(
            "rejected: the change is closed, and nothing is pushed for ten minutes",
            one,
            [first, _moved("chg_c2", expires_at=NOW + 2000), _moved("chg_c3", user="bob")],
            [
                send("chg_c1", begun(1)),
                follow(PENDING, REJECTED),
                send("chg_c2", at=NOW + 100),
                send("chg_c3", begun(2)),
                follow(RUN_OUT),
                send("chg_c2", at=NOW + 609.5),
                send("chg_c2", begun(3), at=NOW + 610),
                follow(RUN_OUT),
            ],
        ),
        case(
            "rejected after the operator had seen it on the page",
            one,
            [first, ["shown", "chg_c1", "carol", "page", "normal", 24, NOW - 20]],
            [send("chg_c1", begun()), follow(REJECTED)],
        ),
        case(
            "rejected as it was being approved elsewhere",
            one,
            [first],
            [send("chg_c1", begun()), follow(REJECTED, meanwhile={0: typed})],
        ),
        case(
            "approved as it was being approved elsewhere",
            both,
            [first],
            [
                send("chg_c1", begun()),
                follow(
                    approved("carol"),
                    meanwhile={
                        0: [
                            ["approval", "chg_c1", "dana", NOW + 4],
                            ["approve", "chg_c1", "hash-of-a-token", NOW + 304, "dana"],
                        ]
                    },
                ),
            ],
        ),
        case(
            "approved as it was being committed",
            one,
            [first],
            [
                send("chg_c1", begun()),
                follow(approved("carol"), meanwhile={0: [["used", "chg_c1", NOW + 4]]}),
            ],
        ),
        case(
            "decided elsewhere before the next poll",
            one,
            [first],
            [send("chg_c1", begun()), follow(PENDING, meanwhile={0: typed})],
        ),
        case(
            "used up before the first poll",
            one,
            [first, _moved("chg_c2"), ["used", "chg_c2", NOW - 5]],
            [send("chg_c2", begun()), follow()],
        ),
        case(
            "ignored until it runs out",
            one,
            [first],
            [send("chg_c1", begun()), follow(pending_first=59)],
        ),
        case(
            "a rejection as it runs out is not one",
            one,
            [first],
            [send("chg_c1", begun()), follow(REJECTED, pending_first=58)],
        ),
        case(
            "a rejection just before that is one",
            one,
            [first],
            [send("chg_c1", begun()), follow(REJECTED, pending_first=57)],
        ),
        case(
            "the provider gives less time",
            one,
            [first],
            [send("chg_c1", begun(expires_in=30, interval=7)), follow(pending_first=4)],
        ),
        case(
            "the provider gives more time than was asked for",
            one,
            [first],
            [send("chg_c1", begun(expires_in=3600, interval=100)), follow(pending_first=2)],
        ),
        case(
            "the provider gives no time",
            one,
            [first],
            [send("chg_c1", begun(expires_in=0)), follow()],
        ),
        case(
            "told to slow down again and again",
            one,
            [first],
            [send("chg_c1", begun()), follow(*[SLOW_DOWN] * 10)],
        ),
        case(
            "faults that pass",
            one,
            [first],
            [
                send("chg_c1", begun()),
                follow(
                    UNWELL,
                    fail("ConnectError"),
                    PENDING,
                    fail("ReadTimeout"),
                    said(429),
                    approved("carol"),
                ),
            ],
        ),
        case(
            "three faults in a row",
            one,
            [first],
            [send("chg_c1", begun()), follow(UNWELL, UNWELL, UNWELL)],
        ),
        case(
            "a poll that is refused",
            one,
            [first],
            [send("chg_c1", begun()), follow(said(400, error="invalid_grant"))],
        ),
        case(
            "an approval with no ID token",
            one,
            [first],
            [send("chg_c1", begun()), follow(said(200, access_token="unused"))],
        ),
        case(
            "a provider that is unwell is asked once",
            both,
            several,
            [send("chg_c1", UNWELL), send("chg_c2", begun(2)), follow(RUN_OUT)],
        ),
        case(
            "one operator the provider does not know: the next is asked",
            both,
            several,
            [
                send("chg_c1", said(400, error="unknown_user_id"), begun(1)),
                follow(approved("dana")),
            ],
        ),
        case(
            "a change that lasts a little longer",
            one,
            [_moved("chg_c1", expires_at=NOW + 30.5), _moved("chg_c2", expires_at=NOW + 29.9)],
            [send("chg_c2"), send("chg_c1", begun()), follow(pending_first=5)],
        ),
        case(
            "a change whose fingerprint is not its own",
            one,
            [_moved("chg_c1", fingerprint="0" * 64)],
            [send("chg_c1", begun()), follow(approved("carol"))],
        ),
    ]


def _releases() -> list[dict[str, Any]]:
    out = []
    for secret in (SECRET, "another", "\u00fcber secret"):
        push = PushApprovals.__new__(PushApprovals)
        push._settings = CibaSettings(CLIENT, secret)
        out += [
            {"secret": secret, "change": change, "token": push.release_token(change)}
            for change in ("chg_one", "chg_two", "")
        ]
    return out


def build() -> dict[str, Any]:
    return {
        "about": "Synthetic. What evals/push_vectors.py had the Python server's push approvals do.",
        "issuer": ISSUER,
        "resource": RESOURCE,
        "client": CLIENT,
        "client_key": SECRET,
        "scopes": SCOPES,
        "people": PEOPLE,
        "document": found()[1],
        "messages": _messages(),
        "discovery": _discovery(),
        "starts": _starts(),
        "polls": _polls(),
        "releases": _releases(),
        "cases": _cases(),
    }
