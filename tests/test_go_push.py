"""Approval by push (CIBA) on the Go server and on the Python server, used the same way.

Both are the release builds, each a process of its own with its own state, started with the
push client's settings. Each has an identity provider of its own on this machine, which
takes the pushes, answers the polls as the test tells it to and signs real ID tokens. What
each server sends it must be the same, and so must every answer to the agent, the audit log
and what each keeps of a change. No real identity provider is asked anything.

Runs when ``TICKET_MCP_TEST_GO_SERVER`` names the Go test build; ``make go-check`` builds
it, with the release build beside it, and runs this.
"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import pytest
from conftest import ROOT
from jwt.algorithms import RSAAlgorithm
from test_go_approval_page import approvers, ask, audited
from test_go_protocol import GO, tool
from test_go_remote import COMMANDS, WAIT_SECONDS, Remote, ordinary
from test_remote import ALICE, KEY, OTHER_KEY, PUBLIC_URL, token

pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

CAROL, DANA, FRANK = "00u-carol-5b1e", "00u-dana-c4d0", "00u-frank-77aa"
# Synthetic: nobody's credential.
PUSH_CLIENT, SECRET = "ticket-mcp-push", "test-client-secret"
PAGE_CLIENT = "approval-page"
WRITE = "tickets:read tickets:write"
MOVE = {"number": "INC0010001", "state": "In Progress"}


class IdentityProvider:
    """Discovery, keys, the backchannel and the token endpoint, on this machine."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.pushed: list[dict[str, Any]] = []  # the requests taken, without credentials
        self.polls = 0
        self.interval = 1  # seconds between polls
        self.says: dict[str, Any] = {}  # by subject: what they answered, once they have
        self.refuse: tuple[int, dict[str, Any]] | None = None
        self.discovery: dict[str, Any] = {}  # what the document says instead
        self.faults: list[str] = []
        key = {**RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True), "kid": "k1", "use": "sig"}
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def answer(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/keys":
                    self.answer(200, {"keys": [key]})
                elif self.path == "/.well-known/openid-configuration":
                    self.answer(200, provider.document())
                else:
                    self.answer(404, {})

            def do_POST(self) -> None:
                raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
                form = {name: values[0] for name, values in parse_qs(raw).items()}
                with provider.lock:
                    self.answer(*provider.take(self.path, form))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.issuer = f"http://127.0.0.1:{self.server.server_port}"

    def document(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "backchannel_authentication_endpoint": f"{self.issuer}/bc-authorize",
            "token_endpoint": f"{self.issuer}/token",
            "backchannel_token_delivery_modes_supported": ["poll", "ping"],
            **self.discovery,
        }

    def take(self, path: str, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
        if (form.pop("client_id", ""), form.pop("client_secret", "")) != (PUSH_CLIENT, SECRET):
            self.faults.append(f"{path} without the client's credentials")
            return 401, {"error": "invalid_client"}
        if path == "/bc-authorize":
            hint = form["login_hint"]
            made: dict[str, Any] = {**form}
            if hint.startswith("{"):
                made["login_hint"] = json.loads(hint)
                assert made["login_hint"].pop("iss") == self.issuer
            if "authorization_details" in form:
                made["authorization_details"] = json.loads(form["authorization_details"])
            self.pushed.append(made)
            if self.refuse:
                return self.refuse
            return 200, {
                "auth_req_id": f"req-{len(self.pushed)}",
                "expires_in": 300,
                "interval": self.interval,
            }
        assert path == "/token", path
        assert form["grant_type"] == "urn:openid:params:grant-type:ciba"
        self.polls += 1
        asked = self.pushed[int(form["auth_req_id"].removeprefix("req-")) - 1]["login_hint"]
        subject = asked["sub"] if isinstance(asked, dict) else asked
        said = self.says.get(subject, "authorization_pending")
        if isinstance(said, str):
            return 400, {"error": said}
        return 200, {"id_token": self.id_token(**{"sub": subject, **said}), "access_token": "x"}

    def id_token(self, **claims: Any) -> str:
        return token(**{"aud": PUSH_CLIENT, "iss": self.issuer, "scope": "", **claims})

    def say(self, subject: str, answer: Any) -> None:
        with self.lock:
            self.says[subject] = answer

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def push_scopes(folder: Path) -> Path:
    """The repository's scope file, with operators who can be pushed to: carol and dana, by
    their subjects. Frank approves on the page alone. Alice's agent asks for the changes."""
    text = (ROOT / "config/scopes.toml").read_text(encoding="utf-8")
    text = text.replace("[users.alice]\n", f'[users.alice]\nsubject = "{ALICE}"\n')
    for limit in ("calls_per_minute", "all_users_calls_per_minute"):
        text, changed = re.subn(rf"(?m)^{limit} = \d+", f"{limit} = 10000", text)
        assert changed == 1, limit
    text += (
        f'\n[users.carol]\nsubject = "{CAROL}"\nmay_approve = true\npush_approvals = true\n'
        f'\n[users.frank]\nsubject = "{FRANK}"\nmay_approve = true\n'
        '\n[approvals]\nhigh_risk_states = ["On Hold"]\n'
    )
    folder.mkdir(exist_ok=True)
    path = folder / "push-scopes.toml"
    path.write_text(text, encoding="utf-8")
    return path


def settings(provider: IdentityProvider, folder: Path, more: dict[str, str]) -> dict[str, str]:
    return {
        "TICKET_MCP_ISSUER": provider.issuer,
        "TICKET_MCP_JWKS_URL": f"{provider.issuer}/keys",
        "TICKET_MCP_SCOPES": str(push_scopes(folder)),
        "TICKET_MCP_APPROVAL_CLIENT_ID": PAGE_CLIENT,
        "TICKET_MCP_CIBA_CLIENT_ID": PUSH_CLIENT,
        "TICKET_MCP_CIBA_CLIENT_SECRET": SECRET,
        **more,
    }


class Served:
    """One server with push approvals set up, and the identity provider it asks."""

    def __init__(self, language: str, folder: Path, more: dict[str, str], dana: bool) -> None:
        self.provider = IdentityProvider()
        env = settings(self.provider, folder, more)
        if dana:
            with Path(env["TICKET_MCP_SCOPES"]).open("a", encoding="utf-8") as scopes:
                scopes.write(
                    f'\n[users.dana]\nsubject = "{DANA}"\nmay_approve = true\n'
                    "push_approvals = true\n"
                )
        self.remote = Remote(language, folder, env["TICKET_MCP_JWKS_URL"], env)

    def bearer(self, subject: str, scope: str, client: str = "test-client") -> str:
        return token(subject, scope, iss=self.provider.issuer, client=client)

    def call(self, arguments: dict[str, Any]) -> Any:
        """A call by alice's agent, and its result."""
        answer = ask(
            self.remote,
            "/mcp",
            method="POST",
            body=tool(1, "update_ticket", json.dumps(arguments)),
            headers=tuple(ordinary("2025-06-18", self.bearer(ALICE, WRITE))),
        )
        assert answer["status"] == 200, answer
        result = answer["body"]["result"]
        text = result["content"][0]["text"]
        return text if result["isError"] else json.loads(text)

    def preview(self, arguments: dict[str, Any]) -> dict[str, Any]:
        made = self.call({**arguments, "mode": "dry_run"})
        assert isinstance(made, dict), made
        return made

    def commit(self, change: str, **more: Any) -> Any:
        return self.call({"mode": "commit", "change_id": change, **more})

    def page(self, change: str, subject: str = FRANK, **how: Any) -> dict[str, Any]:
        bearer = self.bearer(subject, "tickets:approve", PAGE_CLIENT)
        return ask(self.remote, f"/approve/api/changes/{change}", bearer, **how)

    def stored(self, change: str) -> dict[str, Any]:
        with contextlib.closing(sqlite3.connect(self.remote.folder / "state.sqlite")) as db:
            db.row_factory = sqlite3.Row
            return dict(
                db.execute("SELECT * FROM pending WHERE change_id = ?", (change,)).fetchone()
            )

    def wait(self, for_: Callable[[], Any]) -> None:
        deadline = time.monotonic() + WAIT_SECONDS
        while not for_():
            assert time.monotonic() < deadline, self.remote.log.read_text(encoding="utf-8")
            time.sleep(0.05)

    def wait_logged(self, outcome: str, count: int = 1) -> None:
        self.wait(lambda: sum(row[3] == outcome for row in self.remote.rows()) >= count)

    def close(self) -> None:
        self.remote.close()
        self.provider.close()


Pair = list[Served]


@pytest.fixture
def serve(tmp_path: Path) -> Iterator[Callable[..., Pair]]:
    running: Pair = []

    def start(
        *, dana: bool = False, languages: tuple[str, ...] = ("go", "python"), **more: str
    ) -> Pair:
        made = [Served(language, tmp_path / language, more, dana) for language in languages]
        running.extend(made)
        return made

    yield start
    for server in running:
        server.close()
        assert server.provider.faults == []


def alike(pair: Pair, value: Callable[[Served], Any]) -> Any:
    """The same of both servers, with a change's id written as ``chg``."""

    def plain(server: Served) -> Any:
        return json.loads(re.sub(r"chg_[\w-]{16}", "chg", json.dumps(value(server))))

    go, python = map(plain, pair)
    assert go == python, f"\n  go:     {go}\n  python: {python}"
    return go


def logs_alike(pair: Pair) -> list[tuple[str, ...]]:
    """Both audit logs. Only a preview's arguments hash alike: a commit's name the change."""

    def rows(server: Served) -> list[list[str]]:
        return [
            [user, name, hashed if outcome == "previewed" else "", outcome, detail]
            for user, name, hashed, outcome, detail in audited(server.remote)
        ]

    return [tuple(row) for row in alike(pair, rows)]


def test_a_change_approved_on_a_device_is_committed_by_its_id(serve: Callable[..., Pair]) -> None:
    pair = serve()
    made = {id(server): server.preview(MOVE) for server in pair}
    previewed = alike(pair, lambda s: {**made[id(s)], "preview": None})
    assert previewed["push_sent"] == 1
    assert "were also asked on their own device" in previewed["next_step"]
    assert "approval_token" not in previewed

    def change(server: Served) -> str:
        return str(made[id(server)]["change_id"])

    assert alike(pair, lambda s: s.provider.pushed) == [
        {
            "scope": "openid",
            "login_hint": {"format": "iss_sub", "sub": CAROL},
            "binding_message": "INC0010001:set:In_Progress:for:alice",
            "requested_expiry": "300",
        }
    ]
    assert "no operator has approved this change yet" in alike(pair, lambda s: s.commit(change(s)))
    assert alike(pair, lambda s: s.page(change(s))["body"]["by_push"]) is False
    for server in pair:
        server.provider.say(CAROL, {})  # yes
    for server in pair:
        server.wait_logged("approved")
        assert approvers(server.remote, change(server)) == ["carol"]
        assert server.page(change(server))["body"]["status"] == "approved"
        assert server.page(change(server))["body"]["by_push"] is True
    # A token that is not one is refused, and the id alone is enough. Again it is a repeat.
    assert "approval token is missing" in alike(
        pair, lambda s: s.commit(change(s), approval_token="guessed")
    )
    assert alike(pair, lambda s: s.commit(change(s))["written"]) is True
    assert alike(pair, lambda s: s.commit(change(s))["repeat"]) is True
    log = logs_alike(pair)
    assert [row[3] for row in log] == [
        "previewed",
        "push-sent",
        "refused",
        "approved",
        "refused",
        "committing",
        "committed",
        "repeated",
    ]
    for server in pair:
        said = server.remote.log.read_text(encoding="utf-8")
        for hidden in (SECRET, "req-1", "eyJ"):
            assert hidden not in said


def test_a_rejection_closes_the_change_and_pauses_pushes(serve: Callable[..., Pair]) -> None:
    pair = serve()
    changes = {id(server): server.preview(MOVE)["change_id"] for server in pair}
    for server in pair:
        server.provider.say(CAROL, "access_denied")
    for server in pair:
        server.wait_logged("refused")
    said = alike(pair, lambda s: s.commit(changes[id(s)]))
    assert "an operator rejected this change on their device" in said
    assert said == alike(pair, lambda s: s.commit(changes[id(s)], approval_token="anything"))
    assert alike(pair, lambda s: s.page(changes[id(s)])["body"]["status"]) == "rejected"
    assert alike(pair, lambda s: "push_sent" in s.preview(MOVE)) is False
    assert alike(pair, lambda s: len(s.provider.pushed)) == 1
    log = logs_alike(pair)
    assert ("carol", "approve", "refused") in [(row[0], row[1], row[3]) for row in log]
    assert "no pushes for 'alice' for 10 minutes" in json.dumps(log)

    def kept(server: Served) -> Any:
        with contextlib.closing(sqlite3.connect(server.remote.folder / "state.sqlite")) as db:
            [(key, until)] = db.execute("SELECT * FROM holds").fetchall()
        used = server.stored(changes[id(server)])["used_at"]
        return [key, round(until - used), server.stored(changes[id(server)])["outcome"]]

    assert alike(pair, kept)[:2] == ["push:alice", 600]


def test_on_go_a_no_is_not_lost_when_someone_else_approves_first(
    serve: Callable[..., Pair],
) -> None:
    """The README lists this among what differs, so there is no Python server here."""
    [server] = serve(languages=("go",))
    provider = server.provider
    provider.interval = 4
    change = server.preview(MOVE)["change_id"]
    server.wait(lambda: provider.polls == 1)
    # Before the next poll carol says no and frank, who has not heard, approves on the page.
    provider.say(CAROL, "access_denied")
    fingerprint = server.page(change)["body"]["fingerprint"]
    done = server.page(change, method="POST", body=json.dumps({"fingerprint": fingerprint}))
    assert provider.polls == 1, "too slow to test this"
    assert server.page(change)["body"]["status"] == "approved"
    server.wait_logged("refused")
    assert provider.polls == 2
    assert server.page(change)["body"]["status"] == "rejected"
    said = server.commit(change, approval_token=done["body"]["token"])
    assert "an operator rejected this change on their device" in said
    assert "push_sent" not in server.preview(MOVE)  # paused
    assert "which overrules the approval the change had" in str(server.remote.rows())
    assert [row[3] for row in server.remote.rows()] == [
        "previewed",
        "push-sent",
        "approved",
        "refused",
        "refused",
        "previewed",
    ]


@pytest.mark.parametrize(
    "forged",
    [
        {"sub": DANA},
        {"aud": PUBLIC_URL},
        {"iss": "https://other.example.test"},
        {"key": OTHER_KEY},
        {"exp_in": -600},
        {"sub": None, "drop": ("sub",)},
    ],
    ids=[
        "another person",
        "another audience",
        "another issuer",
        "another key",
        "expired",
        "nobody",
    ],
)
def test_only_a_valid_id_token_for_the_person_asked_approves(
    serve: Callable[..., Pair], forged: dict[str, Any]
) -> None:
    pair = serve()
    changes = {id(server): server.preview(MOVE)["change_id"] for server in pair}
    for server in pair:
        server.provider.say(CAROL, forged)
    for server in pair:
        server.wait_logged("refused")
        assert approvers(server.remote, changes[id(server)]) == []
        assert server.stored(changes[id(server)])["token_hash"] is None
    assert "the ID token is not valid, or is for someone other" in json.dumps(logs_alike(pair))


def test_the_whole_change_is_shown_in_the_words_of_the_page_and_the_terminal(
    serve: Callable[..., Pair],
) -> None:
    pair = serve(TICKET_MCP_CIBA_SHOWS_DETAILS="1")
    note = 'Rebooted "the" AP.\n<b>Second</b> line: \u6f22\u5b57 & end'
    asked = {**MOVE, "work_note": note}
    changes = {id(server): server.preview(asked)["change_id"] for server in pair}
    [pushed] = alike(pair, lambda s: s.provider.pushed)
    assert pushed["binding_message"] == "INC0010001:see_details:for:alice"
    assert pushed["audience"] == PUBLIC_URL
    [detail] = pushed["authorization_details"]
    assert list(detail) == [
        "type",
        "change_id",
        "ticket",
        "requested_by",
        "risk",
        "approvals_needed",
        "set_state",
        "work_note",
    ]
    assert detail["type"] == "ticket_change"
    assert detail["change_id"] == "chg"
    for server in pair:
        body = server.page(changes[id(server)])["body"]
        on_the_page = body["screen"]
        assert body["risk"] == detail["risk"]
        assert body["approvals_needed"] == detail["approvals_needed"]
        done = subprocess.run(
            [*COMMANDS[server.remote.language], "approve", changes[id(server)]],
            env=server.remote.env,
            input="no\n",
            capture_output=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        assert on_the_page in done.stdout + done.stderr
        shown = [detail["ticket"], detail["requested_by"], detail["set_state"]]
        for words in (*shown, *detail["work_note"].split("\n")):
            assert words in on_the_page, words


def test_without_details_only_what_fits_whole_is_pushed(serve: Callable[..., Pair]) -> None:
    pair = serve()
    for arguments in (
        {"number": "INC0010001", "work_note": "Rebooted the AP."},
        {**MOVE, "work_note": "Rebooted the AP."},
        {"number": "INC0010001", "state": "On Hold"},  # high risk
    ):
        assert alike(pair, lambda s, a=arguments: "push_sent" in s.preview(a)) is False
    assert alike(pair, lambda s: s.provider.pushed) == []


def test_two_operators_who_approve_at_the_same_moment_are_both_recorded(
    serve: Callable[..., Pair],
) -> None:
    pair = serve(dana=True, TICKET_MCP_CIBA_SHOWS_DETAILS="yes")
    risky = {"number": "INC0010001", "state": "On Hold", "work_note": "Waiting on a part."}
    made = {id(server): server.preview(risky) for server in pair}
    assert alike(pair, lambda s: made[id(s)]["push_sent"]) == 2
    assert alike(pair, lambda s: sorted(p["login_hint"]["sub"] for p in s.provider.pushed)) == [
        CAROL,
        DANA,
    ]
    for server in pair:
        with server.provider.lock:  # both answers are there for the same round of polls
            server.provider.says = {CAROL: {}, DANA: {}}
    for server in pair:
        change = made[id(server)]["change_id"]
        server.wait_logged("approved")
        assert sorted(approvers(server.remote, change)) == ["carol", "dana"]
        assert server.page(change)["body"]["by_push"] is True
        assert server.commit(change)["written"] is True
        outcomes = sorted(row[3] for row in server.remote.rows() if row[1] == "approve")
        assert outcomes == ["approval-recorded", "approved", "push-sent", "push-sent"]


def test_a_push_and_the_page_together_approve_a_risky_change(serve: Callable[..., Pair]) -> None:
    pair = serve(TICKET_MCP_CIBA_SHOWS_DETAILS="true")
    risky = {"number": "INC0010001", "state": "On Hold", "work_note": "Waiting on a part."}
    changes = {id(server): server.preview(risky)["change_id"] for server in pair}
    for server in pair:
        server.provider.say(CAROL, {})
        server.wait_logged("approval-recorded")
    # The page completes it, so there is a token, and the id alone is not enough.
    tokens = {}
    for server in pair:
        change = changes[id(server)]
        shown = server.page(change)["body"]
        assert shown["approved_by"] == ["carol"]
        done = server.page(
            change, method="POST", body=json.dumps({"fingerprint": shown["fingerprint"]})
        )
        tokens[id(server)] = done["body"]["token"]
    assert "was not released by push; commit with the operator's token" in alike(
        pair, lambda s: s.commit(changes[id(s)])
    )
    assert alike(pair, lambda s: s.commit(changes[id(s)], approval_token=tokens[id(s)])["written"])
    logs_alike(pair)


def test_a_provider_that_refuses_costs_the_preview_nothing(serve: Callable[..., Pair]) -> None:
    pair = serve()
    for server in pair:
        server.provider.refuse = (400, {"error": "unknown_user_id", "error_description": "carol?"})
    assert alike(pair, lambda s: "push_sent" in s.preview(MOVE)) is False
    for server in pair:
        server.provider.refuse = (503, {})
    assert alike(pair, lambda s: "push_sent" in s.preview(MOVE)) is False
    log = json.dumps(logs_alike(pair))
    assert "not sent: the authorization server answered 400 (unknown_user_id)" in log
    assert "not sent: the authorization server answered 503 (no error code)" in log
    assert "carol?" not in log


def test_a_server_that_stops_leaves_an_unanswered_push_unapproved(
    serve: Callable[..., Pair],
) -> None:
    pair = serve()
    changes = {id(server): server.preview(MOVE)["change_id"] for server in pair}
    for server in pair:
        server.wait(lambda s=server: s.provider.polls > 0)
        began = time.monotonic()
        code = server.remote.stop()
        assert time.monotonic() - began < 10
        if server.remote.language == "go":
            assert code == 0
        server.provider.say(CAROL, {})
        polls = server.provider.polls
        time.sleep(1.5)
        assert server.provider.polls == polls
        assert server.stored(changes[id(server)])["token_hash"] is None
    logs_alike(pair)


@pytest.mark.parametrize(
    ("change", "more", "message"),
    [
        (
            {},
            {"TICKET_MCP_CIBA_CLIENT_SECRET": ""},
            "push approvals need TICKET_MCP_CIBA_CLIENT_ID",
        ),
        ({}, {"TICKET_MCP_CIBA_SHOWS_DETAILS": "maybe"}, "must be 1 or 0"),
        ({}, {"TICKET_MCP_CIBA_CLIENT_ID": PAGE_CLIENT}, "need a client of their own"),
        ({}, {"TICKET_MCP_SCOPES": str(ROOT / "config/scopes.toml")}, "no user in the scope file"),
        ({"issuer": "https://x.example.test"}, {}, "is for another issuer"),
        ({"token_endpoint": None}, {}, "has no token_endpoint"),
        ({"token_endpoint": "http://x.example.test/t"}, {}, "the token_endpoint must use https"),
        ({"backchannel_token_delivery_modes_supported": ["ping"]}, {}, "CIBA's poll mode"),
    ],
)
def test_a_server_that_could_not_push_does_not_start(
    tmp_path: Path, change: dict[str, Any], more: dict[str, str], message: str
) -> None:
    provider = IdentityProvider()
    provider.discovery = change
    try:
        said = []
        for language in ("go", "python"):
            folder = tmp_path / language
            env = {
                "PATH": "/usr/bin:/bin",
                "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
                "TICKET_MCP_STATE": str(folder / "state.sqlite"),
                **settings(provider, folder, more),
            }
            done = subprocess.run(
                [*COMMANDS[language], "serve", "--http"],
                env=env,
                capture_output=True,
                encoding="utf-8",
                timeout=60,
                check=False,
            )
            assert done.returncode == 2, done.stderr
            said.append(done.stderr)
        assert said[0] == said[1]
        assert message in said[0]
        assert SECRET not in said[0]
        assert provider.pushed == []
    finally:
        provider.close()


def test_push_approvals_need_remote_mode_on_both(tmp_path: Path) -> None:
    provider = IdentityProvider()
    try:
        env = settings(provider, tmp_path / "scopes", {"TICKET_MCP_USER": "alice"})
    finally:
        provider.close()
    said = [
        subprocess.run(
            [*COMMANDS[language], "serve"],
            env={**env, "TICKET_MCP_STATE": str(tmp_path / f"{language}.sqlite")},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        for language in ("go", "python")
    ]
    assert [done.returncode for done in said] == [2, 2]
    assert said[0].stderr == said[1].stderr
    assert "push approvals need remote mode (serve --http), with its identity provider" in (
        said[0].stderr
    )
