"""Approving in Slack on the Go server and on the Python server, used the same way.

Both are the release builds, each a process of its own with its own state, started with
Slack's four settings. Agents propose changes over MCP, presses arrive signed as Slack signs
them, and every answer must be the same. So must the audit log and the approvals each keeps.

Neither server reaches Slack. Each is given a proxy on this machine for its calls out, which
writes down where a call was going and refuses it. So the test also shows where each server
tried to call, and that it was nowhere but Slack's two hosts. What Slack would then have
been sent is in ``evals/vectors.json``, recorded from the Python server and replayed by a Go
test.

Runs when ``TICKET_MCP_TEST_GO_SERVER`` names the Go test build; ``make go-check`` builds
it, with the release build beside it, and runs this.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import re
import sqlite3
import subprocess
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest
from conftest import ROOT
from test_go_approval_page import approvers, ask, audited, preview
from test_go_protocol import GO
from test_go_remote import COMMANDS, WAIT_SECONDS, Remote
from test_go_remote import keys_url as keys_url  # a fixture
from test_remote import ALICE, BOB, ISSUER, PUBLIC_URL

pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

# Synthetic, as in tests/test_slack.py: neither is anybody's credential.
BOT = "xoxb-test-token"
SIGNING = "slack-signing-secret-for-tests"
TEAM, CHANNEL = "T0TEAM001", "C0OPS0001"
ACTIONS = "/slack/actions"
ANSWER_AT = "https://hooks.slack.com/actions/T0TEAM001/1/abc"
M_ALICE, M_CAROL, M_DANA, M_ERIN = "U0ALICE01", "U0CAROL01", "U0DANA001", "U0ERIN001"
SLACKS = {"slack.com:443", "hooks.slack.com:443"}
SETTINGS = {
    "SLACK_BOT_TOKEN": BOT,
    "SLACK_SIGNING_SECRET": SIGNING,
    "TICKET_MCP_SLACK_CHANNEL": CHANNEL,
    "TICKET_MCP_SLACK_TEAM_ID": TEAM,
}


class Proxy:
    """A proxy that lets nothing through: it writes down where a call was going."""

    def __init__(self) -> None:
        asked: list[str] = []
        self.asked = asked

        class Refuse(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_CONNECT(self) -> None:
                asked.append(self.path)
                self.send_error(502)

            def refuse(self) -> None:  # a call that was not even to be encrypted
                asked.append(f"{self.command} {self.path}")
                self.send_error(502)

            def do_GET(self) -> None:
                self.refuse()

            def do_POST(self) -> None:
                self.refuse()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Refuse)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def env(self) -> dict[str, str]:
        return {"HTTPS_PROXY": self.url, "https_proxy": self.url}

    def wait_for(self, target: str, count: int = 1) -> None:
        deadline = time.monotonic() + WAIT_SECONDS
        while self.asked.count(target) < count:
            assert time.monotonic() < deadline, (target, count, self.asked)
            time.sleep(0.05)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def slack_scopes(folder: Path, operators: bool = True) -> Path:
    """The repository's scope file with people who are in the Slack workspace: carol and
    dana are operators, erin is not, and alice, whose agent asks for the changes, is one."""
    text = (ROOT / "config/scopes.toml").read_text(encoding="utf-8")
    for name, more in (
        ("alice", f'subject = "{ALICE}"\nmay_approve = true\nslack_user = "{M_ALICE}"\n'),
        ("bob", f'subject = "{BOB}"\n'),
    ):
        assert f"[users.{name}]\n" in text
        text = text.replace(f"[users.{name}]\n", f"[users.{name}]\n{more}")
    for limit in ("calls_per_minute", "all_users_calls_per_minute"):
        text, changed = re.subn(rf"(?m)^{limit} = \d+", f"{limit} = 10000", text)
        assert changed == 1, limit
    text += (
        f'\n[users.carol]\nslack_user = "{M_CAROL}"\nmay_approve = true\n'
        f'\n[users.dana]\nslack_user = "{M_DANA}"\nmay_approve = true\n'
        f'\n[users.erin]\nslack_user = "{M_ERIN}"\n'
        '\n[approvals]\nhigh_risk_states = ["On Hold"]\n'
    )
    if not operators:
        text = text.replace("may_approve = true\n", "")
    folder.mkdir(exist_ok=True)
    path = folder / "slack-scopes.toml"
    path.write_text(text, encoding="utf-8")
    return path


class Served:
    """One server with Slack approvals set up, and the proxy its calls out go to."""

    def __init__(self, language: str, folder: Path, keys: str) -> None:
        self.proxy = Proxy()
        self.remote = Remote(
            language,
            folder,
            keys,
            {"TICKET_MCP_SCOPES": str(slack_scopes(folder)), **SETTINGS, **self.proxy.env()},
        )

    def close(self) -> None:
        self.remote.close()
        self.proxy.close()


@pytest.fixture
def pair(tmp_path: Path, keys_url: str) -> Iterator[list[Served]]:
    servers = [Served(language, tmp_path / language, keys_url) for language in ("go", "python")]
    yield servers
    for server in servers:
        server.close()


def signature(body: bytes, stamp: str, secret: str = SIGNING) -> str:
    return (
        "v0="
        + hmac.new(secret.encode(), b"v0:%b:%b" % (stamp.encode(), body), "sha256").hexdigest()
    )


def press(member: str, value: str, **changes: Any) -> bytes:
    """The body of a press of the Approve button, as Slack sends one."""
    payload = {
        "type": "block_actions",
        "team": {"id": TEAM},
        "user": {"id": member},
        "response_url": ANSWER_AT,
        "actions": [{"action_id": "ticketmcp_approve", "value": value}],
    } | changes
    return urlencode({"payload": json.dumps(payload)}).encode()


def send(
    server: Served,
    body: bytes,
    *,
    stamp: str | None = None,
    signed: str | None = None,
    method: str = "POST",
    path: str = ACTIONS,
) -> dict[str, Any]:
    """One request to the endpoint, signed as Slack signs unless told otherwise."""
    stamp = str(int(time.time())) if stamp is None else stamp
    headers = (
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("X-Slack-Request-Timestamp", stamp),
        ("X-Slack-Signature", signature(body, stamp) if signed is None else signed),
    )
    answer = ask(server.remote, path, method=method, body=body, headers=headers)
    return {
        "status": answer["status"],
        "body": answer.get("body"),
        "allow": answer["headers"]["allow"],
    }


def stored(server: Served, change: str) -> tuple[str, bool]:
    """A change's fingerprint, and whether a token for it is kept."""
    with contextlib.closing(sqlite3.connect(server.remote.folder / "state.sqlite")) as db:
        row = db.execute(
            "SELECT fingerprint, token_hash FROM pending WHERE change_id = ?", (change,)
        ).fetchone()
    return str(row[0]), row[1] is not None


def both(pair: list[Served], body_for: Any, **how: Any) -> dict[str, Any]:
    """The same request to each server, which must answer it the same way."""
    go, python = (send(server, body_for(server), **how) for server in pair)
    assert go == python, (go, python)
    return go


def test_requests_that_are_not_slacks_are_refused_alike(pair: list[Served]) -> None:
    changes = {id(server): preview(server.remote) for server in pair}
    for server in pair:
        server.proxy.wait_for("slack.com:443")

    def real(server: Served) -> bytes:
        change = changes[id(server)]
        return press(M_CAROL, f"{change}:{stored(server, change)[0]}")

    now = int(time.time())
    assert both(pair, real, signed="")["status"] == 401
    assert both(pair, real, signed="v0=" + "0" * 64)["status"] == 401
    for server in pair:  # signed with a guess at the secret
        body, stamp = real(server), str(now)
        assert (
            send(server, body, stamp=stamp, signed=signature(body, stamp, "guessed"))["status"]
            == 401
        )
        # Signed by Slack, and then changed on the way.
        other = body.replace(M_CAROL.encode(), M_DANA.encode())
        assert send(server, other, stamp=stamp, signed=signature(body, stamp))["status"] == 401
    assert both(pair, real, stamp=str(now - 600))["status"] == 401
    assert both(pair, real, stamp=str(now + 600))["status"] == 401
    assert both(pair, real, stamp="soon")["status"] == 401
    # Too long is refused by its length, signed or not.
    assert both(pair, lambda _: b"payload=" + b"x" * 70_000)["status"] == 413
    assert both(pair, lambda _: b"payload=" + b"x" * 70_000, signed="")["status"] == 413
    # Slack's, and not a press.
    assert both(pair, lambda _: b"no-payload-here")["status"] == 400
    assert both(pair, lambda _: b"payload=not-json")["status"] == 400
    seen = both(pair, lambda s: press(M_CAROL, "x", type="view_submission"))
    assert seen == {"status": 200, "body": "", "allow": [""]}
    # Only a POST, and only there.
    for method in ("GET", "PUT", "DELETE"):
        assert both(pair, lambda _: b"", method=method) == {
            "status": 405,
            "body": "Method Not Allowed",
            "allow": ["POST"],
        }
    assert both(pair, real, path=ACTIONS + "/x")["status"] == 404
    assert both(pair, real, path=ACTIONS + "/")["status"] == 307

    go, python = pair
    for server in pair:
        change = changes[id(server)]
        assert approvers(server.remote, change) == []
        assert stored(server, change)[1] is False
    assert go.remote.rows() == python.remote.rows()
    assert [row[3] for row in go.remote.rows()] == ["previewed"]
    for server in pair:
        said = server.remote.log.read_text(encoding="utf-8")
        assert said.count("Slack action refused: bad or") == 7, said  # one of them wraps its lines
        assert BOT not in said
        assert SIGNING not in said
        assert set(server.proxy.asked) == {"slack.com:443"}, server.proxy.asked


def test_a_press_is_decided_alike_and_calls_go_only_to_slack(pair: list[Served]) -> None:
    changes = {id(server): preview(server.remote, state="On Hold") for server in pair}
    for server in pair:
        server.proxy.wait_for("slack.com:443")

    def by(member: str, **more: Any) -> Any:
        def body(server: Served) -> bytes:
            change = changes[id(server)]
            return press(member, f"{change}:{stored(server, change)[0]}", **more)

        return body

    def answered(count: int) -> None:
        for server in pair:
            server.proxy.wait_for("hooks.slack.com:443", count)

    ok = {"status": 200, "body": "", "allow": [""]}
    # Someone in the workspace who is no operator, and someone the scope file does not know.
    assert both(pair, by(M_ERIN)) == ok
    assert both(pair, by("U0STRANGER")) == ok
    # A press from another workspace, and one that names a change other than the one shown.
    assert both(pair, by(M_CAROL, team={"id": "T0OTHER01"})) == ok
    assert both(pair, lambda s: press(M_CAROL, f"{changes[id(s)]}:{'0' * 64}")) == ok
    # Whoever asked for a change does not approve it, operator or not.
    assert both(pair, by(M_ALICE)) == ok
    answered(5)
    for server in pair:
        assert approvers(server.remote, changes[id(server)]) == []
    # The first operator of two, who then presses again, and a copy of that same press.
    copies = {id(server): by(M_CAROL)(server) for server in pair}
    stamp = str(int(time.time()))
    for _ in range(2):
        assert both(pair, lambda s: copies[id(s)], stamp=stamp) == ok
    assert both(pair, by(M_CAROL)) == ok
    answered(5 + 2 + 1 + 1)  # the first press also updates the channel's message
    for server in pair:
        assert approvers(server.remote, changes[id(server)]) == ["carol"]
        assert stored(server, changes[id(server)])[1] is False
    # A press that says to answer somewhere that is not Slack's still counts, and is
    # answered nowhere.
    assert both(pair, by(M_DANA, response_url="https://hooks.slack.com.evil.example.test/x")) == ok
    for server in pair:
        assert approvers(server.remote, changes[id(server)]) == ["carol", "dana"]
        assert stored(server, changes[id(server)])[1] is True
    # A press of a change that is already approved, answered at Slack's own address.
    assert both(pair, by(M_DANA)) == ok
    answered(5 + 2 + 1 + 1 + 1)

    go, python = pair
    # A press that named a change is logged with a hash that holds its id, which is random.
    assert audited(go.remote) == audited(python.remote)
    assert [(row[0], row[3]) for row in go.remote.rows()] == [
        ("alice", "previewed"),
        ("erin", "refused"),
        ("slack:U0STRANGER", "refused"),
        ("slack:U0CAROL01", "refused"),
        ("carol", "refused"),
        ("alice", "refused"),
        ("carol", "approval-recorded"),
        ("dana", "approved"),
    ]  # an operator who presses again is told so, and their approval is logged once
    for server in pair:
        # Nowhere but Slack's two hosts, and nothing that was not to be encrypted.
        assert set(server.proxy.asked) == SLACKS, server.proxy.asked
        assert server.proxy.asked.count("slack.com:443") == 1
        said = server.remote.log.read_text(encoding="utf-8")
        for private in (BOT, SIGNING, "evil.example", "/actions/T0TEAM001", "Rebooted"):
            assert private not in said, private
        assert said.count("not posted") == 1, said  # one of them wraps its lines
        assert said.count("Slack answer not") == 12, said
    # Told to stop, the Go server ends cleanly with nothing left to tell Slack.
    assert go.remote.stop() == 0


def test_what_the_go_server_takes_more_strictly(pair: list[Served]) -> None:
    """Where the two differ, the Go server is the one that refuses. Each is written down in
    the port's plan."""
    go, python = pair
    changes = {id(server): preview(server.remote) for server in pair}

    def real(server: Served) -> bytes:
        change = changes[id(server)]
        return press(M_ERIN, f"{change}:{stored(server, change)[0]}")

    # A timestamp is digits. The Python server reads one as it reads any whole number.
    now = int(time.time())
    for stamp in (f"+{now}", f"{now:_}", f"0{now}".zfill(19)):
        assert send(go, real(go), stamp=stamp)["status"] == 401, stamp
        assert send(python, real(python), stamp=stamp)["status"] == 200, stamp
    assert [row[3] for row in go.remote.rows()] == ["previewed"]
    assert [row[3] for row in python.remote.rows()] == ["previewed"] + [
        "refused"
    ] * 3  # erin is no operator
    # Sent on from the address with a slash to the one without: the Python server names
    # the whole address, and the Go server its path.
    for server, location in ((go, ACTIONS), (python, f"http://127.0.0.1:8000{ACTIONS}")):
        with contextlib.closing(server.remote.connect()) as connection:
            connection.request("POST", ACTIONS + "/", headers={"Host": "127.0.0.1:8000"})
            response = connection.getresponse()
            response.read()
            assert (response.status, response.getheader("location")) == (307, location)


def refusal(language: str, folder: Path, keys: str, arguments: list[str], **settings: str) -> str:
    """What a server says when it does not start, with nowhere to call."""
    folder.mkdir(exist_ok=True)
    proxy = Proxy()
    try:
        done = subprocess.run(
            [*COMMANDS[language], *arguments],
            env={
                "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
                "TICKET_MCP_ISSUER": ISSUER,
                "TICKET_MCP_JWKS_URL": keys,
                "TICKET_MCP_STATE": str(folder / "state.sqlite"),
                **proxy.env(),
                **{name: value for name, value in settings.items() if value},
            },
            cwd=folder,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=WAIT_SECONDS,
            check=False,
        )
        assert proxy.asked == []
    finally:
        proxy.close()
    assert done.returncode == 2, done.stderr
    assert BOT not in done.stderr
    assert SIGNING not in done.stderr
    assert not (folder / "state.sqlite").exists()
    said = done.stderr.strip().splitlines()[-1]
    assert said.startswith("error: "), done.stderr
    return said


@pytest.mark.parametrize(
    ("arguments", "changes", "says"),
    [
        (["serve", "--http"], {"SLACK_BOT_TOKEN": ""}, "Slack approvals need SLACK_BOT_TOKEN"),
        (
            ["serve", "--http"],
            {"SLACK_SIGNING_SECRET": " ", "TICKET_MCP_SLACK_TEAM_ID": ""},
            "Slack approvals need SLACK_SIGNING_SECRET, TICKET_MCP_SLACK_TEAM_ID",
        ),
        (
            ["serve", "--http"],
            {"SLACK_BOT_TOKEN": "", "SLACK_SIGNING_SECRET": "", "TICKET_MCP_SLACK_TEAM_ID": ""},
            "Slack approvals need SLACK_BOT_TOKEN, SLACK_SIGNING_SECRET, TICKET_MCP_SLACK_TEAM_ID",
        ),
        (
            ["serve", "--http"],
            {"no operators": "yes"},
            "Slack approvals are set up but no user in the scope file has both slack_user and "
            "may_approve, so no press could be accepted",
        ),
        (
            ["serve"],
            {"TICKET_MCP_USER": "alice"},
            "Slack approvals need remote mode (serve --http), where Slack can reach the server",
        ),
        (
            ["serve"],
            {"TICKET_MCP_USER": "alice", "TICKET_MCP_SLACK_CHANNEL": ""},
            "Slack approvals need TICKET_MCP_SLACK_CHANNEL",
        ),
    ],
)
def test_neither_server_starts_with_slack_settings_that_cannot_work(
    arguments: list[str], changes: dict[str, str], says: str, tmp_path: Path, keys_url: str
) -> None:
    changes = dict(changes)
    operators = changes.pop("no operators", "") == ""
    said = [
        refusal(
            language,
            tmp_path / language,
            keys_url,
            arguments,
            **{
                "TICKET_MCP_SCOPES": str(slack_scopes(tmp_path / language, operators)),
                **SETTINGS,
                **changes,
            },
        )
        for language in ("go", "python")
    ]
    assert said == [f"error: {says}"] * 2
