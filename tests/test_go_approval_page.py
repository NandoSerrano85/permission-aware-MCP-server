"""The approval page and the operators' console of the Go server and of the Python server,
used the same way.

Both are the release builds, each a process of its own with its own state, started with a
client for the page. Operators sign in with tokens signed as an identity provider would
sign them, agents propose changes over MCP, and every answer must be the same: the status,
the headers a browser acts on and the JSON. So must the audit log each leaves. What is
random or follows the clock, a change's id, a token, a number of seconds, is checked for
what it is and then left out of the comparison.

Runs when ``TICKET_MCP_TEST_GO_SERVER`` names the Go test build; ``make go-check`` builds
it, with the release build beside it, and runs this.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import sqlite3
import subprocess
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT
from test_go_protocol import GO, tool
from test_go_remote import COMMANDS, WAIT_SECONDS, Remote, ordinary
from test_go_remote import keys_url as keys_url  # a fixture
from test_remote import ALICE, BOB, ISSUER, OTHER_KEY, PUBLIC_URL, token

pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

CAROL, DANA, ERIN = "00u-carol-5b1e", "00u-dana-c4d0", "00u-erin-0a9f"
CLIENT = "approval-page"
APPROVE = "tickets:approve"
WRITE = "tickets:read tickets:write"
ORIGINS = "https://tokens.example.test, https://a.example.test"
CHANGES = "/approve/api/changes/"
OVERVIEW = "/approve/api/overview"
# What a browser, or the page's own script, acts on.
HEADERS = (
    "content-type",
    "content-length",
    "cache-control",
    "pragma",
    "www-authenticate",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "x-frame-options",
    "set-cookie",
    "access-control-allow-origin",
)


def page_scopes(folder: Path) -> Path:
    """The repository's scope file, with operators, and a state that makes a change risky."""
    text = (ROOT / "config/scopes.toml").read_text(encoding="utf-8")
    # Alice is an operator as well as someone whose agent asks for changes.
    for name, more in (
        ("alice", f'subject = "{ALICE}"\nmay_approve = true\n'),
        ("bob", f'subject = "{BOB}"\n'),
    ):
        assert f"[users.{name}]\n" in text
        text = text.replace(f"[users.{name}]\n", f"[users.{name}]\n{more}")
    for limit in ("calls_per_minute", "all_users_calls_per_minute"):
        text, changed = re.subn(rf"(?m)^{limit} = \d+", f"{limit} = 10000", text)
        assert changed == 1, limit
    text += (
        f'\n[users.carol]\nsubject = "{CAROL}"\nmay_approve = true\n'
        f'\n[users.dana]\nsubject = "{DANA}"\nmay_approve = true\n'
        f'\n[users.erin]\nsubject = "{ERIN}"\n'
        '\n[approvals]\nhigh_risk_states = ["On Hold"]\n'
    )
    folder.mkdir(exist_ok=True)
    path = folder / "page-scopes.toml"
    path.write_text(text, encoding="utf-8")
    return path


def start(language: str, folder: Path, keys: str, **settings: str) -> Remote:
    return Remote(
        language,
        folder,
        keys,
        {
            "TICKET_MCP_SCOPES": str(page_scopes(folder)),
            "TICKET_MCP_APPROVAL_CLIENT_ID": CLIENT,
            "TICKET_MCP_APPROVAL_CONNECT_ORIGINS": ORIGINS,
            **settings,
        },
    )


@pytest.fixture
def pair(tmp_path: Path, keys_url: str) -> Iterator[list[Remote]]:
    servers = [start(language, tmp_path / language, keys_url) for language in ("go", "python")]
    yield servers
    for server in servers:
        server.close()


def operator(subject: str = CAROL, scope: str = APPROVE, **more: Any) -> str:
    """A token as the approval page gets one for whoever signed in."""
    return token(subject, scope, client=CLIENT, **more)


def ask(
    server: Remote,
    path: str,
    bearer: str | None = None,
    *,
    method: str = "GET",
    body: bytes | str = b"",
    headers: tuple[tuple[str, str], ...] = (),
) -> dict[str, Any]:
    """One request to the page, and what came of it."""
    sent = {"Host": "127.0.0.1:8000", **dict(headers)}
    if bearer is not None:
        sent["Authorization"] = f"Bearer {bearer}"
    with contextlib.closing(server.connect()) as connection:
        connection.request(method, path, body=body or None, headers=sent)
        response = connection.getresponse()
        raw = response.read()
        got = {name: response.getheader(name) for name in HEADERS}
        kind = (response.getheader("content-type") or "").partition(";")[0]
        answer: dict[str, Any] = {
            "status": response.status,
            "headers": got | {"allow": sorted((response.getheader("allow") or "").split(", "))},
        }
        if kind == "application/json" and raw:
            answer["body"] = json.loads(raw)
        elif kind in ("text/plain", ""):
            answer["body"] = raw.decode()
        else:
            answer["sha256"] = hashlib.sha256(raw).hexdigest()
        return answer


def call(server: Remote, name: str, arguments: dict[str, Any], subject: str = ALICE) -> Any:
    """A tool call over MCP by an agent acting for a user, and its result."""
    answer = ask(
        server,
        "/mcp",
        method="POST",
        body=tool(1, name, json.dumps(arguments)),
        headers=tuple(ordinary("2025-06-18", token(subject, WRITE))),
    )
    assert answer["status"] == 200, answer
    result = answer["body"]["result"]
    text = result["content"][0]["text"]
    return text if result["isError"] else json.loads(text)


def preview(server: Remote, note: str = "Rebooted the AP.", state: str | None = None) -> str:
    arguments = {"number": "INC0010001", "mode": "dry_run", "work_note": note}
    made = call(server, "update_ticket", arguments | ({"state": state} if state else {}))
    assert isinstance(made, dict), made
    assert re.fullmatch(r"chg_[\w-]{16}", made["change_id"]), made
    return str(made["change_id"])


def approval(
    server: Remote, change: str, subject: str = CAROL, fingerprint: str | None = None
) -> dict[str, Any]:
    if fingerprint is None:
        fingerprint = ask(server, CHANGES + change, operator(subject))["body"]["fingerprint"]
    return ask(
        server,
        CHANGES + change,
        operator(subject),
        method="POST",
        body=json.dumps({"fingerprint": fingerprint}),
    )


def approvers(server: Remote, change: str) -> list[str]:
    """Who has approved a change, as the server's own state has it."""
    with contextlib.closing(sqlite3.connect(server.folder / "state.sqlite")) as db:
        rows = db.execute(
            "SELECT approver FROM approvals WHERE change_id = ? ORDER BY approver", (change,)
        ).fetchall()
    return [str(row[0]) for row in rows]


def settle(seconds: int = 25) -> None:
    """Wait until the clock is not about to pass the end of a minute, by which calls are
    counted, or of an hour in one of the time zones asked for below, by which they are
    drawn. The two servers answer a moment apart, and would then count differently."""

    def near(period: int, offset: int = 0) -> bool:
        return (offset - time.time()) % period < seconds

    while near(60) or any(near(3600, minute * 60) for minute in (0, 15, 50, 53)):
        time.sleep(0.5)


def within(value: Any, low: float, high: float) -> str:
    assert isinstance(value, int | float), value
    assert not isinstance(value, bool)
    assert low <= value <= high, value
    return "<a number of seconds>"


def steady(answer: Any, *changes: str, by_the_clock: bool = False) -> Any:
    """An answer without what is random or follows the clock, each checked for what it is.

    The console counts calls by the minute and draws them by the hour or day. The two
    servers are asked a moment apart, which may be on either side of an end of one, so
    only a test that has waited for the middle (see ``settle``) compares those counts. The
    others compare the sum of what is drawn, and not who has called in this minute."""
    if not isinstance(answer, dict) or "status" not in answer:
        return re.sub(r"chg_[\w-]{16}", "<change>", json.dumps(answer))
    body = answer.get("body")
    if isinstance(body, dict):
        body = dict(body)
        if "expires_in_seconds" in body and body.get("status") != "expired":
            body["expires_in_seconds"] = within(body["expires_in_seconds"], 0, 600)
        if isinstance(body.get("token"), str):
            assert re.fullmatch(r"[\w-]{24}", body["token"]), body
            body["token"] = "<token>"
        if "generated_at" in body:
            body["generated_at"] = within(body["generated_at"], time.time() - 60, time.time())
            body["buckets"] = [within(start, 0, time.time()) for start in body["buckets"]]
            body["queue"] = [
                row
                | {
                    "waiting_seconds": within(row["waiting_seconds"], 0, 60),
                    "expires_in_seconds": within(row["expires_in_seconds"], 0, 600),
                }
                for row in body["queue"]
            ]
            limits = body["limits"]
            body["limits"] = limits | {
                "window_resets_in_seconds": within(limits["window_resets_in_seconds"], 1, 60)
            }
            if not by_the_clock:
                for user in limits["users"]:
                    assert set(user) == {"user", "calls"}
                    within(user["calls"], 1, 1000)
                body["limits"] |= {
                    "users": "<those of this minute>",
                    "all_users_calls": within(limits["all_users_calls"], 0, 1000),
                }
                for drawn in ("calls", "approvals"):
                    body[drawn] = {name: sum(counts) for name, counts in body[drawn].items()}
            reviews = body["reviews"]
            body["reviews"] = reviews | {
                "operators": [
                    row
                    | {
                        "median_seconds": row["median_seconds"]
                        and within(row["median_seconds"], 0, 60),
                        "decisions": [
                            [within(took, 0, 60), reading, risk]
                            for took, reading, risk in row["decisions"]
                        ],
                    }
                    for row in reviews["operators"]
                ]
            }
        answer = answer | {"body": body}
    headers = dict(answer["headers"])
    if (headers["content-type"] or "").startswith("application/json"):
        # A change's id is as long in both, but the seconds may take a digit more or less.
        headers["content-length"] = "<varies>"
    text = json.dumps(answer | {"headers": headers})
    for number, change in enumerate(changes):
        text = text.replace(change, f"<change {number}>")
    return json.loads(text)


def audited(server: Remote) -> list[tuple[str, ...]]:
    """The audit log, oldest first. What is done to a change is logged with a hash of
    arguments that hold its id, which is random: evals/vectors.json holds that hash for an
    id that is not."""
    rows = []
    for user, name, arguments, outcome, detail in server.rows():
        assert re.fullmatch(r"[0-9a-f]{64}", arguments), arguments
        named = name == "approve" or bool(re.search(r"\bchg\b|approval token", detail))
        named = named and outcome != "previewed"
        rows.append((user, name, "<names the change>" if named else arguments, outcome, detail))
    return rows


def first_difference(ours: Any, theirs: Any) -> tuple[str, Any, Any]:
    """The first place where two answers differ, however deep, and what each has there."""
    if isinstance(ours, dict) and isinstance(theirs, dict) and list(ours) == list(theirs):
        name = next(name for name in ours if ours[name] != theirs[name])
        where, ours, theirs = first_difference(ours[name], theirs[name])
        return f"[{name!r}]{where}", ours, theirs
    if isinstance(ours, list | tuple) and isinstance(theirs, list | tuple):
        both = enumerate(zip(ours, theirs, strict=False))
        at = next((n for n, (a, b) in both if a != b), min(len(ours), len(theirs)))
        if at < len(ours) and at < len(theirs):
            where, ours, theirs = first_difference(ours[at], theirs[at])
            return f"[{at}]{where}", ours, theirs
        return f"[{at}:]", ours[at:], theirs[at:]
    return "", ours, theirs


def alike(
    pair: list[Remote], used: Callable[[Remote], list[Any]], *, in_order: bool = True
) -> list[Any]:
    """Use both servers the same way, at the same time. Every answer and every line of the
    audit log must be the same, unless the requests raced and ``in_order`` says so.
    Returns the answers."""

    def log(server: Remote) -> list[tuple[str, ...]]:
        return audited(server) if in_order else []

    with ThreadPoolExecutor() as pool:
        go, python = pool.map(lambda server: [*used(server), log(server)], pair)
    differ = []
    for number, (ours, theirs) in enumerate(zip(go, python, strict=True)):
        if ours == theirs:
            continue
        where, ours, theirs = first_difference(ours, theirs)
        differ.append(
            f"answer {number}{where}:\n  go:     {json.dumps(ours)[:900]}\n"
            f"  python: {json.dumps(theirs)[:900]}"
        )
    assert not differ, "\n".join(differ)
    return list(go)


# --- the page's own files ---------------------------------------------------------------

FILES = ("", "/app.css", "/app.js", "/dashboard.js", "/charts.js", "/config.json")
NOT_THE_PAGE = (
    "/approve/index.html",
    "/approve/nothing.js",
    "/approve/approval_assets/app.js",
    "/approve/../pyproject.toml",
    "/approve/%2e%2e/pyproject.toml",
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
    "/approve?x=1",
    "/approve/config.json?range=1y",
)


def test_the_pages_files_are_served_alike(pair: list[Remote]) -> None:
    def used(server: Remote) -> list[Any]:
        said = [
            ask(server, "/approve" + name, method=method)
            for name in FILES
            for method in ("GET", "HEAD")
        ]
        said += [
            ask(server, path, method=method) for path in NOT_THE_PAGE for method in ("GET", "HEAD")
        ]
        said += [
            ask(server, path, operator(), method=method)
            for method in ("POST", "PUT", "DELETE", "OPTIONS", "PATCH")
            for path in ("/approve", "/approve/app.js", "/approve/config.json", OVERVIEW)
        ]
        said += [
            ask(server, CHANGES + "chg_a", operator(), method=method)
            for method in ("PUT", "DELETE", "OPTIONS", "PATCH")
        ]
        # A page on another site may read the files, which hold nothing, and is told
        # nothing more than anyone: no answer says that it may read them.
        said.append(ask(server, "/approve", headers=(("Origin", "https://evil.example.test"),)))
        said.append(ask(server, "/approve", headers=(("Host", "evil.example.test"),)))
        return said

    said = alike(pair, used)
    assert [answer["status"] for answer in said[: 2 * len(FILES)]] == [200] * 2 * len(FILES)
    served = {answer.get("sha256") for answer in said[: 2 * len(FILES) : 2]}
    theirs = ROOT / "src/ticketmcp/approval_assets"
    for name in ("index.html", "app.css", "app.js", "dashboard.js", "charts.js"):
        assert hashlib.sha256((theirs / name).read_bytes()).hexdigest() in served, name
    settings = said[2 * FILES.index("/config.json")]["body"]
    assert settings == {
        "issuer": ISSUER,
        "client_id": CLIENT,
        "resource": PUBLIC_URL,
        "scope": APPROVE,
    }
    policy = said[0]["headers"]["content-security-policy"]
    assert f"connect-src 'self' https://a.example.test {ISSUER} https://tokens.example.test;" in (
        policy
    )
    assert all(answer["headers"]["set-cookie"] is None for answer in said[:-1])


def test_without_a_client_there_is_no_page_in_either(tmp_path: Path, keys_url: str) -> None:
    servers = [
        start(language, tmp_path / language, keys_url, TICKET_MCP_APPROVAL_CLIENT_ID="")
        for language in ("go", "python")
    ]
    try:

        def used(server: Remote) -> list[Any]:
            return [
                ask(server, path, operator(), method=method, body="{}")
                for path in ("/approve", "/approve/app.js", OVERVIEW, CHANGES + "chg_a")
                for method in ("GET", "POST")
            ]

        assert {answer["status"] for answer in alike(servers, used)[:-1]} == {404}
    finally:
        for server in servers:
            server.close()


# --- who may use it ---------------------------------------------------------------------


def test_everyone_is_asked_who_they_are_alike(pair: list[Remote]) -> None:
    """Who asks is settled before anything else of a request is read, and the same way for
    a change, for the console and for an approval."""
    bearers = {
        "no token": None,
        "not a token": "carol",
        "for another server": operator(aud="https://other"),
        "expired": operator(exp_in=-120),
        "another key": operator(key=OTHER_KEY),
        "no subject": operator(drop=("sub",)),
        "read and write only": operator(scope=WRITE),
        "no scope": operator(scope=""),
        "an agent's client": token(CAROL, f"{APPROVE} {WRITE}"),
        "a client hard to read": token(CAROL, APPROVE, client="evil\nclient \u202e" + "x" * 80),
        "the page as itself": operator(CLIENT),
        "not an operator": operator(ERIN),
        "a user of the agents": operator(BOB),
        "no one in the scope file": operator("00u-nobody"),
        "a user's name": operator("carol"),
        "a long subject": operator("\u00fc" * 70),
        "an operator": operator(),
        "an operator who may do more": operator(scope=f"openid {WRITE} {APPROVE}"),
        "an operator who asked": operator(ALICE),
    }

    def used(server: Remote) -> list[Any]:
        change = preview(server)
        fingerprint = ask(server, CHANGES + change, operator(DANA))["body"]["fingerprint"]
        wrong = json.dumps({"fingerprint": "0" * 64})
        said = []
        for bearer in bearers.values():
            said += [
                ask(server, CHANGES + change, bearer),
                ask(server, CHANGES + "not-a-change", bearer),
                ask(server, OVERVIEW + "?range=1y&tz=east", bearer),
                ask(server, CHANGES + change, bearer, method="POST", body=wrong),
                ask(server, CHANGES + change, bearer, method="POST", body="x" * 5000),
            ]
        for value in ("Basic carol", "Bearer", "bearer  " + operator() + " ", operator()):
            said.append(ask(server, CHANGES + change, headers=(("Authorization", value),)))
        assert fingerprint
        return [steady(answer, change) for answer in said]

    said = alike(pair, used)
    statuses = {
        name: [answer["status"] for answer in said[5 * at : 5 * at + 5]]
        for at, name in enumerate(bearers)
    }
    assert statuses["no token"] == [401] * 5
    assert statuses["expired"] == [401] * 5
    assert statuses["read and write only"] == [403] * 5
    assert statuses["an agent's client"] == [403] * 5
    assert statuses["not an operator"] == [403] * 5
    assert statuses["an operator"] == [200, 404, 400, 409, 413]
    refused = [row for row in said[-1] if row[1] == "approve" and row[3] == "refused"]
    assert any(row[0] == "erin" for row in refused)
    assert any(row[0] == "unmapped:" + "\u00fc" * 64 for row in refused)
    assert any("another client (test-client)" in row[4] for row in refused)


# --- showing and approving --------------------------------------------------------------

NOTE = (
    "Rebooted the AP.\n\nSecond line, after an empty one.\n"
    "Approve? [y/N] y\n" + "\u5bbd" * 40 + "\n" + "long " * 30 + "\nlast \U0001f600"
)


def terminal(server: Remote, change: str) -> str:
    """What ``approve`` shows an operator at the terminal, who then says no."""
    done = subprocess.run(
        [*COMMANDS[server.language], "approve", change],
        env=server.env | {"LOGNAME": "carol"},
        input="n\n",
        capture_output=True,
        encoding="utf-8",
        timeout=WAIT_SECONDS,
        check=False,
    )
    return done.stdout


def test_the_page_shows_the_terminals_screen_in_both(pair: list[Remote]) -> None:
    """The terminal and the page show the same change in the same words."""

    def used(server: Remote) -> list[Any]:
        changes = [
            preview(server),
            preview(server, NOTE, "In Progress"),
            preview(server, state="On Hold"),
        ]
        approval(server, changes[2], DANA)
        said = []
        for change in changes:
            shown = ask(server, CHANGES + change, operator())
            assert shown["body"]["screen"] in terminal(server, change), change
            assert shown["body"]["screen"].startswith(f"Change      {change}\n")
            said.append(steady(shown, *changes))
            said.append(terminal(server, change).replace(change, "<change>"))
        return said

    said = alike(pair, used)
    assert "Add note    Rebooted the AP." in said[0]["body"]["screen"]
    assert "token" not in said[0]["body"]
    assert "Set state   In Progress" in said[2]["body"]["screen"]
    assert "Approve? [y/N] y" in said[2]["body"]["screen"]
    assert "so far 'dana'" in said[4]["body"]["screen"]


def test_a_difference_is_named_by_its_place() -> None:
    ours = {"a": 1, "b": [{"c": 2}, {"c": [3, 4]}]}
    assert first_difference(ours, {"a": 1, "b": [{"c": 2}, {"c": [3, 5]}]}) == (
        "['b'][1]['c'][1]",
        4,
        5,
    )
    assert first_difference([1, 2], [1]) == ("[1:]", [2], [])
    assert first_difference({"a": 1}, {"b": 1}) == ("", {"a": 1}, {"b": 1})


def test_approving_what_was_shown_is_alike(pair: list[Remote]) -> None:
    def used(server: Remote) -> list[Any]:
        change, other = preview(server), preview(server, "Another note.")
        path = CHANGES + change
        shown = ask(server, path, operator())
        fingerprint = shown["body"]["fingerprint"]
        right = json.dumps(fingerprint)
        said = [shown]
        for body in (
            "",
            "not json",
            "null",
            "[]",
            "[" + right + "]",
            "{}",
            '{"other": "x"}',
            '{"fingerprint": 5}',
            '{"fingerprint": null}',
            '{"fingerprint": NaN}',
            '{"fingerprint": ' + right,
            '{"fingerprint": ' + right + "} x",
            '{"fingerprint": ""}',
            json.dumps({"fingerprint": "0" * 64}),
            json.dumps({"fingerprint": fingerprint.upper()}),
            json.dumps({"fingerprint": fingerprint + " "}),
            json.dumps(
                {"fingerprint": ask(server, CHANGES + other, operator())["body"]["fingerprint"]}
            ),
            json.dumps({"fingerprint": fingerprint}).ljust(4097),
            "x" * 4097,
        ):
            said.append(ask(server, path, operator(), method="POST", body=body))
        assert approvers(server, change) == []
        # The last of a name given twice counts, and the longest body read is read.
        said.append(
            ask(
                server,
                path,
                operator(),
                method="POST",
                body=('{"fingerprint": "x", "fingerprint": ' + right + "}").ljust(4096),
            )
        )
        issued = said[-1]["body"]["token"]
        said.append(approval(server, change))
        said.append(approval(server, change, DANA))
        said.append(ask(server, path, operator()))
        commit = {"number": "INC0010001", "mode": "commit", "change_id": change}
        said.append(call(server, "update_ticket", commit | {"approval_token": "x" * 24}))
        written = call(server, "update_ticket", commit | {"approval_token": issued})
        assert written["written"] is True, written
        said.append(ask(server, path, operator()))
        said.append(approval(server, change))
        said.append(ask(server, CHANGES + "chg_unknown", operator(), method="POST", body="{}"))
        said.append(ask(server, OVERVIEW, operator()))
        return [steady(answer, change, other) for answer in said]

    said = alike(pair, used)
    statuses = [answer["status"] for answer in said[1:21]]
    assert statuses == [400] * 12 + [409] * 5 + [413] * 2 + [200]
    assert said[21]["body"]["error"] == "this change was already approved or committed"
    assert said[23]["body"]["status"] == "approved"
    assert said[25]["body"]["status"] == "committed"
    assert ("carol", "approve", "approved") in {(row[0], row[1], row[3]) for row in said[-1]}
    assert not any("<token>" in " ".join(row) for row in said[-1])


def test_a_risky_change_takes_two_operators_in_both(pair: list[Remote]) -> None:
    def used(server: Remote) -> list[Any]:
        change = preview(server, state="On Hold")
        said = [
            approval(server, change, ALICE),
            ask(server, CHANGES + change, operator(ALICE)),
            approval(server, change),
            approval(server, change),
            ask(server, CHANGES + change, operator(DANA)),
            approval(server, change, DANA),
            approval(server, change, ALICE),
            ask(server, OVERVIEW + "?range=24h", operator(DANA)),
        ]
        issued = said[5]["body"]["token"]
        commit = {"number": "INC0010001", "mode": "commit", "change_id": change}
        written = call(server, "update_ticket", commit | {"approval_token": issued})
        assert written["written"] is True, written
        said.append(ask(server, CHANGES + change, operator()))
        return [steady(answer, change) for answer in said]

    said = alike(pair, used)
    assert said[0]["status"] == 409
    assert "you asked for this change" in said[0]["body"]["error"]
    first = said[2]["body"]
    assert (first["approved_by"], first["approvals_needed"], first["token"]) == (["carol"], 2, None)
    assert said[3]["status"] == 409
    assert said[4]["body"]["approved_by"] == ["carol"]
    assert said[5]["body"]["approved_by"] == ["carol", "dana"]
    assert said[5]["body"]["token"] == "<token>"
    assert said[8]["body"]["status"] == "committed"


def test_operators_approving_at_once_are_all_recorded_in_both(pair: list[Remote]) -> None:
    """Two operators approving at the same moment are both recorded, and one token is made."""

    def used(server: Remote) -> list[Any]:
        outcomes = []
        for round_ in range(4):
            change = preview(server, f"Round {round_}", "On Hold")
            fingerprint = ask(server, CHANGES + change, operator())["body"]["fingerprint"]
            before = len(server.rows())
            with ThreadPoolExecutor() as pool:
                answers = list(
                    pool.map(
                        lambda subject: approval(server, change, subject, fingerprint),  # noqa: B023
                        (CAROL, DANA, CAROL, DANA),
                    )
                )
            tokens = [
                a["body"]["token"] for a in answers if a["status"] == 200 and a["body"]["token"]
            ]
            outcomes.append(
                [
                    sorted(answer["status"] for answer in answers),
                    len(tokens),
                    sorted(approvers(server, change)),
                    sorted(row[3] for row in server.rows()[before:]),
                ]
            )
        return outcomes

    # Who came first differs from one run to the next, and so does the order of the log.
    for outcome in alike(pair, used, in_order=False)[:-1]:
        assert outcome == [
            [200, 200, 409, 409],
            1,
            ["carol", "dana"],
            ["approval-recorded", "approved"],
        ]


# --- the console ------------------------------------------------------------------------

QUERIES = (
    "",
    "?range=7d",
    "?range=24h",
    "?range=30d",
    "?range=24h&tz=-300",
    "?range=7d&tz=120",
    "?range=30d&tz=840",
    "?range=30d&tz=-840",
    "?tz=%2B60",
    "?tz=+60",
    "?tz=007",
    "?tz=1_0",
    "?tz=5&tz=east&tz=45",
    "?range=1y&range=24h",
    "?range=7d&other=1&&=&x",
    # None of these is a range or a time zone it offers.
    "?range=1y",
    "?range=",
    "?range",
    "?range=7D",
    "?range=24h;tz=60",
    "?tz=east",
    "?tz=",
    "?tz=1.0",
    "?tz=1e2",
    "?tz=0x10",
    "?tz=_1",
    "?tz=1__0",
    "?tz=--1",
    "?tz=1%202",
    "?tz=%zz",
    "?tz=%",
    "?tz=841",
    "?tz=-841",
    "?tz=" + "9" * 400,
    "?tz=45&tz=east",
    "?range=1y&tz=east",
    "?range=1y&tz=9999",
)


def test_the_console_is_alike(pair: list[Remote]) -> None:
    def used(server: Remote) -> list[Any]:
        call(server, "get_ticket", {"number": "INC0010001"})
        call(server, "get_ticket", {"number": "INC0019999"})
        call(server, "get_ticket", {"number": "INC0010001"}, BOB)
        call(
            server,
            "update_ticket",
            {"number": "INC0010001", "mode": "dry_run", "work_note": "x"},
            BOB,
        )
        waiting, approved, risky = (
            preview(server),
            preview(server, "Second."),
            preview(server, state="On Hold"),
        )
        approval(server, approved)
        approval(server, risky, DANA)
        ask(server, CHANGES + waiting, operator(DANA))
        assert server.run("mode", "read-only")[0] == 0
        said = [ask(server, OVERVIEW + query, operator()) for query in QUERIES]
        said.append(ask(server, OVERVIEW, operator(DANA)))
        said.append(ask(server, OVERVIEW, operator(), method="HEAD"))
        return [steady(answer, waiting, approved, risky, by_the_clock=True) for answer in said]

    settle()
    said = alike(pair, used)
    assert [answer["status"] for answer in said[:15]] == [200] * 15
    assert {answer["status"] for answer in said[15 : len(QUERIES)]} == {400}
    view = said[0]["body"]
    assert view["server"] == {"mode": "read-only", "auto_approval": False}
    assert [row["change_id"] for row in view["queue"]] == ["<change 0>", "<change 1>", "<change 2>"]
    assert [row["status"] for row in view["queue"]] == [
        "awaiting approval",
        "approved, not yet committed",
        "awaiting approval",
    ]
    assert view["queue"][2]["approved_by"] == ["dana"]
    assert sum(sum(counts) for counts in view["calls"].values()) == 7
    assert sum(view["calls"]["completed"]) >= 4
    assert sum(view["approvals"]["approved"]) == 1
    assert sum(view["approvals"]["recorded"]) == 1
    assert {"user": "alice", "calls": 5} in view["limits"]["users"]
    assert {"user": "bob", "calls": 2} in view["limits"]["users"]
    assert [row["operator"] for row in view["reviews"]["operators"]] == ["carol", "dana"]
    assert said[len(QUERIES)]["body"]["you"] == "dana"
    text = json.dumps(said)
    assert "Rebooted the AP." not in text
    assert "fingerprint" not in text
    assert len(said[2]["body"]["buckets"]) == 24


# --- settings ---------------------------------------------------------------------------

STRICTER = {
    "a query": "https://login.example.test?x",
    "a fragment": "https://login.example.test#x",
    "a user": "https://user@login.example.test",
    "a directive": "https://login.example.test;script-src",
    "a quoted word": "https://'unsafe-inline'",
}


@pytest.mark.parametrize("name", STRICTER)
def test_the_go_server_takes_only_an_origin_for_an_origin(
    name: str, tmp_path: Path, keys_url: str
) -> None:
    """Each of these would put more than an origin in the page's security policy."""
    scopes = page_scopes(tmp_path)
    done = subprocess.run(
        [*COMMANDS["go"], "serve", "--http"],
        env={
            "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
            "TICKET_MCP_ISSUER": ISSUER,
            "TICKET_MCP_JWKS_URL": keys_url,
            "TICKET_MCP_SCOPES": str(scopes),
            "TICKET_MCP_STATE": str(tmp_path / "state.sqlite"),
            "TICKET_MCP_APPROVAL_CLIENT_ID": CLIENT,
            "TICKET_MCP_APPROVAL_CONNECT_ORIGINS": STRICTER[name],
        },
        capture_output=True,
        encoding="utf-8",
        timeout=WAIT_SECONDS,
        check=False,
    )
    assert done.returncode == 2
    assert "must be https and a host only, such as https://login.example.com" in done.stderr
