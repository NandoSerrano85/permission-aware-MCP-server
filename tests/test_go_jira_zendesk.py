"""Both servers refuse Jira and Zendesk settings that cannot work, with the same words.

Each case stops the server before it serves. Most stop it before anything is sent; the
last ones name a proxy on this machine that is not there, so the site is never reached:
the sites, the accounts and the secrets here do not exist. What each server sends to a
site, and what it says when the scope file does not fit one, is compared in
``evals/vectors.json``, which the Go server's tests replay.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from test_go_remote import COMMANDS, GO, ISSUER, PUBLIC_URL, WAIT_SECONDS, free_port, scopes
from test_go_remote import keys_url as keys_url  # a fixture

pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

JIRA = {
    "TICKET_MCP_BACKEND": "jira",
    "JIRA_SITE_URL": "https://example.atlassian.net",
    "JIRA_EMAIL": "bot@example.com",
    "JIRA_API_TOKEN": "not-a-real-token",
}
ZENDESK = {
    "TICKET_MCP_BACKEND": "zendesk",
    "ZENDESK_URL": "https://example.zendesk.com",
    "ZENDESK_OAUTH_TOKEN": "not-a-real-token",
}
CLIENT = {
    "ZENDESK_OAUTH_TOKEN": "",
    "ZENDESK_CLIENT_ID": "client-0001",
    "ZENDESK_CLIENT_SECRET": "not-a-real-secret",
}
HIDDEN = ("not-a-real", "example.atlassian", "example.zendesk", "evil.example", "bot@", "client-0")
JIRA_ADDRESS = "JIRA_SITE_URL must be an https atlassian.net address"
JIRA_BOTH = "JIRA_EMAIL and JIRA_API_TOKEN must both be set"
TRANSITIONS = "JIRA_TRANSITIONS must be Status=Transition pairs separated by ';', each status once"
ZENDESK_ADDRESS = "ZENDESK_URL must be an https zendesk.com address"
ONE_WAY = "set ZENDESK_CLIENT_ID and ZENDESK_CLIENT_SECRET, or ZENDESK_OAUTH_TOKEN, not both"


def fitting(folder: Path, backend: str) -> Path:
    """The scope file of the remote tests, with groups and states of the backend's shape."""
    path = scopes(folder)
    text = path.read_text(encoding="utf-8")
    swaps = {'"Service Desk"': '"ITS"', '"Network"': '"NET"'}
    if backend == "zendesk":
        swaps = {'"In Progress"': '"pending"', '"On Hold"': '"hold"'}
    for old, new in swaps.items():
        assert old in text
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")
    return path


def refusals(
    folder: Path, arguments: list[str], settings: dict[str, str]
) -> list[tuple[int, str, str]]:
    """What each server says to settings it must not start with."""
    said = []
    for language in ("go", "python"):
        done = subprocess.run(
            [*COMMANDS[language], "serve", *arguments],
            env={
                "PATH": os.environ.get("PATH", ""),
                "TICKET_MCP_STATE": str(folder / f"{language}.sqlite"),
                **settings,
            },
            cwd=folder,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=WAIT_SECONDS,
            check=False,
        )
        said.append((done.returncode, done.stdout, done.stderr))
    return said


def both_ways(mode: str, keys: str) -> tuple[list[str], dict[str, str]]:
    if mode == "http":
        return ["--http"], {
            "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
            "TICKET_MCP_ISSUER": ISSUER,
            "TICKET_MCP_JWKS_URL": keys,
        }
    return [], {"TICKET_MCP_USER": "alice"}


# name: the backend's usual settings, what a case changes, and the words.
SETTINGS: dict[str, tuple[dict[str, str], dict[str, str], str]] = {
    "jira: no address": (JIRA, {"JIRA_SITE_URL": ""}, JIRA_ADDRESS),
    "jira: plain http": (JIRA, {"JIRA_SITE_URL": "http://example.atlassian.net"}, JIRA_ADDRESS),
    "jira: another host": (JIRA, {"JIRA_SITE_URL": "https://evil.example.test"}, JIRA_ADDRESS),
    "jira: a host that only starts like one": (
        JIRA,
        {"JIRA_SITE_URL": "https://example.atlassian.net.evil.example.test"},
        JIRA_ADDRESS,
    ),
    "jira: the host as a user name": (
        JIRA,
        {"JIRA_SITE_URL": "https://example.atlassian.net@evil.example.test"},
        JIRA_ADDRESS,
    ),
    "jira: no scheme": (JIRA, {"JIRA_SITE_URL": "example.atlassian.net"}, JIRA_ADDRESS),
    "jira: a space after the address": (
        JIRA,
        {"JIRA_SITE_URL": "https://example.atlassian.net "},
        JIRA_ADDRESS,
    ),
    "jira: a space inside the address": (
        JIRA,
        {"JIRA_SITE_URL": "https://example. atlassian.net"},
        JIRA_ADDRESS,
    ),
    "jira: no email": (JIRA, {"JIRA_EMAIL": ""}, JIRA_BOTH),
    "jira: no token": (JIRA, {"JIRA_API_TOKEN": ""}, JIRA_BOTH),
    "jira: a cloud id that is not one": (
        JIRA,
        {"JIRA_CLOUD_ID": "example"},
        "JIRA_CLOUD_ID must be the site's cloud id",
    ),
    "jira: a cloud id with a path": (
        JIRA,
        {"JIRA_CLOUD_ID": "11111111-2222-3333-4444-555555555555/../x"},
        "JIRA_CLOUD_ID must be the site's cloud id",
    ),
    "jira: a transition for no status": (JIRA, {"JIRA_TRANSITIONS": "=Resolve"}, TRANSITIONS),
    "jira: a status with no transition": (JIRA, {"JIRA_TRANSITIONS": "Resolved"}, TRANSITIONS),
    "jira: a status named twice": (
        JIRA,
        {"JIRA_TRANSITIONS": "Done=Finish; DONE=Close"},
        TRANSITIONS,
    ),
    "zendesk: no address": (ZENDESK, {"ZENDESK_URL": ""}, ZENDESK_ADDRESS),
    "zendesk: plain http": (
        ZENDESK,
        {"ZENDESK_URL": "http://example.zendesk.com"},
        ZENDESK_ADDRESS,
    ),
    "zendesk: another host": (
        ZENDESK,
        {"ZENDESK_URL": "https://example.zendesk.com.evil.example.test"},
        ZENDESK_ADDRESS,
    ),
    "zendesk: a space after the address": (
        ZENDESK,
        {"ZENDESK_URL": "https://example.zendesk.com "},
        ZENDESK_ADDRESS,
    ),
    "zendesk: no way to sign in": (ZENDESK, {"ZENDESK_OAUTH_TOKEN": ""}, ONE_WAY),
    "zendesk: two ways to sign in": (ZENDESK, CLIENT | {"ZENDESK_OAUTH_TOKEN": "x"}, ONE_WAY),
    "zendesk: a client with no secret": (ZENDESK, CLIENT | {"ZENDESK_CLIENT_SECRET": ""}, ONE_WAY),
    "zendesk: a secret with no client": (ZENDESK, CLIENT | {"ZENDESK_CLIENT_ID": ""}, ONE_WAY),
}


@pytest.mark.parametrize("mode", ["stdio", "http"])
@pytest.mark.parametrize("name", SETTINGS)
def test_settings_that_cannot_work_stop_both_servers_alike(
    name: str, mode: str, tmp_path: Path, keys_url: str
) -> None:
    usual, changes, words = SETTINGS[name]
    arguments, served = both_ways(mode, keys_url)
    scope_file = str(fitting(tmp_path, usual["TICKET_MCP_BACKEND"]))
    go, python = refusals(
        tmp_path, arguments, {"TICKET_MCP_SCOPES": scope_file} | served | usual | changes
    )
    assert go == python
    assert go == (2, "", f"error: {words}\n")
    assert not any(hidden in go[2] for hidden in HIDDEN)


@pytest.mark.parametrize("mode", ["stdio", "http"])
@pytest.mark.parametrize(
    ("usual", "problem"),
    [
        (JIRA, "users.alice.assignment_groups: not project keys: ['Service Desk']"),
        (ZENDESK, "users.alice.may_set_states: ['In Progress', 'On Hold'] (use hold, open, "),
    ],
    ids=["jira", "zendesk"],
)
def test_a_scope_file_of_the_wrong_shape_stops_both_servers_before_the_site_is_asked(
    usual: dict[str, str], problem: str, mode: str, tmp_path: Path, keys_url: str
) -> None:
    arguments, served = both_ways(mode, keys_url)
    settings = {"TICKET_MCP_SCOPES": str(scopes(tmp_path))} | served | usual
    # Were the site asked, it would be through this proxy, which is not there.
    settings["HTTPS_PROXY"] = f"http://127.0.0.1:{free_port()}"
    go, python = refusals(tmp_path, arguments, settings)
    assert go == python
    system = {"jira": "Jira", "zendesk": "Zendesk"}[usual["TICKET_MCP_BACKEND"]]
    assert go[:2] == (2, "")
    assert go[2].startswith(f"error: the scope file does not fit {system}:\n  ")
    assert problem in go[2]
    assert not any(hidden in go[2] for hidden in HIDDEN)


@pytest.mark.parametrize("mode", ["stdio", "http"])
@pytest.mark.parametrize(
    ("usual", "changes"),
    [
        (JIRA, {}),
        (ZENDESK, {}),
        (ZENDESK, CLIENT),
        # White space both servers drop: before the address, and a line end after it.
        (JIRA, {"JIRA_SITE_URL": " \thttps://example.atlassian.net\n"}),
        (ZENDESK, {"ZENDESK_URL": " https://example.zendesk.com\r\n"}),
    ],
    ids=[
        "jira",
        "zendesk",
        "zendesk with a client",
        "jira, with white space around the address",
        "zendesk, with white space around the address",
    ],
)
def test_a_site_that_cannot_be_reached_stops_both_servers_alike(
    usual: dict[str, str], changes: dict[str, str], mode: str, tmp_path: Path, keys_url: str
) -> None:
    """The scope file cannot be checked, so neither serves: a misspelled state in a risk
    rule would otherwise go unnoticed."""
    arguments, served = both_ways(mode, keys_url)
    backend = usual["TICKET_MCP_BACKEND"]
    settings = {"TICKET_MCP_SCOPES": str(fitting(tmp_path, backend))} | served | usual | changes
    # No request leaves this machine: the proxy both servers are told to use is not there.
    settings["HTTPS_PROXY"] = f"http://127.0.0.1:{free_port()}"
    go, python = refusals(tmp_path, arguments, settings)
    assert go == python
    system = {"jira": "Jira", "zendesk": "Zendesk"}[backend]
    assert go == (
        2,
        "",
        f"error: could not check the scope file against {system}: "
        "ticketing system unreachable (ConnectError)\n",
    )
