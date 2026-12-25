"""The live check, against the stand-ins: it reads, never writes, and prints no text."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import httpx
import pytest
from test_jira import ENV as JIRA_ENV
from test_jira import Jira, done, required_field
from test_zendesk import CLIENT, Zendesk
from test_zendesk import ENV as ZENDESK_ENV

SCRIPT = Path(__file__).parents[1] / "scripts" / "live_check.py"
SCOPES = """
[users.alice]
tools = ["search_tickets", "get_ticket", "update_ticket"]
assignment_groups = [{groups}]
may_set_states = [{states}]
"""


def script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("live_check", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scopes(tmp_path: Path, groups: str, states: str) -> str:
    path = tmp_path / "scopes.toml"
    path.write_text(SCOPES.format(groups=groups, states=states), encoding="utf-8")
    return str(path)


def test_it_reads_jira_and_says_which_states_a_ticket_could_take(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    jira = Jira()
    jira.comments["ITS-1"] = [{"body": "secret note", "public": False}]
    jira.more_moves = [done("41", "Resolve", fields=required_field())]
    env = {**JIRA_ENV, "TICKET_MCP_SCOPES": scopes(tmp_path, '"ITS"', '"Waiting", "Done"')}
    assert script().main(env, httpx.MockTransport(jira.handle)) == 0
    shown = capsys.readouterr().out
    assert "to 'Waiting': possible" in shown
    assert "needs fields this server does not fill: Resolution" in shown
    assert "internal notes returned: yes" in shown
    assert "customer-visible comments returned: no" in shown
    assert not jira.writes()
    assert "secret note" not in shown
    assert "Printer" not in shown


def test_it_reads_zendesk(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    zendesk = Zendesk()
    zendesk.tickets = {1: zendesk.tickets[1]}
    env = {
        **ZENDESK_ENV,
        **CLIENT,
        "TICKET_MCP_SCOPES": scopes(tmp_path, '"Service Desk"', '"pending"'),
    }
    assert script().main(env, httpx.MockTransport(zendesk.handle)) == 0
    assert "live read checks passed" in capsys.readouterr().out
    assert not zendesk.writes()


def test_a_transition_list_that_cannot_be_read_is_a_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    jira = Jira()
    jira.fails["GET transitions"] = 403
    env = {**JIRA_ENV, "TICKET_MCP_SCOPES": scopes(tmp_path, '"ITS"', '"Waiting"')}
    assert script().main(env, httpx.MockTransport(jira.handle)) == 1
    assert "to 'Waiting': FAILED" in capsys.readouterr().out


def test_what_it_cannot_check_is_not_a_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    jira = Jira()
    jira.issues = {}
    env = {**JIRA_ENV, "TICKET_MCP_SCOPES": scopes(tmp_path, '"ITS"', "")}
    assert script().main(env, httpx.MockTransport(jira.handle)) == 1
    assert "NOT CHECKED" in capsys.readouterr().out
    assert script().main({**env, "TICKET_MCP_BACKEND": "fake"}) == 2
    assert script().main({**env, "JIRA_API_TOKEN": ""}) == 2
