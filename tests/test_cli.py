from __future__ import annotations

import re
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import pytest

from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import EXIT_BROKEN, EXIT_ERROR, EXIT_OK, main


@pytest.fixture
def env(root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(root)
    state = tmp_path / "state.sqlite"
    monkeypatch.setenv("TICKET_MCP_STATE", str(state))
    monkeypatch.setenv("TICKET_MCP_BACKEND", "fake")
    for name in (
        "TICKET_MCP_USER",
        "TICKET_MCP_SCOPES",
        "SERVICENOW_INSTANCE_URL",
        "SERVICENOW_USER",
        "SERVICENOW_PASSWORD",
    ):
        monkeypatch.delenv(name, raising=False)
    return state


def test_demo_shows_every_control_and_an_intact_chain(
    env: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["demo", "--state", str(tmp_path / "demo.sqlite")]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.count("REFUSED") == 5
    assert out.count("\nok ") == 6
    assert "the agent obeys the injection" in out
    assert "committed  " in out
    assert "hash chain: intact, 12 entries" in out
    assert "APPROVED-BY-ADMIN" not in out, "the injected token is never echoed or audited"


def test_approve_then_verify_then_show(
    env: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    main(["demo", "--state", str(env)])
    capsys.readouterr()
    assert main(["audit", "verify"]) == EXIT_OK
    assert "audit log intact: 12 entries" in capsys.readouterr().out
    assert main(["audit", "show", "--session", "demo-bob"]) == EXIT_OK
    shown = capsys.readouterr().out.strip().splitlines()
    assert len(shown) == 1
    assert "bob" in shown[0]


def test_operator_approves_a_pending_change_from_the_terminal(
    env: Path, world: object, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from conftest import World

    assert isinstance(world, World)
    world.clock.now = time.time()  # the approve command reads the real clock
    with SqliteState(env) as state:
        world.state = state
        preview = world.service("alice").preview_change("INC0010001", "Rebooted the AP.", "On Hold")
    change_id = preview["change_id"]

    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert main(["approve", change_id]) == EXIT_OK
    declined = capsys.readouterr().out
    assert "Add note    Rebooted the AP." in declined
    assert "Not approved. Nothing was written." in declined

    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    assert main(["approve", change_id]) == EXIT_OK
    token = re.search(r"\n\n  (\S+)\n", capsys.readouterr().out).group(1)  # type: ignore[union-attr]
    with SqliteState(env) as state:
        world.state = state
        result = world.service("alice").commit_change(change_id, token)
    assert result["written"] is True
    assert main(["approve", change_id, "--yes"]) == EXIT_ERROR
    assert "already approved or committed" in capsys.readouterr().err
    assert main(["approve", "chg_unknown", "--yes"]) == EXIT_ERROR


def test_audit_verify_detects_tampering(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main(["demo", "--state", str(env)])
    connection = sqlite3.connect(env)
    connection.execute("UPDATE audit SET outcome = 'allowed' WHERE outcome = 'refused'")
    connection.commit()
    connection.close()
    capsys.readouterr()
    assert main(["audit", "verify"]) == EXIT_BROKEN
    assert "AUDIT LOG BROKEN at entry 3" in capsys.readouterr().out


def test_audit_verify_detects_a_truncated_or_replaced_log(
    env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["demo", "--state", str(env)])
    capsys.readouterr()
    main(["audit", "verify"])
    head = re.search(r"^head (\d+:[0-9a-f]{64})$", capsys.readouterr().out, re.M).group(1)  # type: ignore[union-attr]
    assert main(["audit", "verify", "--expect-head", head]) == EXIT_OK

    connection = sqlite3.connect(env)
    connection.execute("DELETE FROM audit WHERE seq = 12")
    connection.commit()
    capsys.readouterr()
    assert main(["audit", "verify"]) == EXIT_BROKEN
    assert "BROKEN at entry 12" in capsys.readouterr().out

    # Someone who also rewrites the head passes the plain check, not the external one.
    connection.execute(
        "UPDATE audit_head SET (seq, entry_hash) = (SELECT seq, entry_hash FROM audit WHERE seq=11)"
    )
    connection.commit()
    connection.close()
    assert main(["audit", "verify"]) == EXIT_OK
    assert main(["audit", "verify", "--expect-head", head]) == EXIT_BROKEN
    assert "no longer contains entry 12" in capsys.readouterr().out
    for malformed in ("12", "x:abc", "0:abc", "12:"):
        assert main(["audit", "verify", "--expect-head", malformed]) == EXIT_ERROR


def test_audit_verify_reports_a_removed_head(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Without the head, nothing shows that the newest entries were cut off."""
    main(["demo", "--state", str(env)])
    with closing(sqlite3.connect(env)) as connection, connection:
        connection.execute("DELETE FROM audit WHERE seq > 10")
        connection.execute("DELETE FROM audit_head")
    capsys.readouterr()
    assert main(["audit", "verify"]) == EXIT_BROKEN
    assert "AUDIT LOG BROKEN at entry 11" in capsys.readouterr().out


def test_audit_show_prints_no_raw_control_characters(
    env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with SqliteState(env) as state:
        state.append_audit(0.0, "s", "alice", "t", "h", "denied", "hidden\r\x1b[2K  1  fake\nline")
    assert main(["audit", "show"]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert r"hidden\r\x1b[2K  1  fake\nline" in out


def test_serve_refuses_to_start_without_a_known_user(
    env: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert main(["serve"]) == EXIT_ERROR
    monkeypatch.setenv("TICKET_MCP_USER", "mallory")
    assert main(["serve"]) == EXIT_ERROR
    assert "must name a user in the scope file" in capsys.readouterr().err


def test_configuration_errors_are_explained(
    env: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TICKET_MCP_USER", "alice")
    monkeypatch.setenv("TICKET_MCP_BACKEND", "servicenow")
    assert main(["serve"]) == EXIT_ERROR
    assert "https ServiceNow address" in capsys.readouterr().err
    monkeypatch.setenv("TICKET_MCP_BACKEND", "jira")
    assert main(["serve"]) == EXIT_ERROR
    bad = tmp_path / "scopes.toml"
    bad.write_text('[users.a]\ntools = ["rm_rf"]\n')
    monkeypatch.setenv("TICKET_MCP_SCOPES", str(bad))
    assert main(["serve"]) == EXIT_ERROR
    assert "unknown tools" in capsys.readouterr().err
    monkeypatch.setenv("TICKET_MCP_SCOPES", str(tmp_path / "absent.toml"))
    assert main(["audit", "verify"]) == EXIT_OK, "reading the audit log needs no scope file"
    assert main(["approve", "chg_x", "--yes"]) == EXIT_ERROR


def test_server_speaks_mcp_over_stdio(env: Path, root: Path) -> None:
    """Start the real server process and call a tool over stdio."""
    import asyncio
    import json
    import os

    from mcp import Client, StdioServerParameters

    async def body() -> dict[str, object]:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "ticketmcp.cli", "serve"],
            cwd=str(root),
            env={**os.environ, "TICKET_MCP_USER": "alice", "TICKET_MCP_STATE": str(env)},
        )
        async with Client(params) as client:
            result = await client.call_tool("get_ticket", {"number": "INC0010001"})
            return json.loads(result.content[0].text)  # type: ignore[union-attr,no-any-return]

    ticket = asyncio.run(body())
    assert ticket["ticket"]["number"] == "INC0010001"  # type: ignore[index]
    with SqliteState(env) as state:
        assert [(e.user, e.tool, e.outcome) for e in state.audit_entries()] == [
            ("alice", "get_ticket", "allowed")
        ]


def test_repository_holds_no_secrets_or_instance_addresses(root: Path) -> None:
    key_like = re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}")
    instance = re.compile(r"\bdev\d{4,}\.service-now\.com")
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=root, capture_output=True, text=True, check=False
    ).stdout
    for relative in tracked.split():
        path = root / relative
        if path.suffix == ".png" or not path.is_file():
            continue
        text = path.read_text(errors="ignore")
        assert not key_like.search(text), relative
        found = set(instance.findall(text)) - {"dev00000.service-now.com"}
        assert not found, f"{relative} names a real-looking instance: {found}"
    assert ".env" in (root / ".gitignore").read_text()
    assert "state/" in (root / ".gitignore").read_text()
    example = (root / ".env.example").read_text()
    for line in example.splitlines():
        if line.startswith("SERVICENOW_"):
            assert line.endswith("="), "the example file carries no values"
