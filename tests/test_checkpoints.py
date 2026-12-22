"""Signed checkpoints, the JSON-lines export and its verifier, and the OCSF export."""

from __future__ import annotations

import base64
import itertools
import json
import os
import stat
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tests.test_cli import env  # noqa: F401
from ticketmcp import checkpoints
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import EXIT_BROKEN, EXIT_ERROR, EXIT_OK, main
from ticketmcp.domain.audit import GENESIS, chain_hash, first_broken_link
from ticketmcp.domain.audit_export import (
    API_ACTIVITY,
    ExportError,
    read_lines,
    to_line,
    to_ocsf,
)
from ticketmcp.domain.models import AuditEntry, AuditHead


@pytest.fixture
def keys(tmp_path: Path) -> tuple[Path, Path]:
    private, public = tmp_path / "audit.pem", tmp_path / "audit.pub"
    assert (
        main(["audit", "keygen", "--private-key", str(private), "--public-key", str(public)]) == 0
    )
    return private, public


@pytest.fixture
def demo(env: Path, capsys: pytest.CaptureFixture[str]) -> Path:  # noqa: F811
    assert main(["demo", "--state", str(env)]) == EXIT_OK
    capsys.readouterr()
    return env


def _checkpoint(
    private: Path, out: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Path:
    monkeypatch.setenv(checkpoints.KEY_ENV, str(private))
    assert main(["audit", "checkpoint", "--out", str(out)]) == EXIT_OK
    capsys.readouterr()
    return out


def _export(path: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> Path:
    capsys.readouterr()
    assert main(["audit", "export", *extra]) == EXIT_OK
    path.write_text(capsys.readouterr().out)
    return path


def _verify(*args: Path | str) -> int:
    return main(["audit", "verify", *(str(a) for a in args)])


def test_keygen_writes_a_private_key_only_its_owner_reads_and_never_replaces_one(
    keys: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    private, public = keys
    assert stat.S_IMODE(private.stat().st_mode) == 0o600
    assert isinstance(checkpoints.load_public_key(public), Ed25519PublicKey)
    before = private.read_bytes()
    assert main(
        ["audit", "keygen", "--private-key", str(private), "--public-key", str(public)]
    ) == (EXIT_ERROR)
    assert "exists; it is not replaced" in capsys.readouterr().err
    assert private.read_bytes() == before
    assert main(["audit", "keygen", "--private-key", str(private)]) == EXIT_ERROR


def test_a_checkpoint_verifies_against_the_live_log_and_its_export(
    demo: Path,
    keys: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    private, public = keys
    signed = _checkpoint(private, tmp_path / "cp.json", monkeypatch, capsys)
    assert checkpoints.parse(signed.read_text()).seq == 12

    assert _verify("--checkpoint", signed, "--public-key", public) == EXIT_OK
    out = capsys.readouterr().out
    assert "checkpoint cp.json: entry 12 matches" in out
    assert "audit log intact: 12 entries" in out

    export = _export(tmp_path / "log.jsonl", capsys)
    monkeypatch.setenv("TICKET_MCP_STATE", str(tmp_path / "gone.sqlite"))
    assert _verify("--log", export, "--checkpoint", signed, "--public-key", public) == EXIT_OK
    assert "audit log intact: 12 entries" in capsys.readouterr().out
    assert not (tmp_path / "gone.sqlite").exists(), "verifying an export needs no state"


def test_a_log_rewritten_from_the_start_keeps_a_valid_chain_but_fails_its_checkpoint(
    demo: Path,
    keys: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The attack the hash chain alone cannot show: an operator who rewrites every hash."""
    private, public = keys
    signed = _checkpoint(private, tmp_path / "cp.json", monkeypatch, capsys)
    entries = list(read_lines(_export(tmp_path / "log.jsonl", capsys).read_text().splitlines()))
    rewritten, prev = [], GENESIS
    for entry in entries:
        outcome = "allowed" if entry.outcome == "refused" else entry.outcome
        entry_hash = chain_hash(
            prev, entry.seq, entry.at, entry.session, entry.user, entry.tool,
            entry.args_hash, outcome, entry.detail,
        )  # fmt: skip
        rewritten.append(replace(entry, outcome=outcome, prev_hash=prev, entry_hash=entry_hash))
        prev = entry_hash
    assert first_broken_link(rewritten) is None, "the forged chain is internally consistent"
    forged = tmp_path / "forged.jsonl"
    forged.write_text("".join(to_line(e) + "\n" for e in rewritten))

    assert _verify("--log", forged) == EXIT_OK, "without a checkpoint the forgery passes"
    assert "add a checkpoint" in capsys.readouterr().out
    assert _verify("--log", forged, "--checkpoint", signed, "--public-key", public) == EXIT_BROKEN
    assert "entry 12 is not the one it signed: the log was rewritten" in capsys.readouterr().out


def test_an_export_cut_short_fails_an_older_checkpoint(
    demo: Path,
    keys: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    private, public = keys
    signed = _checkpoint(private, tmp_path / "cp.json", monkeypatch, capsys)
    lines = _export(tmp_path / "log.jsonl", capsys).read_text().splitlines()
    short = tmp_path / "short.jsonl"
    short.write_text("\n".join(lines[:9]) + "\n")
    assert _verify("--log", short) == EXIT_OK
    capsys.readouterr()
    assert _verify("--log", short, "--checkpoint", signed, "--public-key", public) == EXIT_BROKEN
    assert "the log ends at entry 9, before entry 12" in capsys.readouterr().out


def test_an_edited_checkpoint_or_one_from_another_key_is_caught(
    demo: Path,
    keys: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    private, public = keys
    signed = _checkpoint(private, tmp_path / "cp.json", monkeypatch, capsys)
    body = json.loads(signed.read_text())
    body["seq"] = 11
    body["head"] = json.loads(_export(tmp_path / "l.jsonl", capsys).read_text().splitlines()[10])[
        "entry_hash"
    ]
    edited = tmp_path / "edited.json"
    edited.write_text(json.dumps(body))
    assert _verify("--checkpoint", edited, "--public-key", public) == EXIT_BROKEN
    assert "CHECKPOINT edited.json IS FORGED OR ALTERED" in capsys.readouterr().out

    other_private, other_public = tmp_path / "other.pem", tmp_path / "other.pub"
    main(
        ["audit", "keygen", "--private-key", str(other_private), "--public-key", str(other_public)]
    )
    assert _verify("--checkpoint", signed, "--public-key", other_public) == EXIT_ERROR
    assert "was signed by key" in capsys.readouterr().err
    assert _verify("--checkpoint", signed) == EXIT_ERROR, "a checkpoint needs a key to check it"


def test_a_checkpoint_can_be_checked_without_this_package(
    keys: tuple[Path, Path],
) -> None:
    """The signed bytes are documented, so an auditor's own code can check them."""
    private, public = keys
    key = checkpoints.load_private_key(str(private))
    made = checkpoints.sign(key, "prod", AuditHead(7, "ab" * 32), 1_797_379_200.0)
    body = json.loads(made.to_json())
    signature = base64.b64decode(body.pop("signature"))
    message = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    loaded = serialization.load_pem_public_key(public.read_bytes())
    assert isinstance(loaded, Ed25519PublicKey)
    loaded.verify(signature, message)  # raises if it does not match
    assert body["made_at"] == "2026-12-16T00:00:00Z"


def test_a_broken_log_is_never_signed(
    demo: Path,
    keys: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sqlite3

    connection = sqlite3.connect(demo)
    connection.execute("UPDATE audit SET outcome = 'allowed' WHERE seq = 3")
    connection.commit()
    connection.close()
    monkeypatch.setenv(checkpoints.KEY_ENV, str(keys[0]))
    capsys.readouterr()
    assert main(["audit", "checkpoint"]) == EXIT_BROKEN
    captured = capsys.readouterr()
    assert "not signing it" in captured.err
    assert captured.out == ""


def test_an_empty_log_has_a_checkpoint_too(
    env: Path,  # noqa: F811
    keys: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    SqliteState(env).close()
    signed = _checkpoint(keys[0], tmp_path / "cp.json", monkeypatch, capsys)
    assert checkpoints.parse(signed.read_text()).head == GENESIS
    assert _verify("--checkpoint", signed, "--public-key", keys[1]) == EXIT_OK


def test_the_signing_key_must_be_private_ed25519_and_named(
    demo: Path,
    keys: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(checkpoints.KEY_ENV, raising=False)
    assert main(["audit", "checkpoint"]) == EXIT_ERROR
    assert checkpoints.KEY_ENV in capsys.readouterr().err

    os.chmod(keys[0], 0o640)
    monkeypatch.setenv(checkpoints.KEY_ENV, str(keys[0]))
    assert main(["audit", "checkpoint"]) == EXIT_ERROR
    assert "chmod 600" in capsys.readouterr().err

    rsa_key = tmp_path / "rsa.pem"
    rsa_key.write_bytes(
        rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(rsa_key, 0o600)
    monkeypatch.setenv(checkpoints.KEY_ENV, str(rsa_key))
    assert main(["audit", "checkpoint"]) == EXIT_ERROR
    assert "must be an Ed25519 key" in capsys.readouterr().err


def test_a_checkpoint_file_is_never_replaced(
    demo: Path,
    keys: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    signed = _checkpoint(keys[0], tmp_path / "cp.json", monkeypatch, capsys)
    before = signed.read_text()
    assert main(["audit", "checkpoint", "--out", str(signed)]) == EXIT_ERROR
    assert signed.read_text() == before


def test_a_partial_export_is_for_shipping_not_for_verifying(
    demo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    part = _export(tmp_path / "part.jsonl", capsys, "--after-seq", "10")
    assert [e.seq for e in read_lines(part.read_text().splitlines())] == [11, 12]
    assert _verify("--log", part) == EXIT_ERROR
    assert "starts at entry 11" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("{not json", "line 1 is not JSON"),
        ('{"seq": 1}', "line 1 is not an audit entry"),
    ],
)
def test_a_damaged_export_is_refused_with_its_line(text: str, reason: str) -> None:
    with pytest.raises(ExportError, match=reason):
        list(read_lines([text]))


def test_a_wrongly_typed_export_line_is_refused() -> None:
    entry = AuditEntry(1, 1.0, "s", "alice", "get_ticket", "h", "allowed", "d", GENESIS, "x")
    body = json.loads(to_line(entry))
    assert list(read_lines([json.dumps(body)])) == [entry]
    for field, value in (("seq", "1"), ("user", 7), ("at", "now")):
        with pytest.raises(ExportError, match="wrong type"):
            list(read_lines([json.dumps({**body, field: value})]))


@pytest.mark.parametrize(
    ("tool", "outcome", "activity", "status", "severity"),
    [
        ("get_ticket", "allowed", 2, 1, 1),
        ("search_tickets", "denied", 5, 2, 3),
        ("search_knowledge", "error", 5, 2, 4),
        ("update_ticket", "previewed", 3, 1, 1),
        ("update_ticket", "committing", 3, 99, 1),
        ("update_ticket", "committed", 3, 1, 1),
        ("approve", "approved", 99, 1, 1),
        ("approve", "refused", 99, 2, 3),
        ("approval-health", "alert", 99, 99, 3),
        ("mode", "changed", 99, 1, 1),
    ],
)
def test_each_entry_is_an_ocsf_api_activity_event(
    tool: str, outcome: str, activity: int, status: int, severity: int
) -> None:
    entry = AuditEntry(
        42,
        1_797_379_200.25,
        "sess-1",
        "alice",
        tool,
        "a" * 64,
        outcome,
        "detail",
        "p" * 64,
        "e" * 64,
    )
    event = to_ocsf(entry, "prod")
    required = {"category_uid", "class_uid", "activity_id", "type_uid", "severity_id", "time"}
    assert required | {"metadata", "actor", "api", "src_endpoint"} <= set(event)
    assert (event["category_uid"], event["class_uid"]) == (6, API_ACTIVITY)
    assert event["type_uid"] == 600300 + activity
    assert (event["activity_id"], event["status_id"], event["severity_id"]) == (
        activity, status, severity,
    )  # fmt: skip
    assert event["time"] == 1_797_379_200_250
    assert event["metadata"]["version"]
    assert event["metadata"]["product"]["vendor_name"]
    assert event["api"] == {"operation": tool, "request": {"uid": "prod:42"}}
    assert event["actor"]["user"] == {"name": "alice"}
    assert event["unmapped"]["prev_hash"] == "p" * 64
    assert event["unmapped"]["entry_hash"] == "e" * 64


def test_the_ocsf_export_is_one_event_per_line_and_carries_the_chain(
    demo: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(checkpoints.LOG_NAME_ENV, "helpdesk-prod")
    assert main(["audit", "export", "--format", "ocsf"]) == EXIT_OK
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(events) == 12
    assert {e["metadata"]["log_name"] for e in events} == {"helpdesk-prod"}
    chain = [(e["unmapped"]["prev_hash"], e["unmapped"]["entry_hash"]) for e in events]
    for (_, earlier), (prev, _) in itertools.pairwise(chain):
        assert prev == earlier
    assert "APPROVED-BY-ADMIN" not in json.dumps(events), "the injected token is never exported"


def test_a_checkpoint_names_a_printable_log() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    with pytest.raises(checkpoints.CheckpointError, match="printable"):
        checkpoints.sign(Ed25519PrivateKey.generate(), "a\nb", AuditHead(0, GENESIS), 0.0)


@pytest.mark.parametrize(
    "change",
    [
        {"format": "other/1"},
        {"seq": -1},
        {"seq": "12"},
        {"extra": 1},
    ],
)
def test_a_malformed_checkpoint_is_refused(change: dict[str, object]) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    made = checkpoints.sign(Ed25519PrivateKey.generate(), "prod", AuditHead(0, GENESIS), 0.0)
    body = {**json.loads(made.to_json()), **change}
    with pytest.raises(checkpoints.CheckpointError):
        checkpoints.parse(json.dumps(body))
    with pytest.raises(checkpoints.CheckpointError, match="not JSON"):
        checkpoints.parse("nope")


def test_unreadable_or_wrong_key_and_checkpoint_files_are_explained(
    demo: Path,
    keys: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "missing.pem"
    monkeypatch.setenv(checkpoints.KEY_ENV, str(missing))
    assert main(["audit", "checkpoint"]) == EXIT_ERROR
    assert "cannot be read" in capsys.readouterr().err

    garbage = tmp_path / "garbage.pem"
    garbage.write_text("not a key")
    os.chmod(garbage, 0o600)
    monkeypatch.setenv(checkpoints.KEY_ENV, str(garbage))
    assert main(["audit", "checkpoint"]) == EXIT_ERROR
    assert "not an unencrypted PEM private key" in capsys.readouterr().err

    signed = _checkpoint(keys[0], tmp_path / "cp.json", monkeypatch, capsys)
    for public, reason in (
        (missing, "cannot be read"),
        (garbage, "is not a PEM public key"),
        (keys[0], "is not a PEM public key"),
    ):
        assert _verify("--checkpoint", signed, "--public-key", public) == EXIT_ERROR
        assert reason in capsys.readouterr().err
    assert _verify("--checkpoint", missing, "--public-key", keys[1]) == EXIT_ERROR
    assert "cannot be read" in capsys.readouterr().err
    assert _verify("--checkpoint", garbage, "--public-key", keys[1]) == EXIT_ERROR
    assert "not JSON" in capsys.readouterr().err
    assert _verify("--log", missing) == EXIT_ERROR
    assert "cannot be read" in capsys.readouterr().err
    assert _verify("--log", garbage) == EXIT_ERROR
    assert "line 1 is not JSON" in capsys.readouterr().err
