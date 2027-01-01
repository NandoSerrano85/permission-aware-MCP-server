"""Exports and signed checkpoints: what either server writes, the other must verify, and
both must say the same of a log, a key or a checkpoint that is not what it should be.

All data here is synthetic, and every key is made for its test.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, rsa
from test_go_port import Pair, call, pg_settings, settings, with_pair
from test_go_protocol import GO

from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.domain.audit import GENESIS, chain_hash
from ticketmcp.domain.audit_export import read_lines, to_line

pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

__all__ = ["pg_settings", "settings"]  # fixtures

LANGUAGES = ("go", "python")
KEY = "TICKET_MCP_AUDIT_SIGNING_KEY"


def same(pair: Pair, *arguments: str) -> tuple[int, str]:
    """What both say to one command: the same, but that Go names the log a checkpoint is of
    and says which entry the newest one is of."""
    code, said = pair.operate("go", *arguments)
    unnamed = re.sub(r"(checkpoint .*?) of the log .*?(,| matches)", r"\1\2", said)
    unnamed = re.sub(r"The newest checkpoint is of entry \d+\. .*\n", "", unnamed)
    assert (code, unnamed) == pair.operate("python", *arguments), arguments
    return code, unnamed


def made(pair: Pair, language: str, *arguments: str) -> str:
    code, said = pair.operate(language, *arguments)
    assert code == 0, said
    return said


async def logged(pair: Pair) -> None:
    """A log of both servers' entries, with text that JSON writes in more than one way."""
    for language in LANGUAGES:
        alice = await pair.servers[language].client("alice")
        await call(alice, "search_tickets", {"text": "wi-fi"})
        await call(alice, "get_ticket", {"number": 'INC"<é\u2028\U0001f600\u202e'})
        await call(alice, "drop_tables", {"why": "é"})
        assert pair.operate(language, "mode", "paused" if language == "go" else "normal")[0] == 0


def keys(pair: Pair, language: str, name: str = "audit") -> tuple[str, str]:
    private, public = str(pair.folder / f"{name}.pem"), str(pair.folder / f"{name}.pub")
    made(pair, language, "audit", "keygen", "--private-key", private, "--public-key", public)
    pair.settings[KEY] = private
    return private, public


def write(folder: Path, name: str, text: str | bytes) -> str:
    path = folder / name
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return str(path)


def test_both_export_the_same_bytes(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        await logged(pair)
        code, whole = pair.same("audit", "export")
        assert (code, len(whole.splitlines()) >= 8) == (0, True), whole
        for arguments in (
            ("--after-seq", "3"),
            ("--after-seq", "-1"),
            ("--after-seq", "999"),
            ("--format", "ocsf"),
            ("--format", "ocsf", "--log-name", 'prod "é" \U0001f600'),
            ("--format", "ocsf", "--after-seq", "5"),
            ("--format", "jsonl"),
        ):
            assert pair.same("audit", "export", *arguments)[0] == 0
        pair.settings["TICKET_MCP_AUDIT_LOG_NAME"] = "helpdesk"
        assert '"log_name": "helpdesk"' in pair.same("audit", "export", "--format", "ocsf")[1]

    with_pair(tmp_path, body)


@pytest.mark.parametrize("signer", LANGUAGES)
@pytest.mark.parametrize("maker", LANGUAGES)
def test_a_checkpoint_signed_by_either_verifies_with_both(
    tmp_path: Path, maker: str, signer: str
) -> None:
    async def body(pair: Pair) -> None:
        private, public = keys(pair, maker)
        assert os.stat(private).st_mode & 0o777 == 0o600
        empty = str(tmp_path / "empty.json")
        with SqliteState(tmp_path / "state.sqlite"):
            pass
        made(pair, signer, "audit", "checkpoint", "--out", empty)
        await logged(pair)
        # The signature is deterministic, so the files are the same to the byte.
        _, said = pair.same("audit", "checkpoint", "--log-name", "é\U0001f600")
        first = write(tmp_path, "first.json", said)
        assert pair.operate(signer, "mode", "paused")[0] == 0
        second = str(tmp_path / "second.json")
        said = made(pair, signer, "audit", "checkpoint", "--out", second)
        assert said.endswith(f"written to {second}\n")
        given = ("--public-key", public)
        for checkpoint in (empty, first, second):
            given = (*given, "--checkpoint", checkpoint)
        code, said = same(pair, "audit", "verify", *given)
        assert (code, said.count("matches, signed")) == (0, 3), said
        export = write(tmp_path, "log.jsonl", made(pair, signer, "audit", "export"))
        pair.settings["TICKET_MCP_STATE"] = str(tmp_path / "gone.sqlite")
        code, said = same(pair, "audit", "verify", "--log", export, *given)
        assert (code, said.count("matches, signed")) == (0, 3), said
        assert not (tmp_path / "gone.sqlite").exists()

    with_pair(tmp_path, body)


def rewritten(lines: list[str]) -> list[str]:
    """The attack the chain cannot show: one outcome changed, and every hash made again."""
    prev, out = GENESIS, []
    for entry in read_lines(lines):
        values: dict[str, Any] = json.loads(to_line(entry)) | {"prev_hash": prev}
        if entry.seq == 2:
            values["outcome"] = "allowed-by-nobody"
        prev = values["entry_hash"] = chain_hash(
            prev, *(values[n] for n in ("seq", "at", "session", "user", "tool")),
            values["args_hash"], values["outcome"], values["detail"],
        )  # fmt: skip
        out.append(json.dumps(values, ensure_ascii=False))
    return out


def test_both_say_the_same_of_a_log_that_was_tampered_with(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        _, public = keys(pair, "go")
        await logged(pair)
        signed = str(tmp_path / "cp.json")
        made(pair, "go", "audit", "checkpoint", "--out", signed)
        lines = made(pair, "go", "audit", "export").splitlines()
        given = ("--checkpoint", signed, "--public-key", public)
        for name, text, alone, checked in (
            ("whole", "\n".join(lines), 0, 0),
            ("spaced", "\r\n\r\n".join(lines) + "\r\n \u2003\n", 0, 0),
            ("rewritten", "\n".join(rewritten(lines)), 0, 1),
            ("cut short", "\n".join(lines[:4]), 0, 1),
            ("empty", "", 0, 1),
            ("edited", "\n".join(lines).replace("paused", "normal"), 1, 1),
            ("reordered", "\n".join([lines[0], lines[2], lines[1], *lines[3:]]), 1, 1),
            ("one left out", "\n".join([*lines[:2], *lines[3:]]), 1, 1),
            ("one twice", "\n".join([lines[0], *lines]), 1, 1),
            ("its start left out", "\n".join(lines[2:]), 2, 2),
            ("not JSON", "\n".join([*lines, "{"]), 2, 2),
            ("not an entry", '{"seq": 1}', 2, 2),
            ("a list", "[]", 2, 2),
            ("one more field", lines[0].replace("{", '{"more":1,', 1), 2, 2),
            ("a number as text", lines[0].replace('"seq":1', '"seq":"1"'), 2, 2),
            ("a number with a point", lines[0].replace('"seq":1', '"seq":1.0'), 2, 2),
            ("text as a number", lines[0].replace('"user":"alice"', '"user":7'), 2, 2),
        ):
            export = write(tmp_path, f"{name}.jsonl", text)
            code, said = same(pair, "audit", "verify", "--log", export)
            assert code == alone, (name, said)
            assert ("An export alone" in said) == (code == 0)
            assert same(pair, "audit", "verify", "--log", export, *given)[0] == checked, name
        head = json.loads(lines[-1])
        for expected, code in (
            (f"{head['seq']}:{head['entry_hash']}", 0),
            (f"{head['seq']}:{'0' * 64}", 1),
            ("junk", 2),
            ("", 0),
        ):
            export = str(tmp_path / "whole.jsonl")
            assert (
                same(pair, "audit", "verify", "--log", export, "--expect-head", expected)[0] == code
            )

    with_pair(tmp_path, body)


def test_both_say_the_same_of_a_checkpoint_that_is_not_right(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        _, public = keys(pair, "go")
        await logged(pair)
        text = made(pair, "go", "audit", "checkpoint")
        whole = json.loads(text)
        changes: dict[str, Callable[[dict[str, Any]], object]] = {
            "its number": lambda c: c.update(seq=c["seq"] - 1),
            "its number, below zero": lambda c: c.update(seq=-1),
            "its number, as text": lambda c: c.update(seq="1"),
            "its number, with a point": lambda c: c.update(seq=1.0),
            "its number, true": lambda c: c.update(seq=True),
            "its head": lambda c: c.update(head="0" * 64),
            "its log": lambda c: c.update(log="another"),
            "its time": lambda c: c.update(made_at="2020-01-01T00:00:00Z"),
            "its key": lambda c: c.update(key="0" * 16),
            "its format": lambda c: c.update(format="other/1"),
            "its format, a number": lambda c: c.update(format=1),
            "its signature": lambda c: c.update(signature="AAAA"),
            "its signature, empty": lambda c: c.update(signature=""),
            "its signature, not base64": lambda c: c.update(signature="%"),
            "its signature, in lines": lambda c: c.update(
                signature=c["signature"][:9] + "\n" + c["signature"][9:]
            ),
            "its signature, none": lambda c: c.update(signature=None),
            "one field more": lambda c: c.update(extra=1),
            "one field less": lambda c: c.pop("log"),
        }
        files = {
            "right": text,
            "right, on one line": json.dumps(whole),
            "nothing": "",
            "list": "[]",
        }
        for name, change in changes.items():
            altered = dict(whole)
            change(altered)
            files[name] = json.dumps(altered)
        codes = {}
        for name, content in files.items():
            given = ("--checkpoint", write(tmp_path, f"{name}.json", content))
            codes[name] = same(pair, "audit", "verify", *given, "--public-key", public)[0]
        assert {name for name, code in codes.items() if code == 0} == {
            "right",
            "right, on one line",
        }
        assert codes["its head"] == codes["its log"] == codes["its time"] == 1
        # One that is right does not stand in for one that is not, in either order.
        right, wrong = (str(tmp_path / f"{name}.json") for name in ("right", "its head"))
        for pairing in ((right, wrong), (wrong, right)):
            given = tuple(a for file in pairing for a in ("--checkpoint", file))
            assert same(pair, "audit", "verify", *given, "--public-key", public)[0] == 1
        assert same(pair, "audit", "verify", "--checkpoint", right)[0] == 2
        assert same(pair, "audit", "verify", "--checkpoint", "gone", "--public-key", public)[0] == 2
        _, other = keys(pair, "python", "other")
        code, said = same(pair, "audit", "verify", "--checkpoint", right, "--public-key", other)
        assert (code, "was signed by key" in said) == (2, True), said

    with_pair(tmp_path, body)


def pem(key: Any, form: Any, encryption: Any = None) -> bytes:
    data: bytes = key.private_bytes(
        serialization.Encoding.PEM, form, encryption or serialization.NoEncryption()
    )
    return data


def test_both_refuse_the_same_keys(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        private, public = keys(pair, "python")
        await logged(pair)
        signed = write(tmp_path, "cp.json", made(pair, "go", "audit", "checkpoint"))
        forms = serialization.PrivateFormat
        theirs = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        curve = ec.generate_private_key(ec.SECP256R1())
        ours = serialization.load_pem_private_key(Path(private).read_bytes(), password=None)
        lock = serialization.BestAvailableEncryption(os.urandom(12))
        for name, data in {
            "rsa": pem(theirs, forms.PKCS8),
            "rsa, its own form": pem(theirs, forms.TraditionalOpenSSL),
            "ec, its own form": pem(curve, forms.TraditionalOpenSSL),
            "locked": pem(ours, forms.PKCS8, lock),
            "rsa, locked": pem(theirs, forms.TraditionalOpenSSL, lock),
            "public": Path(public).read_bytes(),
            "nothing": b"",
            "text": b"not a key",
            "damaged": Path(private).read_bytes().replace(b"M", b"!"),
        }.items():
            file = Path(write(tmp_path, f"{name}.pem", data))
            file.chmod(0o600)
            pair.settings[KEY] = str(file)
            code, said = pair.same("audit", "checkpoint")
            assert (code, KEY in said) == (2, True), (name, said)
            if name != "public":
                given = ("--checkpoint", signed, "--public-key", str(file))
                assert same(pair, "audit", "verify", *given)[0] == 2, name
        rsa_public = theirs.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        given = ("--checkpoint", signed, "--public-key", write(tmp_path, "rsa.pub", rsa_public))
        assert "is not an Ed25519 public key" in same(pair, "audit", "verify", *given)[1]
        for setting in ("", str(tmp_path / "gone.pem"), str(tmp_path)):
            pair.settings[KEY] = setting
            assert pair.same("audit", "checkpoint")[0] == 2
        for mode in (0o640, 0o604, 0o620, 0o601):
            Path(private).chmod(mode)
            pair.settings[KEY] = private
            assert "chmod 600" in pair.same("audit", "checkpoint")[1]

    with_pair(tmp_path, body)


def test_both_never_replace_a_file_nor_sign_a_broken_log(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        private, public = keys(pair, "go")
        before = Path(private).read_bytes(), Path(public).read_bytes()
        new = str(tmp_path / "new")
        for one, two in ((private, new), (new, public), (private, public)):
            arguments = ("audit", "keygen", "--private-key", one, "--public-key", two)
            code, said = pair.same(*arguments)
            assert (code, "exists; it is not replaced" in said) == (2, True), said
            assert not Path(new).exists()
        assert pair.same("audit", "keygen", "--private-key", new)[0] == 2
        await logged(pair)
        taken = write(tmp_path, "taken.json", "kept")
        assert "is never replaced" in pair.same("audit", "checkpoint", "--out", taken)[1]
        assert Path(taken).read_text() == "kept"
        assert (Path(private).read_bytes(), Path(public).read_bytes()) == before
        for name in ("a\nb", "a\u202eb"):
            assert "printable" in pair.same("audit", "checkpoint", "--log-name", name)[1]
        with closing(sqlite3.connect(tmp_path / "state.sqlite")) as db, db:
            db.execute("DELETE FROM audit WHERE seq = 3")
        code, said = pair.same("audit", "checkpoint")
        assert (code, said) == (1, "AUDIT LOG BROKEN at entry 4: not signing it\n")

    with_pair(tmp_path, body)


TOO_LONG = "9" * 20  # for a number of 64 bits


def test_go_refuses_what_no_server_writes(tmp_path: Path) -> None:
    """Where the two differ on purpose. Go reads no number, text or key other than as it is
    written, so what it cannot hold it refuses. README.md, "The Go server", says each."""

    async def body(pair: Pair) -> None:
        _, public = keys(pair, "go")
        await logged(pair)
        whole = made(pair, "go", "audit", "export").splitlines()
        line = whole[0]
        at = re.search(r'"at":([0-9.]+)', line)
        assert at
        signed = json.loads(made(pair, "go", "audit", "checkpoint"))
        verify = ("audit", "verify", "--public-key", public)

        def codes(*arguments: str) -> tuple[int, int]:
            go, python = (pair.operate(language, *arguments)[0] for language in LANGUAGES)
            return go, python

        for name, text in {
            "a number too long": line.replace('"seq":1', f'"seq":{TOO_LONG}'),
            "a time, not a number": line.replace(at[1], "NaN"),
            "a time without end": line.replace(at[1], "1e999"),
            "a time, true": line.replace(at[1], "true"),
            "half a character": line.replace("alice", "\\ud800"),
            "a name twice": line.replace("{", '{"user":"alice",', 1),
            "too deep": line.replace('"alice"', "[" * 300 + "]" * 300),
        }.items():
            assert text != line, name
            export = write(tmp_path, "odd.jsonl", text)
            assert codes("audit", "verify", "--log", export)[0] == 2, name
        for name, text in {
            "a number too long": json.dumps(signed | {"seq": int(TOO_LONG)}),
            "half a character": json.dumps(signed | {"log": "\ud800"}),
        }.items():
            assert codes(*verify, "--checkpoint", write(tmp_path, "odd.json", text))[0] == 2, name
        # The same 64 bytes, spelt another way: the last digit has bits that no byte takes.
        digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        last = digits[digits.index(signed["signature"][-3]) ^ 1]
        respelt = signed | {"signature": signed["signature"][:-3] + last + "=="}
        given = ("--checkpoint", write(tmp_path, "respelt.json", json.dumps(respelt)))
        assert codes(*verify, *given) == (1, 0)
        for number in ("1_0", " 2 ", TOO_LONG):
            assert codes("audit", "export", "--after-seq", number) == (2, 0), number
        assert codes("audit", "verify", "--expect-head", f"{TOO_LONG}:{'0' * 64}") == (2, 1)

    with_pair(tmp_path, body)


def test_go_signs_no_log_that_is_not_there(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        keys(pair, "go")
        with SqliteState(tmp_path / "state.sqlite"):
            pass
        code, said = pair.operate("go", "audit", "checkpoint")
        assert code == 0
        assert said.endswith("warning: the log is empty, so this checkpoint matches every log\n")
        pair.settings["TICKET_MCP_STATE"] = str(tmp_path / "gone.sqlite")
        said = "error: there is no state file gone.sqlite, so there is no audit log\n"
        for action in ("checkpoint", "verify", "show", "export"):
            assert pair.operate("go", "audit", action) == (2, said)
        assert not (tmp_path / "gone.sqlite").exists()

    with_pair(tmp_path, body)


def test_both_sign_from_either_kind_of_state(tmp_path: Path, settings: dict[str, str]) -> None:
    async def body(pair: Pair) -> None:
        _, public = keys(pair, "go")
        await logged(pair)
        files = []
        for language in LANGUAGES:
            files.append(str(tmp_path / f"{language}.json"))
            made(pair, language, "audit", "checkpoint", "--out", files[-1])
        given = ("--checkpoint", files[0], "--checkpoint", files[1], "--public-key", public)
        code, said = same(pair, "audit", "verify", *given)
        assert (code, said.count("matches, signed")) == (0, 2), said
        assert pair.same("audit", "export")[0] == 0

    with_pair(tmp_path, body, settings)


def test_both_read_the_same_key_files(tmp_path: Path) -> None:
    async def body(pair: Pair) -> None:
        private, public = keys(pair, "python")
        await logged(pair)
        signed = write(tmp_path, "cp.json", made(pair, "python", "audit", "checkpoint"))
        both = Path(private).read_bytes() + Path(public).read_bytes()
        named = b"For the hourly job.\n" + both
        for name, data in {"both": both, "named": named, "marked": b"\xef\xbb\xbf" + both}.items():
            file = write(tmp_path, f"{name}.pem", data)
            Path(file).chmod(0o600)
            pair.settings[KEY] = file
            assert pair.same("audit", "checkpoint")[0] == 0, name
        der = base64.b64decode(b"".join(Path(private).read_bytes().splitlines()[1:-1])) + b"\0"
        lines = (
            b"-----BEGIN PRIVATE KEY-----",
            base64.b64encode(der),
            b"-----END PRIVATE KEY-----",
        )
        Path(pair.settings[KEY]).write_bytes(b"\n".join(lines) + b"\n")
        assert "is not an unencrypted PEM" in pair.same("audit", "checkpoint")[1]
        curve = ec.generate_private_key(ec.SECP256K1())
        for form in (
            serialization.PrivateFormat.PKCS8,
            serialization.PrivateFormat.TraditionalOpenSSL,
        ):
            Path(pair.settings[KEY]).write_bytes(pem(curve, form))
            code, said = pair.same("audit", "checkpoint")
            assert (code, "must be an Ed25519 key" in said) == (2, True), said
        for other in (ed448.Ed448PrivateKey.generate().public_key(), curve.public_key()):
            data = other.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            given = ("--checkpoint", signed, "--public-key", write(tmp_path, "o.pub", data))
            assert "is not an Ed25519 public key" in same(pair, "audit", "verify", *given)[1]
        pipe = tmp_path / "pipe"
        os.mkfifo(pipe)
        for language in LANGUAGES:
            with ThreadPoolExecutor() as pool:
                sent = pool.submit(pipe.write_bytes, Path(public).read_bytes())
                given = ("--checkpoint", signed, "--public-key", str(pipe))
                assert pair.operate(language, "audit", "verify", *given)[0] == 0, language
                sent.result(10)

    with_pair(tmp_path, body)
