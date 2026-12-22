"""Signed checkpoints of the audit log, so someone other than its operator can check it.

The hash chain shows an edit, but whoever runs the server could rewrite the whole chain.
A checkpoint records the newest entry's number and hash, signed with an Ed25519 key. Once
a copy is kept where the operator cannot change it, such as storage with a retention
lock or a timestamp authority's receipt, a rewritten or shortened log no longer matches
it. Checkpoints are signed, not entries, so a tool call never waits for a signature.

The signed bytes are the checkpoint's fields as canonical JSON (sorted keys, no spaces),
without the signature, so another implementation can check one without this package.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ticketmcp.domain.audit import GENESIS
from ticketmcp.domain.models import AuditEntry, AuditHead

FORMAT = "ticket-mcp-audit-checkpoint/1"
KEY_ENV = "TICKET_MCP_AUDIT_SIGNING_KEY"
LOG_NAME_ENV = "TICKET_MCP_AUDIT_LOG_NAME"
DEFAULT_LOG_NAME = "ticket-mcp"
_FIELDS = ("format", "head", "key", "log", "made_at", "seq", "signature")


class CheckpointError(ValueError):
    """A key or checkpoint that cannot be used, with the reason in words."""


@dataclass(frozen=True, slots=True)
class Checkpoint:
    """The audit log's newest entry at one moment, signed."""

    log: str
    seq: int
    head: str
    made_at: str
    key: str
    signature: str

    def signed_bytes(self) -> bytes:
        """What the signature covers."""
        return _canonical(self.log, self.seq, self.head, self.made_at, self.key)

    def to_json(self) -> str:
        """The checkpoint as it is written to a file."""
        body = {
            "format": FORMAT,
            "head": self.head,
            "key": self.key,
            "log": self.log,
            "made_at": self.made_at,
            "seq": self.seq,
            "signature": self.signature,
        }
        return json.dumps(body, indent=2, sort_keys=True) + "\n"


def _canonical(log: str, seq: int, head: str, made_at: str, key: str) -> bytes:
    body = {"format": FORMAT, "head": head, "key": key, "log": log, "made_at": made_at, "seq": seq}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def key_id(public: Ed25519PublicKey) -> str:
    """A short name for a public key: the first 16 hex digits of its SHA-256."""
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def sign(private: Ed25519PrivateKey, log: str, head: AuditHead, now: float) -> Checkpoint:
    """A checkpoint of ``head``, made at ``now``."""
    if not log or not log.isprintable():
        raise CheckpointError("the log name must be printable text")
    made_at = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    key = key_id(private.public_key())
    message = _canonical(log, head.seq, head.entry_hash, made_at, key)
    signature = base64.b64encode(private.sign(message)).decode("ascii")
    return Checkpoint(log, head.seq, head.entry_hash, made_at, key, signature)


def signed_by(checkpoint: Checkpoint, public: Ed25519PublicKey) -> bool:
    """Whether ``public`` made this checkpoint's signature over its fields."""
    if checkpoint.key != key_id(public):
        return False
    try:
        public.verify(
            base64.b64decode(checkpoint.signature, validate=True), checkpoint.signed_bytes()
        )
    except (InvalidSignature, binascii.Error, ValueError):
        return False
    return True


def parse(text: str) -> Checkpoint:
    """Read a checkpoint file. Its signature is not checked here; see ``signed_by``."""
    try:
        body = json.loads(text)
    except ValueError:
        raise CheckpointError("it is not JSON") from None
    if not isinstance(body, dict) or set(body) != set(_FIELDS):
        raise CheckpointError(f"it must hold exactly these fields: {', '.join(_FIELDS)}")
    if body["format"] != FORMAT:
        raise CheckpointError(f"its format is not {FORMAT}")
    seq = body["seq"]
    strings = [body[name] for name in ("head", "key", "log", "made_at", "signature")]
    if type(seq) is not int or seq < 0 or not all(isinstance(s, str) for s in strings):
        raise CheckpointError("seq must be a whole number and the other fields text")
    return Checkpoint(
        body["log"], seq, body["head"], body["made_at"], body["key"], body["signature"]
    )


def against_log(checkpoint: Checkpoint, entries: Sequence[AuditEntry]) -> str | None:
    """Why ``entries`` do not contain the entry this checkpoint signed, or ``None``.

    ``entries`` must start at entry 1, as a full export or the state store gives them.
    """
    if checkpoint.seq == 0:
        return None if checkpoint.head == GENESIS else "it signs an empty log with a non-empty head"
    if len(entries) < checkpoint.seq:
        last = entries[-1].seq if entries else 0
        return (
            f"the log ends at entry {last}, before entry {checkpoint.seq} that it signed: "
            "entries were removed"
        )
    entry = entries[checkpoint.seq - 1]
    if entry.seq != checkpoint.seq or entry.entry_hash != checkpoint.head:
        return f"entry {checkpoint.seq} is not the one it signed: the log was rewritten"
    return None


def load_private_key(path: str) -> Ed25519PrivateKey:
    """The Ed25519 key checkpoints are signed with, from a PEM file only its owner reads.

    Raises:
        CheckpointError: if the file is missing, readable by other users, or not an
            unencrypted Ed25519 private key in PEM form.
    """
    if not path:
        raise CheckpointError(f"{KEY_ENV} must name the checkpoint signing key file")
    file = Path(path)
    try:
        mode = file.stat().st_mode
        data = file.read_bytes()
    except OSError:
        raise CheckpointError(f"{KEY_ENV} cannot be read") from None
    if os.name == "posix" and stat.S_IMODE(mode) & 0o077:
        raise CheckpointError(f"{KEY_ENV} is readable by other users; run chmod 600 on it")
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError):
        raise CheckpointError(f"{KEY_ENV} is not an unencrypted PEM private key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise CheckpointError(f"{KEY_ENV} must be an Ed25519 key; make one with `audit keygen`")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    """An Ed25519 public key from a PEM file."""
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except OSError:
        raise CheckpointError(f"the public key {path.name} cannot be read") from None
    except (ValueError, TypeError):
        raise CheckpointError(f"{path.name} is not a PEM public key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise CheckpointError(f"{path.name} is not an Ed25519 public key")
    return key


def write_key_pair(private_path: Path, public_path: Path) -> str:
    """Make a key pair: the private key readable by its owner only. Returns the key id.

    Refuses to replace a file that exists, so a key in use is never lost.
    """
    for path in (private_path, public_path):
        if path.exists():
            raise CheckpointError(f"{path.name} exists; it is not replaced")
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as out:
        out.write(private_pem)
    public_path.write_bytes(public_pem)
    return key_id(private.public_key())
