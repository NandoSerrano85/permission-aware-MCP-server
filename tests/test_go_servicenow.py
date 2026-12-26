"""Both servers refuse ServiceNow settings that cannot work, with the same words.

Each case stops the server before it serves, so nothing is sent anywhere: the instance,
the accounts and the secrets here do not exist. What each server then sends to ServiceNow
is compared in ``evals/vectors.json``, which ``internal/adapters/servicenow`` replays.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from conftest import ROOT
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from test_go_remote import COMMANDS, GO, ISSUER, PUBLIC_URL, WAIT_SECONDS, scopes
from test_go_remote import keys_url as keys_url  # a fixture

pytestmark = pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set")

INSTANCE = "https://dev00000.service-now.com"
ACCOUNT = {"SERVICENOW_USER": "svc_user", "SERVICENOW_PASSWORD": "not-a-real-password"}
CLIENT = {
    "SERVICENOW_AUTH": "per-user",
    "SERVICENOW_CLIENT_ID": "client-0001",
    "SERVICENOW_CLIENT_SECRET": "not-a-real-secret",
    "SERVICENOW_JWT_KEY_ID": "key-1",
}
HIDDEN = ("not-a-real", "dev00000", "evil.example", "PRIVATE KEY")
ADDRESS = "SERVICENOW_INSTANCE_URL must be an https ServiceNow address"
BOTH = "SERVICENOW_USER and SERVICENOW_PASSWORD must both be set"
SHARED_TOO = (
    "SERVICENOW_AUTH=per-user calls ServiceNow as each person; unset SERVICENOW_USER and "
    "SERVICENOW_PASSWORD so no shared account is configured"
)
NO_ACCOUNT = "SERVICENOW_AUTH=per-user, but these users have no servicenow_user in the scope file: "


def pem(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, password: bytes | None = None
) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption(),
    )


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """Key files, by what is wrong with each."""
    folder = tmp_path_factory.mktemp("keys")
    good = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    contents = {
        "good": (pem(good), 0o600),
        "read only": (pem(good), 0o400),
        "open to the group": (pem(good), 0o640),
        "open to everyone": (pem(good), 0o604),
        "encrypted": (pem(good, b"not-a-real-passphrase"), 0o600),
        # Too short on purpose: both servers must refuse it.
        "short": (pem(rsa.generate_private_key(public_exponent=65537, key_size=1024)), 0o600),  # noqa: S505
        "a curve's": (pem(ec.generate_private_key(ec.SECP256R1())), 0o600),
        "not a key": (b"not a key\n", 0o600),
        "empty": (b"", 0o600),
        "public": (
            good.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
            0o600,
        ),
    }
    paths = {"missing": str(folder / "none.pem"), "a folder": str(folder), "unset": ""}
    for name, (data, mode) in contents.items():
        path = folder / f"{name.replace(' ', '-')}.pem"
        path.write_bytes(data)
        path.chmod(mode)
        paths[name] = str(path)
    return paths


def with_accounts(folder: Path, *names: str) -> Path:
    """The scope file of the remote tests, in which ``names`` have a ServiceNow account."""
    path = scopes(folder)
    text = path.read_text(encoding="utf-8")
    for name in names:
        assert f"[users.{name}]\n" in text
        text = text.replace(
            f"[users.{name}]\n", f'[users.{name}]\nservicenow_user = "{name}@example.com"\n'
        )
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
                "TICKET_MCP_BACKEND": "servicenow",
                "SERVICENOW_INSTANCE_URL": INSTANCE,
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


def same_refusal(folder: Path, arguments: list[str], settings: dict[str, str], words: str) -> None:
    go, python = refusals(folder, arguments, settings)
    assert go == python
    assert go == (2, "", f"error: {words}\n")
    assert not any(hidden in go[2] for hidden in HIDDEN)


SHARED = {
    "no address": ({"SERVICENOW_INSTANCE_URL": ""}, ADDRESS),
    "plain http": ({"SERVICENOW_INSTANCE_URL": "http://dev00000.service-now.com"}, ADDRESS),
    "another host": ({"SERVICENOW_INSTANCE_URL": "https://evil.example.test"}, ADDRESS),
    "a host that only starts like one": (
        {"SERVICENOW_INSTANCE_URL": "https://dev00000.service-now.com.evil.example.test"},
        ADDRESS,
    ),
    "the host as a user name": (
        {"SERVICENOW_INSTANCE_URL": "https://dev00000.service-now.com@evil.example.test"},
        ADDRESS,
    ),
    "no scheme": ({"SERVICENOW_INSTANCE_URL": "dev00000.service-now.com"}, ADDRESS),
    "no password": ({"SERVICENOW_PASSWORD": ""}, BOTH),
    "no user": ({"SERVICENOW_USER": ""}, BOTH),
    "neither": ({"SERVICENOW_USER": "", "SERVICENOW_PASSWORD": ""}, BOTH),
    "another way to sign in": (
        {"SERVICENOW_AUTH": "oauth"},
        "SERVICENOW_AUTH must be 'shared' or 'per-user'",
    ),
    "per-user in capitals": (
        {"SERVICENOW_AUTH": "Per-User"},
        "SERVICENOW_AUTH must be 'shared' or 'per-user'",
    ),
    "another backend": (
        {"TICKET_MCP_BACKEND": "snow"},
        "TICKET_MCP_BACKEND must be 'fake', 'servicenow', 'jira' or 'zendesk'",
    ),
    "the backend in capitals": (
        {"TICKET_MCP_BACKEND": "ServiceNow"},
        "TICKET_MCP_BACKEND must be 'fake', 'servicenow', 'jira' or 'zendesk'",
    ),
}


@pytest.mark.parametrize("mode", ["stdio", "http"])
@pytest.mark.parametrize("name", SHARED)
def test_a_shared_account_that_cannot_work_stops_both_servers_alike(
    name: str, mode: str, tmp_path: Path, keys_url: str
) -> None:
    changes, words = SHARED[name]
    settings = {"TICKET_MCP_SCOPES": str(scopes(tmp_path)), **ACCOUNT}
    if mode == "http":
        settings |= {
            "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
            "TICKET_MCP_ISSUER": ISSUER,
            "TICKET_MCP_JWKS_URL": keys_url,
        }
    else:
        settings["TICKET_MCP_USER"] = "alice"
    same_refusal(tmp_path, ["--http"] if mode == "http" else [], settings | changes, words)


PER_USER = {
    "a shared user too": ({"SERVICENOW_USER": "svc_user"}, "good", SHARED_TOO),
    "a shared password too": ({"SERVICENOW_PASSWORD": "not-a-real-password"}, "good", SHARED_TOO),
    "no key file": ({}, "unset", "SERVICENOW_JWT_KEY_FILE must name the server's private key file"),
    "a key file that is not there": ({}, "missing", "SERVICENOW_JWT_KEY_FILE cannot be read"),
    "a folder for a key file": ({}, "a folder", "SERVICENOW_JWT_KEY_FILE cannot be read"),
    "a key the group can read": (
        {},
        "open to the group",
        "SERVICENOW_JWT_KEY_FILE is readable by other users; run chmod 600 on it",
    ),
    "a key everyone can read": (
        {},
        "open to everyone",
        "SERVICENOW_JWT_KEY_FILE is readable by other users; run chmod 600 on it",
    ),
    "an encrypted key": (
        {},
        "encrypted",
        "SERVICENOW_JWT_KEY_FILE is not an unencrypted PEM private key",
    ),
    "a public key": ({}, "public", "SERVICENOW_JWT_KEY_FILE is not an unencrypted PEM private key"),
    "not a key": ({}, "not a key", "SERVICENOW_JWT_KEY_FILE is not an unencrypted PEM private key"),
    "an empty file": ({}, "empty", "SERVICENOW_JWT_KEY_FILE is not an unencrypted PEM private key"),
    "a short key": (
        {},
        "short",
        "SERVICENOW_JWT_KEY_FILE must hold an RSA key of 2048 bits or more",
    ),
    "a curve's key": (
        {},
        "a curve's",
        "SERVICENOW_JWT_KEY_FILE must hold an RSA key of 2048 bits or more",
    ),
    "another host": ({"SERVICENOW_INSTANCE_URL": "https://evil.example.test"}, "good", ADDRESS),
    "another host, and a key only its owner can read": (
        {"SERVICENOW_INSTANCE_URL": "https://evil.example.test"},
        "read only",
        ADDRESS,
    ),
    # The first thing wrong is the one named.
    "a shared account and no key": ({"SERVICENOW_USER": "svc_user"}, "unset", SHARED_TOO),
    "a bad key and a bad address": (
        {"SERVICENOW_INSTANCE_URL": ""},
        "short",
        "SERVICENOW_JWT_KEY_FILE must hold an RSA key of 2048 bits or more",
    ),
}


@pytest.mark.parametrize("mode", ["stdio", "http"])
@pytest.mark.parametrize("name", PER_USER)
def test_per_person_settings_that_cannot_work_stop_both_servers_alike(
    name: str, mode: str, tmp_path: Path, keys_url: str, keys: dict[str, str]
) -> None:
    changes, key, words = PER_USER[name]
    settings = {
        "TICKET_MCP_SCOPES": str(with_accounts(tmp_path, "alice", "bob", "robot")),
        "SERVICENOW_JWT_KEY_FILE": keys[key],
        **CLIENT,
    }
    if mode == "http":
        settings |= {
            "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
            "TICKET_MCP_ISSUER": ISSUER,
            "TICKET_MCP_JWKS_URL": keys_url,
        }
    else:
        settings["TICKET_MCP_USER"] = "alice"
    same_refusal(tmp_path, ["--http"] if mode == "http" else [], settings | changes, words)


def test_everyone_who_can_sign_in_needs_an_account_of_their_own(
    tmp_path: Path, keys_url: str, keys: dict[str, str]
) -> None:
    """Without one, a person's calls could only be made as somebody else."""
    remote = {
        "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
        "TICKET_MCP_ISSUER": ISSUER,
        "TICKET_MCP_JWKS_URL": keys_url,
    }
    base = {"SERVICENOW_JWT_KEY_FILE": keys["good"], **CLIENT}
    nobody = {**base, "TICKET_MCP_SCOPES": str(with_accounts(tmp_path))}
    same_refusal(tmp_path, ["--http"], nobody | remote, NO_ACCOUNT + "alice, bob, robot")
    # Over stdio the server is one person's, and only that person needs one.
    same_refusal(tmp_path, [], nobody | {"TICKET_MCP_USER": "bob"}, NO_ACCOUNT + "bob")
    some = {**base, "TICKET_MCP_SCOPES": str(with_accounts(tmp_path, "alice", "robot"))}
    same_refusal(tmp_path, ["--http"], some | remote, NO_ACCOUNT + "bob")
    same_refusal(tmp_path, [], some | {"TICKET_MCP_USER": "bob"}, NO_ACCOUNT + "bob")
    # A missing account is named before a missing key.
    del some["SERVICENOW_JWT_KEY_FILE"]
    same_refusal(tmp_path, ["--http"], some | remote, NO_ACCOUNT + "bob")


@pytest.mark.parametrize("missing", [n for n in CLIENT if n != "SERVICENOW_AUTH"])
@pytest.mark.parametrize("mode", ["stdio", "http"])
def test_the_go_server_does_not_start_without_the_whole_oauth_client(
    missing: str, mode: str, tmp_path: Path, keys_url: str, keys: dict[str, str]
) -> None:
    """The Python server starts, and then no call can be made: every one fails for it."""
    settings = {
        "TICKET_MCP_SCOPES": str(with_accounts(tmp_path, "alice", "bob", "robot")),
        "SERVICENOW_JWT_KEY_FILE": keys["good"],
        **CLIENT,
        missing: "",
    }
    if mode == "http":
        settings |= {
            "TICKET_MCP_PUBLIC_URL": PUBLIC_URL,
            "TICKET_MCP_ISSUER": ISSUER,
            "TICKET_MCP_JWKS_URL": keys_url,
        }
    else:
        settings["TICKET_MCP_USER"] = "alice"
    done = subprocess.run(
        [*COMMANDS["go"], "serve", *(["--http"] if mode == "http" else [])],
        env={
            "PATH": os.environ.get("PATH", ""),
            "TICKET_MCP_STATE": str(tmp_path / "state.sqlite"),
            "TICKET_MCP_BACKEND": "servicenow",
            "SERVICENOW_INSTANCE_URL": INSTANCE,
            **settings,
        },
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        timeout=WAIT_SECONDS,
        check=False,
    )
    assert (done.returncode, done.stdout) == (2, "")
    assert done.stderr == (
        "error: SERVICENOW_CLIENT_ID, SERVICENOW_CLIENT_SECRET and SERVICENOW_JWT_KEY_ID "
        "must all be set\n"
    )


@pytest.mark.parametrize("backend", ["jira", "zendesk"])
def test_a_backend_the_go_server_lacks_is_refused_not_served_with_samples(
    backend: str, tmp_path: Path
) -> None:
    done = subprocess.run(
        [*COMMANDS["go"], "serve"],
        env={
            "TICKET_MCP_USER": "alice",
            "TICKET_MCP_SCOPES": str(ROOT / "config/scopes.toml"),
            "TICKET_MCP_STATE": str(tmp_path / "state.sqlite"),
            "TICKET_MCP_BACKEND": backend,
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        timeout=WAIT_SECONDS,
        check=False,
    )
    assert done.returncode == 2
    assert "no Jira or Zendesk backend yet" in done.stderr
    assert not (tmp_path / "state.sqlite").exists()
