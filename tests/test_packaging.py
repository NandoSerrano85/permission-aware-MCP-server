"""The Python package: its version and its samples. Releases are of the Go server, whose
metadata is tested in internal/release."""

from __future__ import annotations

import os
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest
from conftest import ROOT

import ticketmcp

PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def test_every_version_is_the_same() -> None:
    version = PROJECT["version"]
    assert ticketmcp.__version__ == version
    assert f"\n## {version}\n" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_the_packaged_sample_scopes_match_the_checkout() -> None:
    packaged = ROOT / "src/ticketmcp/samples/scopes.toml"
    assert packaged.read_bytes() == (ROOT / "config/scopes.toml").read_bytes()


def test_an_installed_copy_runs_from_any_folder(tmp_path: Path) -> None:
    """Outside a checkout, with blank options as an installer may pass them, the server
    uses the packaged samples and keeps its state under the home folder."""
    env = {
        **os.environ,
        "HOME": str(tmp_path),
        "TICKET_MCP_BACKEND": "",
        "TICKET_MCP_SCOPES": "",
        "PYTHONPATH": str(ROOT / "src"),
    }
    env.pop("TICKET_MCP_STATE", None)
    done = subprocess.run(
        [sys.executable, "-m", "ticketmcp", "demo", "--state", str(tmp_path / "d.sqlite")],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    done = subprocess.run(
        [sys.executable, "-m", "ticketmcp", "mode"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert (tmp_path / ".ticketmcp" / "ticketmcp.sqlite").exists()


@pytest.mark.skipif(not (ROOT / "dist").is_dir(), reason="no built wheel")
def test_a_built_wheel_carries_the_samples() -> None:
    wheels = sorted((ROOT / "dist").glob(f"ticketmcp-{PROJECT['version']}-*.whl"))
    if not wheels:
        pytest.skip("no wheel for this version")
    names = set(zipfile.ZipFile(wheels[-1]).namelist())
    assert {"ticketmcp/samples/tickets.json", "ticketmcp/samples/scopes.toml"} <= names
