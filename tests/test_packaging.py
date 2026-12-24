"""The release metadata agrees with itself and with the code: package version, registry
entry, desktop bundle manifest, README ownership line and packaged samples."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest
from conftest import ROOT

import ticketmcp
from ticketmcp import cli
from ticketmcp.domain.models import TOOLS

PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
SERVER = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
BUNDLE = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))


def test_every_version_is_the_same() -> None:
    version = PROJECT["version"]
    assert ticketmcp.__version__ == version
    assert SERVER["version"] == version
    assert SERVER["packages"][0]["version"] == version
    assert BUNDLE["version"] == version
    assert f"\n## {version}\n" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_the_registry_entry_points_at_this_package() -> None:
    (package,) = SERVER["packages"]
    assert package["registryType"] == "pypi"
    assert package["identifier"] == PROJECT["name"]
    assert package["transport"] == {"type": "stdio"}
    assert len(SERVER["description"]) <= 100
    assert SERVER["name"].startswith("io.github.NandoSerrano85/")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"<!-- mcp-name: {SERVER['name']} -->" in readme, "PyPI ownership check"


def test_every_variable_offered_is_one_the_server_reads() -> None:
    documented = set(re.findall(r"^\s{4}([A-Z_]{6,})\b", cli.__doc__ or "", re.MULTILINE))
    documented |= {"SERVICENOW_INSTANCE_URL", "SERVICENOW_USER", "SERVICENOW_PASSWORD"}
    offered = {v["name"] for v in SERVER["packages"][0]["environmentVariables"]}
    assert offered <= documented
    secrets = {
        v["name"] for v in SERVER["packages"][0]["environmentVariables"] if v.get("isSecret")
    }
    assert secrets == {
        "SERVICENOW_PASSWORD",
        "JIRA_API_TOKEN",
        "ZENDESK_CLIENT_SECRET",
        "ZENDESK_OAUTH_TOKEN",
    }
    bundle_env = set(BUNDLE["server"]["mcp_config"]["env"])
    assert bundle_env <= documented


def test_the_bundle_manifest_is_complete() -> None:
    for field in ("manifest_version", "name", "version", "description", "author", "server"):
        assert BUNDLE[field], field
    assert BUNDLE["manifest_version"] == "0.4"
    assert BUNDLE["server"]["type"] == "uv"
    assert (ROOT / BUNDLE["server"]["entry_point"]).is_file()
    assert [tool["name"] for tool in BUNDLE["tools"]] == list(TOOLS)
    referenced = set(re.findall(r"\$\{user_config\.(\w+)\}", json.dumps(BUNDLE)))
    assert referenced == set(BUNDLE["user_config"])
    sensitive = {k for k, v in BUNDLE["user_config"].items() if v.get("sensitive")}
    assert sensitive == {
        "servicenow_password",
        "jira_api_token",
        "zendesk_client_secret",
        "zendesk_oauth_token",
    }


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
