"""Use what a release is made of, the way the people who download it will.

    python scripts/smoke_release.py build/dist            # this system's archive and bundle
    python scripts/smoke_release.py --image <image>       # the container image

It checks the checksums, unpacks into a new folder, runs the sample session, and has a
change previewed over MCP and approved by a second process, all outside a checkout and with
a home folder of its own. Nothing but the standard library, and nothing is published.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Any

SYSTEMS = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}
PROCESSORS = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
TOOLS = ["get_ticket", "search_knowledge", "search_tickets", "update_ticket"]
CHANGE = {"mode": "dry_run", "number": "INC0010001", "work_note": "Looked at it."}


def check(right: bool, what: str) -> None:
    if not right:
        sys.exit(f"FAILED: {what}")
    print(f"ok: {what}")


def run(command: list[str], env: dict[str, str], cwd: Path, said: str = "") -> str:
    done = subprocess.run(  # noqa: S603 - the program under test
        command,
        env=env,
        cwd=cwd,
        input=said,
        capture_output=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    if done.returncode != 0:
        sys.exit(f"FAILED: {command} gave {done.returncode}\n{done.stdout}\n{done.stderr}")
    return done.stdout


def converse(command: list[str], env: dict[str, str], cwd: Path) -> dict[int, Any]:
    """One MCP session over stdio: the tools, and a change previewed. Answers by id."""
    initialize = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "smoke", "version": "1"},
    }
    update = {"name": "update_ticket", "arguments": CHANGE}
    asked: list[dict[str, Any]] = [
        {"id": 1, "method": "initialize", "params": initialize},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list"},
        {"id": 3, "method": "tools/call", "params": update},
    ]
    server = subprocess.Popen(  # noqa: S603 - the program under test
        command, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    assert server.stdin is not None
    assert server.stdout is not None
    answers: dict[int, Any] = {}
    for message in asked:
        server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
        server.stdin.flush()
        while "id" in message and message["id"] not in answers:
            line = server.stdout.readline()
            if not line:
                sys.exit(f"FAILED: {command} stopped, exit {server.wait(30)}")
            said = json.loads(line)
            if "id" in said:
                answers[said["id"]] = said
    server.stdin.close()
    check(server.wait(30) == 0, "the server stops when its client does")
    return answers


def use(command: list[str], env: dict[str, str], cwd: Path, approver: list[str]) -> None:
    """Preview over MCP, approve with another process, and check the log."""
    answers = converse([*command, "serve"], env, cwd)
    offered = sorted(tool["name"] for tool in answers[2]["result"]["tools"])
    check(offered == TOOLS, "the four tools are offered")
    preview = json.loads(answers[3]["result"]["content"][0]["text"])
    check(preview["written"] is False, "a change is previewed and not written")
    shown = run([*approver, "approve", preview["change_id"], "--yes"], env, cwd)
    check("One-time token" in shown, "another process finds the change and approves it")
    check("intact" in run([*approver, "audit", "verify"], env, cwd), "the audit log is intact")


def unpack(package: Path, folder: Path) -> None:
    folder.mkdir()
    if package.name.endswith(".tar.gz"):
        with tarfile.open(package) as archive:
            archive.extractall(folder, filter="data")
        return
    with zipfile.ZipFile(package) as archive:
        archive.extractall(folder)  # noqa: S202 - what this repository just built
        for name in archive.infolist():  # which extractall leaves out
            (folder / name.filename).chmod(name.external_attr >> 16)


def clean(home: Path) -> dict[str, str]:
    """The environment without anything of this server's or of a ticketing system."""
    kept = {k: v for k, v in os.environ.items() if not re.match("TICKET_|SERVICENOW|JIRA|ZEN", k)}
    return {**kept, "HOME": str(home), "USERPROFILE": str(home)}


def packages(dist: Path, work: Path) -> None:
    listed = [line.split("  ") for line in (dist / "SHA256SUMS").read_text().splitlines()]
    there = {path.name for path in dist.iterdir()} - {"SHA256SUMS"}
    check({name for _, name in listed} == there, "every file is in SHA256SUMS")
    right = all(
        hashlib.sha256((dist / name).read_bytes()).hexdigest() == digest for digest, name in listed
    )
    check(right, "every checksum is right")

    system = SYSTEMS[platform.system()]
    processor = PROCESSORS[platform.machine().lower()]
    program = "ticket-mcp.exe" if system == "windows" else "ticket-mcp"
    (archive,) = (p for p in dist.glob(f"*_{system}_{processor}.*") if p.suffix != ".json")
    print(f"-- {archive.name}")
    folder = work / "archive"
    unpack(archive, folder)
    command = [str(folder / program)]
    home = work / "home"
    home.mkdir()
    demo = run([*command, "demo", "--state", str(work / "demo.sqlite")], clean(home), folder)
    check("hash chain: intact" in demo, "the sample session runs")
    use(command, {**clean(home), "TICKET_MCP_USER": "alice"}, folder, command)
    check((home / ".ticketmcp" / "ticketmcp.sqlite").is_file(), "its state is in the home folder")

    if system == "windows":
        env = {**clean(home), "TICKET_MCP_AUDIT_SIGNING_KEY": str(home / "key.pem")}
        for asked in (["keygen", "--private-key", "a", "--public-key", "b"], ["checkpoint"]):
            done = subprocess.run(  # noqa: S603 - the program under test
                [*command, "audit", *asked],
                env=env,
                cwd=folder,
                capture_output=True,
                encoding="utf-8",
                timeout=120,
                check=False,
            )
            refused = done.returncode != 0 and "on Windows" in done.stderr
            check(refused, f"audit {asked[0]} is refused, as the README says")

    bundles = {"darwin": "macos", "windows": "windows"}
    if system not in bundles:
        return
    (bundle,) = dist.glob(f"*_{bundles[system]}.mcpb")
    print(f"-- {bundle.name}")
    folder = work / "bundle"
    unpack(bundle, folder)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    started = manifest["server"]["mcp_config"]
    # As the desktop app does it, for someone who changed no option.
    values = {f"user_config.{k}": v.get("default", "") for k, v in manifest["user_config"].items()}
    values["__dirname"] = str(folder)

    def fill(text: str) -> str:
        def value(found: re.Match[str]) -> str:
            given = values[found.group(1)]
            return str(given).lower() if isinstance(given, bool) else str(given)

        return re.sub(r"\$\{([\w.]+)\}", value, text)

    home = work / "home of the bundle"
    home.mkdir()
    env = {**clean(home), **{name: fill(text) for name, text in started["env"].items()}}
    command = [fill(started["command"])]
    check(started["args"] == ["serve"], "the bundle starts the server")
    use(command, env, work, command)


def image(name: str, work: Path) -> None:
    volume = f"ticket-mcp-smoke-{os.getpid()}"
    mount = f"type=volume,source={volume},target=/state"
    docker = ["docker", "run", "--rm", "-i", "--mount", mount]
    env = dict(os.environ)
    try:
        command = [*docker, "-e", "TICKET_MCP_USER=alice", name]
        use(command, env, work, [*docker, name])
        user = run(["docker", "image", "inspect", "-f", "{{.Config.User}}", name], env, work)
        check(user.strip() == "65532:65532", "it does not run as root")
    finally:
        subprocess.run(  # noqa: S603 - the volume made above
            ["docker", "volume", "rm", volume],  # noqa: S607
            capture_output=True,
            check=False,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", nargs="?", type=Path)
    parser.add_argument("--image")
    args = parser.parse_args()
    if (args.dist is None) == (args.image is None):
        parser.error("name either a folder or an image")
    with tempfile.TemporaryDirectory() as work:
        if args.image:
            image(args.image, Path(work))
        else:
            packages(args.dist.resolve(), Path(work))


if __name__ == "__main__":
    main()
