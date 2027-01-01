"""Use what a release is made of, the way the people who download it will.

    python scripts/smoke_release.py build/dist            # this system's archive and bundle
    python scripts/smoke_release.py --image <image>       # the container image
    ... --commit <commit>                                 # also: it was made from this one

It checks the checksums, unpacks into a new folder, runs the sample session, and has a
change previewed over MCP, approved by a second process and then committed, all outside a
checkout and with a home folder of its own. Then it looks for each step in the audit log.
Nothing but the standard library, and nothing is published.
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
import threading
import zipfile
from pathlib import Path
from typing import Any, NamedTuple

SYSTEMS = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}
PROCESSORS = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
TOOLS = ["get_ticket", "search_knowledge", "search_tickets", "update_ticket"]
OPERATOR = "olive"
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


class Client:
    """One MCP session over stdio with a server that is given a minute to answer."""

    def __init__(self, command: list[str], env: dict[str, str], cwd: Path) -> None:
        self.command = command
        self.server = subprocess.Popen(  # noqa: S603 - the program under test
            command, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        self.asked = 0

    def send(self, message: dict[str, Any]) -> None:
        assert self.server.stdin is not None
        self.server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
        self.server.stdin.flush()

    def ask(self, method: str, params: dict[str, Any] | None = None) -> Any:
        assert self.server.stdout is not None
        self.asked += 1
        self.send({"id": self.asked, "method": method, "params": params or {}})
        slow = threading.Timer(60, self.server.kill)
        slow.start()
        try:
            for line in self.server.stdout:
                said = json.loads(line)
                if said.get("id") == self.asked:
                    check("result" in said, f"{method} is answered")
                    return said["result"]
        finally:
            slow.cancel()
        sys.exit(f"FAILED: {self.command} stopped or said nothing, exit {self.server.wait(30)}")

    def update(self, **arguments: str) -> Any:
        said = self.ask("tools/call", {"name": "update_ticket", "arguments": arguments})
        check(not said.get("isError"), f"update_ticket, {arguments['mode']}")
        return json.loads(said["content"][0]["text"])

    def leave(self) -> None:
        assert self.server.stdin is not None
        self.server.stdin.close()
        check(self.server.wait(30) == 0, "the server stops when its client does")


class Made(NamedTuple):
    """What a program has to say of itself. Without a commit it may be from any."""

    version: str
    commit: str


def use(
    command: list[str], env: dict[str, str], cwd: Path, approver: list[str], made: Made
) -> None:
    """Preview over MCP, approve with another process, commit, and look at the log."""
    said = run([*approver, "version"], env, cwd)
    start = f"ticket-mcp {made.version} ({made.commit}"
    check(said.startswith(start), f"it is {start.removeprefix('ticket-mcp ')}...: {said.strip()}")
    client = Client([*command, "serve"], env, cwd)
    about = {"name": "smoke", "version": "1"}
    hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": about}
    its = client.ask("initialize", hello)["serverInfo"]["version"]
    check(its == made.version, f"the server says it is {its}")
    client.send({"method": "notifications/initialized"})
    offered = sorted(tool["name"] for tool in client.ask("tools/list")["tools"])
    check(offered == TOOLS, "the four tools are offered")
    preview = client.update(**CHANGE)
    change = preview["change_id"]
    check(preview["written"] is False, "a change is previewed and not written")
    shown = run([*approver, "approve", change, "--yes"], env, cwd)
    token = re.search(r"One-time token.*\n\n +(\S+)\n", shown)
    check(token is not None, "another process finds the change and approves it")
    assert token is not None
    done = client.update(mode="commit", change_id=change, approval_token=token.group(1))
    check(done["written"] is True, "the change is written")
    client.leave()
    log = [line.split() for line in run([*approver, "audit", "show"], env, cwd).splitlines()]
    steps = [(line[3], line[5]) for line in log if change in line]
    expected = [("alice", step) for step in ("previewed", "committing", "committed")]
    expected.insert(1, (OPERATOR, "approved"))
    check(steps == expected, f"the audit log has each step and who took it: {steps}")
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
    """What a program needs of the environment, and nothing that could be a setting."""
    needed = ("PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR")
    kept = {k: v for k, v in os.environ.items() if k.upper() in (*needed, "TMPDIR", "TEMP", "TMP")}
    return {**kept, "HOME": str(home), "USERPROFILE": str(home), "LOGNAME": OPERATOR}


def packages(dist: Path, work: Path, processor: str, commit: str) -> None:
    listed = [line.split("  ") for line in (dist / "SHA256SUMS").read_text().splitlines()]
    there = {path.name for path in dist.iterdir()} - {"SHA256SUMS"}
    check({name for _, name in listed} == there, "every file is in SHA256SUMS")
    right = all(
        hashlib.sha256((dist / name).read_bytes()).hexdigest() == digest for digest, name in listed
    )
    check(right, "every checksum is right")

    system = SYSTEMS[platform.system()]
    program = "ticket-mcp.exe" if system == "windows" else "ticket-mcp"
    (archive,) = (p for p in dist.glob(f"*_{system}_{processor}.*") if p.suffix != ".json")
    print(f"-- {archive.name}")
    made = Made(archive.name.split("_")[1], commit)
    unpack(archive, work / "archive")
    (folder,) = (work / "archive").iterdir()
    check(archive.name.startswith(folder.name + "."), "it unpacks into a folder of its own")
    command = [str(folder / program)]
    home = work / "home"
    home.mkdir()
    demo = run([*command, "demo", "--state", str(work / "demo.sqlite")], clean(home), folder)
    check("hash chain: intact" in demo, "the sample session runs")
    use(command, {**clean(home), "TICKET_MCP_USER": "alice"}, folder, command, made)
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
    use(command, env, work, command, made)


def image(name: str, work: Path, commit: str) -> None:
    volume = f"ticket-mcp-smoke-{os.getpid()}"
    mount = f"type=volume,source={volume},target=/state"
    docker = ["docker", "run", "--rm", "-i", "--mount", mount]
    env = dict(os.environ)
    version = json.loads((Path(__file__).parents[1] / "server.json").read_text())["version"]
    try:
        command = [*docker, "-e", "TICKET_MCP_USER=alice", name]
        approver = [*docker, "-e", f"LOGNAME={OPERATOR}", name]
        use(command, env, work, approver, Made(version, commit))
        for root in ([], ["--user", "0"]):
            nobody = subprocess.run(  # noqa: S603 - the image under test
                [*docker, *root, name, "mode", "paused"],
                env=env,
                cwd=work,
                capture_output=True,
                encoding="utf-8",
                timeout=120,
                check=False,
            )
            refused = nobody.returncode == 2 and "LOGNAME" in nobody.stderr
            check(refused, f"an operator who gives no name is refused ({root or 'its own user'})")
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
    parser.add_argument("--commit", default="")
    here = PROCESSORS[platform.machine().lower()]
    # Python can be a program for another processor than the machine's own.
    parser.add_argument("--processor", default=here, choices=sorted(set(PROCESSORS.values())))
    args = parser.parse_args()
    if (args.dist is None) == (args.image is None):
        parser.error("name either a folder or an image")
    # Windows can hold on to a program for a moment after it has ended.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        if args.image:
            image(args.image, Path(work), args.commit)
        else:
            packages(args.dist.resolve(), Path(work), args.processor, args.commit)


if __name__ == "__main__":
    main()
