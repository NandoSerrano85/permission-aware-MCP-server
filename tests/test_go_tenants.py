"""Several tenants on the Go server, beside the Python one: both serve the same two tenants
from the same database, as an ordinary role, and must keep them apart alike.

All data here is synthetic, and the "identity provider" is a key endpoint on this machine.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from conftest import ROOT
from test_go_protocol import GO
from test_go_remote import ACCEPT, COMMANDS, HOST, JSON, Post, Remote, keys_url
from test_state_contract import PG_URL, needs_postgres
from test_tenancy import (
    DRY_RUN,
    TENANTS,
    WRITE,
    Database,
    _bearer,
    _issuer,
    _scope_file,
    _settings,
    _url,
    database,
)

from ticketmcp.domain.audit import first_problem
from ticketmcp.domain.tenants import PER_TENANT, TenantConfigError, tenant_environment, tenant_names

__all__ = ["database", "keys_url"]  # fixtures

pytestmark = [
    pytest.mark.skipif(not GO, reason="TICKET_MCP_TEST_GO_SERVER is not set"),
    needs_postgres,
]


LOW_RISK = {"mode": "dry_run", "number": "INC0010003", "work_note": "Changed the toner."}


def settings(folder: Path, keys: str, database: Database) -> dict[str, str]:
    made = {
        "TICKET_MCP_TENANTS": ",".join(TENANTS),
        "TICKET_MCP_STATE_URL": database.url,
        "TICKET_MCP_STATE_SCHEMA": database.schema,
        "TICKET_MCP_STATE_OWNER_URL": PG_URL,
        # Unprefixed, as Remote would set them, they would be refused.
        "TICKET_MCP_PUBLIC_URL": "",
        "TICKET_MCP_ISSUER": "",
        "TICKET_MCP_JWKS_URL": "",
        "TICKET_MCP_SCOPES": "",
    }
    for tenant in TENANTS:
        scopes = _scope_file(folder, tenant)
        with scopes.open("a", encoding="utf-8") as file:
            file.write('\n[approvals]\nlow_risk_priorities = ["4 - Low"]\n')
        made |= _settings(
            tenant,
            TICKET_MCP_SCOPES=str(scopes),
            TICKET_MCP_BACKEND="fake",
            TICKET_MCP_PUBLIC_URL=_url(tenant),
            TICKET_MCP_ISSUER=_issuer(tenant),
            TICKET_MCP_JWKS_URL=keys,
            TICKET_MCP_APPROVAL_CLIENT_ID=f"{tenant}-page",
        )
    return made


@pytest.fixture
def servers(tmp_path: Path, keys_url: str, database: Database) -> Iterator[dict[str, Remote]]:
    env = settings(tmp_path, keys_url, database)
    made: dict[str, Remote] = {}
    try:
        for language in COMMANDS:
            made[language] = Remote(language, tmp_path / language, keys_url, env)
        yield made
    finally:
        for server in made.values():
            server.close()


def ask(server: Remote, post: Post) -> Any:
    connection = server.connect()
    try:
        return post.send(connection)
    finally:
        connection.close()


def call(server: Remote, tenant: str, bearer: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "update_ticket", "arguments": arguments},
    }
    headers = [HOST, JSON, ACCEPT, ("Authorization", f"Bearer {bearer}")]
    connection = server.connect()
    try:
        # Not Post, whose answers have their ids and tokens taken out.
        connection.request("POST", f"/t/{tenant}/mcp", json.dumps(message), dict(headers))
        response = connection.getresponse()
        text = response.read().decode()
        assert response.status == 200, text
    finally:
        connection.close()
    result = json.loads(text)["result"]
    return result.get("isError", False), result["content"][0]["text"]


def page(
    server: Remote, tenant: str, path: str, sub: str, body: dict[str, str] | None = None
) -> tuple[int, dict[str, Any]]:
    bearer = _bearer(tenant, sub, "tickets:approve", client=f"{tenant}-page")
    connection = server.connect()
    try:
        connection.request(
            "GET" if body is None else "POST",
            f"/t/{tenant}/approve/api{path}",
            None if body is None else json.dumps(body),
            {"Host": HOST[1], "Authorization": f"Bearer {bearer}", "Content-Type": JSON[1]},
        )
        response = connection.getresponse()
        text = response.read().decode()
        return response.status, json.loads(text)
    finally:
        connection.close()


def test_every_path_answers_alike_and_only_with_its_own_tenants_token(
    servers: dict[str, Remote],
) -> None:
    tokens = {
        "none": "",
        "acme's": _bearer("acme", "acme-alice"),
        "globex's": _bearer("globex", "globex-alice"),
        "acme's, from globex's issuer": _bearer("acme", "acme-alice", iss=_issuer("globex")),
        "acme's, for globex": _bearer("acme", "acme-alice", aud=_url("globex")),
        "nobody's at globex": _bearer("globex", "acme-alice"),
    }
    listing = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    known = "/.well-known/oauth-protected-resource"
    files = ("approve/config.json", "approve/app.js", "approve/api/overview")
    paths = [
        *(f"/t/{tenant}/{rest}" for tenant in TENANTS for rest in ("mcp", "mcp/", "approve")),
        *(f"{known}/t/{tenant}/mcp" for tenant in TENANTS),
        *(f"/t/{tenant}/{file}" for tenant in TENANTS for file in files),
        *("/mcp", "/approve", "/slack/actions", "/t/initech/mcp", "/t/acme/slack/actions"),
        *("/t/ACME/mcp", "/t//mcp", "/t/acme/../globex/mcp", f"{known}/mcp"),
        f"{known}/t/initech/mcp",
    ]
    opened = set()
    for whose, bearer in tokens.items():
        headers = [HOST, JSON, ACCEPT]
        if bearer:
            headers.append(("Authorization", f"Bearer {bearer}"))
        for path in paths:
            for method in ("GET", "POST"):
                endpoint = path.endswith("/mcp") and "well-known" not in path
                if method == "GET" and endpoint and bearer:
                    continue  # what a GET without a session gets is each library's own
                post = Post(listing if method == "POST" else b"", headers, method, path)
                said = {language: ask(server, post) for language, server in servers.items()}
                assert said["go"]["status"] == said["python"]["status"], (whose, post, said)
                if said["go"]["status"] in (200, 401, 403):
                    assert said["go"] == said["python"], (whose, post)
                if method == "POST" and path.endswith("/mcp") and said["go"]["status"] == 200:
                    opened.add((whose, path))
    assert opened == {
        ("acme's", "/t/acme/mcp"),
        ("globex's", "/t/globex/mcp"),
        ("nobody's at globex", "/t/globex/mcp"),  # and is offered nothing: see the comparison
    }


def test_a_redirect_keeps_the_query(servers: dict[str, Remote]) -> None:
    for path in ("/t/acme/mcp", "/.well-known/oauth-protected-resource/t/acme/mcp"):
        for server in servers.values():
            connection = server.connect()
            try:
                connection.request("GET", f"{path}/?a=b&c=%2F", headers={"Host": HOST[1]})
                response = connection.getresponse()
                to = urlsplit(response.getheader("Location") or "")
            finally:
                connection.close()
            assert (response.status, to.path, to.query) == (307, path, "a=b&c=%2F")


@pytest.mark.parametrize(("proposed", "approved"), [("go", "python"), ("python", "go")])
def test_a_change_passes_between_the_servers_and_never_between_the_tenants(
    servers: dict[str, Remote], database: Database, proposed: str, approved: str
) -> None:
    acme, globex = (_bearer(tenant, f"{tenant}-alice", WRITE) for tenant in TENANTS)
    failed, text = call(servers[proposed], "acme", acme, DRY_RUN)
    assert not failed, text
    change = json.loads(text)["change_id"]
    for server in servers.values():
        assert page(server, "globex", f"/changes/{change}", "globex-carol")[0] == 404
        assert page(server, "globex", "/overview", "globex-carol")[1]["queue"] == []
        assert len(page(server, "acme", "/overview", "acme-carol")[1]["queue"]) == 1
    status, shown = page(servers[approved], "acme", f"/changes/{change}", "acme-carol")
    assert status == 200, shown
    seen = {"fingerprint": shown["fingerprint"]}
    for server in servers.values():
        assert page(server, "globex", f"/changes/{change}", "globex-carol", seen)[0] == 404
    status, given = page(servers[approved], "acme", f"/changes/{change}", "acme-carol", seen)
    assert status == 200, given
    commit = {"mode": "commit", "change_id": change, "approval_token": given["token"]}
    refusals = {call(server, "globex", globex, commit) for server in servers.values()}
    assert len(refusals) == 1
    assert refusals.pop()[0] is True
    failed, text = call(servers[proposed], "acme", acme, commit)
    assert not failed, text

    with database.store("acme") as ours, database.store("globex") as theirs:
        logs = {"acme": ours.audit_snapshot(), "globex": theirs.audit_snapshot()}
    for entries, head in logs.values():
        assert first_problem(entries, head) is None
    assert "committed" in {e.outcome for e in logs["acme"][0]}
    assert "committed" not in {e.outcome for e in logs["globex"][0]}


def test_commands_for_one_tenant_say_and_do_the_same(
    tmp_path: Path, keys_url: str, database: Database, servers: dict[str, Remote]
) -> None:
    def same(changes: dict[str, str], *arguments: str) -> tuple[int, str]:
        said = {}
        for language, server in servers.items():
            before = dict(server.env)
            server.env.update({"TICKET_MCP_TENANTS": "", **changes})
            said[language] = server.run(*arguments)
            server.env = before
        assert said["go"] == said["python"], (changes, arguments)
        return said["go"]

    acme = {"TICKET_MCP_TENANT": "acme"}
    assert same(acme, "mode") == (0, "normal\n")
    # In the server's own environment, a command must say which of its tenants it is for.
    every = {"TICKET_MCP_TENANTS": ",".join(TENANTS)}
    assert same({**every, **acme}, "mode") == (0, "normal\n")
    for command in (("mode", "paused"), ("mode",), ("audit", "verify"), ("approve", "chg_1")):
        code, words = same(every, *command)
        assert (code, words.endswith("the tenant this is for: acme,globex\n")) == (2, True), words
    go, python = servers["go"], servers["python"]
    before = dict(go.env)
    go.env.update({"TICKET_MCP_TENANTS": "", **acme})
    assert go.run("mode", "paused")[0] == 0
    go.env = before
    assert same(acme, "mode") == (0, "paused\n")
    assert "1 entries" in same(acme, "audit", "verify")[1]
    assert same({"TICKET_MCP_TENANT": "globex"}, "mode") == (0, "normal\n")
    assert same({"TICKET_MCP_TENANT": "default"}, "mode") == (0, "normal\n")
    assert same({}, "mode") == (0, "normal\n")
    assert "0 entries" in same({"TICKET_MCP_TENANT": "globex"}, "audit", "verify")[1]
    for changes, arguments in (
        ({"TICKET_MCP_TENANT": "initech"}, ("mode",)),
        ({"TICKET_MCP_TENANT": "initech"}, ("approve", "chg_1")),
        ({"TICKET_MCP_TENANT": "Bad Name"}, ("mode",)),
        ({"TICKET_MCP_TENANT": "x" * 60}, ("audit", "verify")),
        ({**acme, "TICKET_MCP_STATE_URL": ""}, ("mode",)),
        ({**acme, "TICKET_MCP_SCOPES": "x"}, ("approve", "chg_1")),
        (acme, ("approve", "chg_1")),
        ({}, ("state", "add-tenant")),
        ({}, ("state", "add-tenant", "No_Good")),
        ({}, ("state", "migrate", "initech")),
    ):
        code, words = same(changes, *arguments)
        assert (code, words.startswith("error: ")) == (2, True), words
    # Only the owner adds one. Python also gives its driver's name for the code.
    for server in servers.values():
        before = dict(server.env)
        server.env["TICKET_MCP_STATE_OWNER_URL"] = database.url
        code, words = server.run("state", "add-tenant", "umbrella")
        server.env = before
        assert (code, words.startswith("error: cannot add the tenant: ")) == (2, True), words
        assert "42501" in words
    # Each adds one, and finds the one the other added.
    for first, second, name in ((go, python, "initech"), (python, go, "umbrella")):
        added = f"in schema {database.schema}\n"
        assert first.run("state", "add-tenant", name) == (0, f"tenant {name} added {added}")
        assert second.run("state", "add-tenant", name) == (
            0,
            f"tenant {name} was already there {added}",
        )


@pytest.mark.parametrize(("first", "second"), [("go", "python"), ("python", "go")])
def test_automatic_approval_is_switched_and_obeyed_for_one_tenant_alone(
    servers: dict[str, Remote], first: str, second: str
) -> None:
    def run(language: str, tenant: str, *arguments: str) -> str:
        server = servers[language]
        before = dict(server.env)
        server.env["TICKET_MCP_TENANT"] = tenant
        code, said = server.run(*arguments)
        server.env = before
        assert code == 0, said
        return said

    low = "automatic approval of low-risk changes"
    named = {"go": " of tenant acme", "python": ""}
    for switch, was in (("on", "off"), ("off", "on")):
        said = run(first, "acme", "auto-approve", switch)
        assert said.startswith(f"{low}{named[first]}: {was} -> {switch}. ")
        for language, server in servers.items():
            assert run(language, "acme", "auto-approve") == f"{switch}\n"
            assert run(language, "globex", "auto-approve") == "off\n"
            if language == second:
                for tenant in TENANTS:
                    bearer = _bearer(tenant, f"{tenant}-alice", WRITE)
                    refused, text = call(server, tenant, bearer, LOW_RISK)
                    assert not refused, text
                    preview = json.loads(text)
                    given = tenant == "acme" and switch == "on"
                    assert (preview["risk"], "approval_token" in preview) == ("low", given)
    for tenant in TENANTS:
        assert run("go", tenant, "reviews") == run("python", tenant, "reviews")


@pytest.mark.parametrize(
    "changes",
    [
        {"TICKET_MCP_TENANT": "acme"},
        {"TICKET_MCP_STATE_URL": ""},
        {"TICKET_MCP_TENANTS": "acme,ACME"},
        {"TICKET_MCP_TENANTS": "acme,acme"},
        {"TICKET_MCP_TENANTS": " , "},
        {"TICKET_MCP_USER": "alice"},
        {"SERVICENOW_USER": "x", "JIRA_EMAIL": "y"},
        {"TENANT_GLOBEX__TICKET_MCP_PUBLIC_URL": "http://127.0.0.1:8000/mcp"},
        {"TENANT_GLOBEX__TICKET_MCP_ISSUER": ""},
        {"TENANT_ACME__TICKET_MCP_SCOPES": ""},
        {"TENANT_ACME__TICKET_MCP_SCOPE": "x"},
        {"TENANT_ACME__SLACK_BOT_TOKEN": "x"},
        {"TICKET_MCP_TENANTS": "acme,initech"},
    ],
)
def test_settings_that_would_not_hold_stop_both_with_the_same_words(
    tmp_path: Path, keys_url: str, database: Database, changes: dict[str, str]
) -> None:
    import os
    import subprocess

    env = {
        "PATH": os.environ.get("PATH", ""),
        "LOGNAME": "operator",
        **settings(tmp_path, keys_url, database),
        **changes,
    }
    said = {}
    for language, command in COMMANDS.items():
        done = subprocess.run(
            [*command, "serve", "--http", "--port", "1"],
            env=env,
            cwd=tmp_path,
            capture_output=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        said[language] = (done.returncode, done.stderr)
    assert said["go"] == said["python"]
    assert said["go"][0] == 2


def test_both_give_a_tenant_the_same_settings_of_its_own() -> None:
    source = (ROOT / "internal/domain/tenants.go").read_text(encoding="utf-8")
    listed = source[source.index("var PerTenant") : source.index("var requiredOfTenants")]
    names = set(re.findall(r'"([A-Z0-9_]+)"', listed)) | {"TICKET_MCP_READ_ONLY"}
    assert "readOnlySetting," in listed
    assert names == PER_TENANT
    # What the comparison above takes for granted of the Python server.
    with pytest.raises(TenantConfigError):
        tenant_names(" , ")
    with pytest.raises(TenantConfigError):
        tenant_environment({"SERVICENOW_USER": "x"}, "acme")


def test_each_tenants_log_is_exported_and_signed_alike(
    servers: dict[str, Remote], tmp_path: Path
) -> None:
    """From PostgreSQL, and under the tenant's own name: one tenant's checkpoint is not of
    another's log, and both servers say so."""
    pair = list(servers.values())
    private, public = str(tmp_path / "a.pem"), str(tmp_path / "a.pub")
    # With several tenants and none selected: a key is nobody's in particular.
    made = pair[0].run("audit", "keygen", "--private-key", private, "--public-key", public)
    assert made[0] == 0, made
    for tenant in TENANTS:
        call(pair[0], tenant, _bearer(tenant, f"{tenant}-alice", f"{WRITE}"), DRY_RUN)
    files: dict[str, tuple[str, str]] = {}
    for tenant in TENANTS:
        said = {}
        for server in pair:
            server.env |= {"TICKET_MCP_TENANT": tenant, "TICKET_MCP_AUDIT_SIGNING_KEY": private}
            said[server.language] = [
                server.run("audit", "export"),
                server.run("audit", "export", "--format", "ocsf"),
                server.run("audit", "checkpoint"),
            ]
        # A checkpoint holds the second it was made in.
        for answers in said.values():
            code, text = answers[2]
            whole = json.loads(text)
            assert (code, whole["log"]) == (0, f"ticket-mcp/{tenant}")
            answers[2] = (code, whole["seq"], whole["head"], whole["key"])
        assert said["go"] == said["python"]
        code, export = said["go"][0]
        assert (code, len(export.splitlines()) >= 1) == (0, True), export
        log, signed = tmp_path / f"{tenant}.jsonl", tmp_path / f"{tenant}.json"
        log.write_text(export)
        signed.write_text(text)
        files[tenant] = (str(log), str(signed))
    one, two = TENANTS[:2]
    for server in pair:
        for name in ("TICKET_MCP_TENANT", "TICKET_MCP_AUDIT_SIGNING_KEY"):
            del server.env[name]
        given = ("audit", "verify", "--public-key", public, "--log", files[one][0], "--checkpoint")
        assert server.run(*given, files[one][1])[0] == 0
        code, answer = server.run(*given, files[two][1])
        assert code == 1, answer
        assert "AUDIT LOG BROKEN" in answer
