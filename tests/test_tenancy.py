"""Tenants: one server, several customers, and nothing of one visible to another.

The PostgreSQL tests connect as an ordinary role, as a deployment must: row-level
security does not apply to the superuser the scratch database offers. All data here is
synthetic.
"""

from __future__ import annotations

import argparse
import secrets
import tomllib
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient
from test_remote import KEY, META, token
from test_state_contract import PG_URL, _connect, _pending, needs_postgres

from ticketmcp import cli
from ticketmcp.adapters.state_postgres import (
    SCHEMA_VERSION,
    PostgresState,
    StateUnavailableError,
    _script,
    add_tenant,
    migrate,
)
from ticketmcp.cli import main
from ticketmcp.domain.audit import first_problem
from ticketmcp.domain.models import SearchCursor
from ticketmcp.domain.tenants import (
    PER_TENANT,
    TenantConfigError,
    tenant_environment,
    tenant_names,
)
from ticketmcp.remote import RemoteConfig, RemoteConfigError

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Database:
    """A migrated schema with two tenants, and the URL an ordinary role connects with."""

    schema: str
    url: str

    def store(self, tenant: str) -> PostgresState:
        return PostgresState(self.url, self.schema, tenant=tenant, timeout_seconds=5)


@pytest.fixture
def database() -> Iterator[Database]:
    schema, role = f"t_{secrets.token_hex(6)}", f"r_{secrets.token_hex(5)}"
    with _connect() as conn:
        conn.execute(f"CREATE ROLE {role} NOLOGIN")
    try:
        migrate(PG_URL, schema, grant_to=role)
        for tenant in ("acme", "globex"):
            assert add_tenant(PG_URL, tenant, schema)
        separator = "&" if "?" in PG_URL else "?"
        yield Database(schema, f"{PG_URL}{separator}options=-c%20role%3D{role}")
    finally:
        with _connect() as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")
            conn.execute(f"DROP OWNED BY {role}")
            conn.execute(f"DROP ROLE {role}")


def _fill(store: PostgresState) -> None:
    """One of everything a tenant keeps, under keys another tenant may use too."""
    store.add_pending(_pending("chg_1"))
    store.add_cursor(SearchCursor("k", "alice", "b", 1, 1.0, 2_000.0))
    store.set_setting("mode", "paused")
    store.set_setting("auto_approve", "on")
    store.add_approval("chg_1", "carol", 3.0)
    store.note_shown("chg_1", "carol", "terminal", "normal", 20, 3.0)
    store.count_calls([("user:alice", 5)], 0.0, 0.0)
    store.hold("account:shared", 5.0)
    store.append_audit(1.0, "s", "alice", "get_ticket", "h", "allowed", "mine")


@needs_postgres
def test_nothing_one_tenant_keeps_is_seen_or_changed_by_another(database: Database) -> None:
    with database.store("acme") as acme, database.store("globex") as globex:
        _fill(acme)

        assert globex.get_pending("chg_1") is None
        assert not globex.approve("chg_1", "hash", 100.0, "mallory")
        assert not globex.mark_used("chg_1", 4.0)
        assert not globex.record_outcome("chg_1", "{}")
        assert globex.open_changes(0.0) == []
        assert globex.get_cursor("k") is None
        assert globex.get_mode() == "normal"
        assert globex.get_setting("auto_approve") is None
        assert globex.approvals("chg_1") == []
        assert globex.reviews(0.0) == []
        assert globex.call_counts(0.0) == {}
        assert globex.held_until("account:shared") is None
        assert globex.audit_entries() == []
        assert globex.audit_counts(0.0, 60) == []
        assert globex.purge_pending(10_000.0) == 0
        assert globex.purge_cursors(10_000.0) == 0
        assert globex.purge_reviews(10_000.0) == 0

        # The same ids, users and settings are globex's own to use.
        _fill(globex)
        assert globex.approve("chg_1", "hash", 100.0, "dana")

        mine = acme.get_pending("chg_1")
        assert mine is not None
        assert (mine.approved_by, mine.used_at) == (None, None)
        assert acme.approvals("chg_1") == ["carol"]
        assert acme.call_counts(0.0) == {"user:alice": 1}
        # Each tenant's audit log is a chain of its own, from entry 1.
        for store in (acme, globex):
            entries, head = store.audit_snapshot()
            assert [(e.seq, e.detail) for e in entries] == [(1, "mine")]
            assert head is not None
            assert head.seq == 1
            assert first_problem(entries, head) is None


@needs_postgres
def test_row_level_security_holds_for_a_query_that_forgets_the_tenant(database: Database) -> None:
    import psycopg

    with database.store("acme") as acme:
        _fill(acme)
    with psycopg.connect(database.url, autocommit=True) as conn:
        conn.execute(f"SET search_path TO {database.schema}")
        # No tenant named: nothing is visible, and nothing can be added.
        assert conn.execute("SELECT count(*) FROM pending").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM audit").fetchone() == (0,)
        with pytest.raises(psycopg.Error):
            conn.execute("INSERT INTO settings (key, value) VALUES ('mode', 'normal')")

        conn.execute("SELECT set_config('ticketmcp.tenant', 'globex', false)")
        assert conn.execute("SELECT count(*) FROM pending").fetchone() == (0,)
        assert conn.execute("UPDATE pending SET state = 'Closed'").rowcount == 0
        assert conn.execute("DELETE FROM pending").rowcount == 0
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "INSERT INTO settings (key, value, tenant) VALUES ('mode', 'normal', 'acme')"
            )


@needs_postgres
def test_every_table_of_tenant_data_has_forced_row_level_security(database: Database) -> None:
    with _connect() as conn:
        tables = conn.execute(
            "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, EXISTS ("
            "  SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant'"
            "), EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid) "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = %s AND c.relkind = 'r'",
            (database.schema,),
        ).fetchall()
    unguarded = sorted(name for name, *flags in tables if not all(flags))
    # A new table must either be fenced, or be added here with a reason.
    assert unguarded == ["schema_version"], "schema_version holds no tenant's data"
    assert len(tables) == 10


@needs_postgres
def test_a_role_above_row_level_security_cannot_serve_tenants(database: Database) -> None:
    with pytest.raises(StateUnavailableError, match="bypasses row-level security"):
        PostgresState(PG_URL, database.schema, tenant="acme", timeout_seconds=5)
    # Nor the default tenant, once there are others in the same database.
    with pytest.raises(StateUnavailableError, match="bypasses row-level security"):
        PostgresState(PG_URL, database.schema, timeout_seconds=5)


@needs_postgres
def test_a_tenant_added_while_the_server_runs_is_kept_apart() -> None:
    """The check at startup is not enough: ``state add-tenant`` can run beside the server."""
    schema = f"t_{secrets.token_hex(6)}"
    migrate(PG_URL, schema)
    try:
        # A superuser, which one tenant alone may be served with.
        with PostgresState(PG_URL, schema, timeout_seconds=5) as running:
            running.append_audit(1.0, "s", "alice", "get_ticket", "h", "allowed", "alone")
            assert add_tenant(PG_URL, "acme", schema)
            for act in (
                lambda: running.get_pending("chg_acme"),
                lambda: running.mark_used("chg_acme", 1.0),
                lambda: running.append_audit(2.0, "s", "alice", "t", "h", "allowed", "d"),
                running.audit_snapshot,
            ):
                with pytest.raises(StateUnavailableError, match="bypasses row-level security"):
                    act()
    finally:
        with _connect() as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


@needs_postgres
def test_a_tenant_that_was_never_added_is_refused(database: Database) -> None:
    with pytest.raises(StateUnavailableError, match="state add-tenant initech"):
        database.store("initech")
    with pytest.raises(TenantConfigError):
        database.store("Acme'; --")
    assert add_tenant(PG_URL, "initech", database.schema)
    assert not add_tenant(PG_URL, "initech", database.schema), "adding twice changes nothing"
    with database.store("initech") as initech:
        assert initech.append_audit(1.0, "s", "u", "get_ticket", "h", "allowed", "").seq == 1


@needs_postgres
def test_existing_state_becomes_the_default_tenants_and_its_chain_goes_on() -> None:
    import psycopg
    from psycopg import sql

    schema = f"t_{secrets.token_hex(6)}"
    try:
        with psycopg.connect(PG_URL, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            for name in (
                "001_initial.sql",
                "002_commit_outcome.sql",
                "003_rate_limits.sql",
                "004_approval_levels.sql",
                "005_audit_by_time.sql",
                "006_reviews.sql",
            ):
                conn.execute(_script(name, schema=schema))
            # A version 6 server's rows, with one audit entry at the head.
            from ticketmcp.domain.audit import GENESIS, chain_hash

            first = chain_hash(GENESIS, 1, 1.0, "s", "alice", "get_ticket", "h", "allowed", "old")
            conn.execute(
                f"INSERT INTO {schema}.audit VALUES "
                "(1, 1.0, 's', 'alice', 'get_ticket', 'h', 'allowed', 'old', %s, %s)",
                (GENESIS, first),
            )
            conn.execute(f"UPDATE {schema}.audit_head SET seq = 1, entry_hash = %s", (first,))
            conn.execute(f"INSERT INTO {schema}.settings VALUES ('mode', 'read-only')")

        assert migrate(PG_URL, schema) == SCHEMA_VERSION
        assert migrate(PG_URL, schema) == SCHEMA_VERSION, "migrating again changes nothing"
        with PostgresState(PG_URL, schema) as upgraded:
            assert upgraded.get_mode() == "read-only"
            upgraded.append_audit(2.0, "s", "alice", "get_ticket", "h", "allowed", "new")
            entries, head = upgraded.audit_snapshot()
        assert [e.detail for e in entries] == ["old", "new"]
        assert first_problem(entries, head) is None
    finally:
        with _connect() as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


# --- settings -------------------------------------------------------------------------------


def _settings(name: str, **values: str) -> dict[str, str]:
    prefix = f"TENANT_{name.upper().replace('-', '_')}__"
    return {prefix + key: value for key, value in values.items()}


def test_a_tenant_sees_only_its_own_settings() -> None:
    environ = {
        **_settings(
            "acme-co", TICKET_MCP_SCOPES="a.toml", TICKET_MCP_BACKEND="servicenow",
            SERVICENOW_PASSWORD="synthetic-a",
        ),
        **_settings("acme", TICKET_MCP_SCOPES="b.toml", TICKET_MCP_BACKEND="fake"),
        "PATH": "/usr/bin",
    }  # fmt: skip
    assert tenant_environment(environ, "acme") == {
        "TICKET_MCP_SCOPES": "b.toml",
        "TICKET_MCP_BACKEND": "fake",
    }
    assert tenant_environment(environ, "acme-co")["SERVICENOW_PASSWORD"] == "synthetic-a"


@pytest.mark.parametrize("name", sorted(PER_TENANT - {"TICKET_MCP_READ_ONLY"}))
def test_a_setting_left_unprefixed_is_refused_not_shared(name: str) -> None:
    environ = {
        **_settings("acme", TICKET_MCP_SCOPES="a.toml", TICKET_MCP_BACKEND="fake"),
        name: "x",
    }
    with pytest.raises(TenantConfigError, match=name):
        tenant_environment(environ, "acme")


def test_a_tenant_needs_its_rules_and_backend_and_knows_no_other_settings() -> None:
    with pytest.raises(TenantConfigError, match="TENANT_ACME__TICKET_MCP_SCOPES"):
        tenant_environment(_settings("acme", TICKET_MCP_BACKEND="fake"), "acme")
    with pytest.raises(TenantConfigError, match="TENANT_ACME__TICKET_MCP_BACKEND"):
        tenant_environment(_settings("acme", TICKET_MCP_SCOPES="a.toml"), "acme")
    with pytest.raises(TenantConfigError, match="TENANT_ACME__SERVICENOW_PASWORD"):
        tenant_environment(_settings("acme", SERVICENOW_PASWORD="x"), "acme")


def test_read_only_for_the_whole_server_applies_to_every_tenant() -> None:
    own = _settings(
        "acme", TICKET_MCP_SCOPES="a", TICKET_MCP_BACKEND="fake", TICKET_MCP_READ_ONLY="0"
    )
    assert tenant_environment(own, "acme")["TICKET_MCP_READ_ONLY"] == "0"
    stopped = {**own, "TICKET_MCP_READ_ONLY": "1"}
    assert tenant_environment(stopped, "acme")["TICKET_MCP_READ_ONLY"] == "1"


@pytest.mark.parametrize("listed", ["", "Acme", "a_b", "a--b", "a-", "1a", "a,a", "x" * 32])
def test_tenant_names_are_checked(listed: str) -> None:
    with pytest.raises(TenantConfigError):
        tenant_names(listed)


def test_a_tenants_public_url_is_under_its_own_path() -> None:
    urls = {"issuer": "https://idp.example.test", "jwks_url": "https://idp.example.test/jwks"}
    good = RemoteConfig(public_url="https://mcp.example.test/t/acme/mcp", tenant="acme", **urls)
    assert good.path_prefix == "/t/acme"
    for url in ("https://mcp.example.test/mcp", "https://mcp.example.test/t/globex/mcp"):
        with pytest.raises(RemoteConfigError, match="/t/acme/mcp"):
            RemoteConfig(public_url=url, tenant="acme", **urls)


# --- one server, two tenants ----------------------------------------------------------------

BASE = "http://127.0.0.1:8000"
TENANTS = ("acme", "globex")


def _url(tenant: str) -> str:
    return f"{BASE}/t/{tenant}/mcp"


def _issuer(tenant: str) -> str:
    return f"https://{tenant}-idp.example.test"


def _bearer(tenant: str, sub: str, scope: str = "tickets:read", **changes: Any) -> str:
    return token(sub, scope, **{"aud": _url(tenant), "iss": _issuer(tenant), **changes})


def _scope_file(tmp_path: Path, tenant: str) -> Path:
    """The repository's scope file, with this tenant's subjects and an operator."""
    text = (ROOT / "config/scopes.toml").read_text(encoding="utf-8")
    assert "[users.alice]\n" in text
    text = text.replace("[users.alice]\n", f'[users.alice]\nsubject = "{tenant}-alice"\n')
    text += f'\n[users.carol]\nsubject = "{tenant}-carol"\nmay_approve = true\n'
    tomllib.loads(text)
    path = tmp_path / f"{tenant}.toml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, database: Database) -> None:
    for name in (*PER_TENANT, "TICKET_MCP_TENANT", "TICKET_MCP_USER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("TICKET_MCP_STATE_URL", database.url)
    monkeypatch.setenv("TICKET_MCP_STATE_SCHEMA", database.schema)
    monkeypatch.setenv("TICKET_MCP_TENANTS", ",".join(TENANTS))
    for tenant in TENANTS:
        for name, value in _settings(
            tenant,
            TICKET_MCP_SCOPES=str(_scope_file(tmp_path, tenant)),
            TICKET_MCP_BACKEND="fake",
            TICKET_MCP_PUBLIC_URL=_url(tenant),
            TICKET_MCP_ISSUER=_issuer(tenant),
            TICKET_MCP_JWKS_URL=f"{_issuer(tenant)}/jwks",
            TICKET_MCP_APPROVAL_CLIENT_ID=f"{tenant}-page",
        ).items():
            monkeypatch.setenv(name, value)
    monkeypatch.setattr(cli, "jwks_key_source", lambda url: lambda bearer: KEY.public_key())


class Server:
    def __init__(self, client: TestClient) -> None:
        self.client = client
        self._ids = iter(range(1, 10_000))

    def post(self, tenant: str, method: str, params: dict[str, Any], bearer: str) -> Any:
        name = params.get("name")
        return self.client.post(
            f"/t/{tenant}/mcp",
            json={
                "jsonrpc": "2.0",
                "id": next(self._ids),
                "method": method,
                "params": {**params, "_meta": META},
            },
            headers={
                "content-type": "application/json",
                "accept": "application/json, text/event-stream",
                "mcp-protocol-version": "2026-07-28",
                "mcp-method": method,
                **({"mcp-name": name} if name else {}),
                "authorization": f"Bearer {bearer}",
            },
        )

    def call(self, tenant: str, bearer: str, tool: str, arguments: dict[str, Any]) -> Any:
        response = self.post(tenant, "tools/call", {"name": tool, "arguments": arguments}, bearer)
        assert response.status_code == 200, response.text
        result = response.json()["result"]
        return result["isError"], "".join(block["text"] for block in result["content"])

    def page(self, tenant: str, path: str, sub: str, **kwargs: Any) -> Any:
        bearer = _bearer(tenant, sub, "tickets:approve", client=f"{tenant}-page")
        return self.client.request(
            kwargs.pop("method", "GET"),
            f"/t/{tenant}/approve{path}",
            headers={"authorization": f"Bearer {bearer}"},
            **kwargs,
        )


@pytest.fixture
def server(environment: None) -> Iterator[Server]:
    with ExitStack() as cleanup:
        app = cli._tenants_app(argparse.Namespace(host="127.0.0.1", port=8000), cleanup)
        with TestClient(app, base_url=BASE) as client:
            yield Server(client)


WRITE = "tickets:read tickets:write"
DRY_RUN = {"mode": "dry_run", "number": "INC0010001", "work_note": "Rebooted the AP."}


@needs_postgres
def test_each_tenant_names_its_own_authorization_server(server: Server) -> None:
    for tenant in TENANTS:
        where = f"/.well-known/oauth-protected-resource/t/{tenant}/mcp"
        metadata = server.client.get(where).json()
        assert metadata["resource"] == _url(tenant)
        assert [u.rstrip("/") for u in metadata["authorization_servers"]] == [_issuer(tenant)]
        challenge = server.client.post(f"/t/{tenant}/mcp", json={}).headers["www-authenticate"]
        assert f'resource_metadata="{BASE}{where}"' in challenge
        page = server.client.get(f"/t/{tenant}/approve/config.json").json()
        assert (page["client_id"], page["resource"]) == (f"{tenant}-page", _url(tenant))
    # Nothing answers outside a tenant.
    assert server.client.post("/mcp", json={}).status_code == 404
    assert server.client.get("/approve").status_code == 404


@needs_postgres
def test_a_token_opens_its_own_tenant_only(server: Server) -> None:
    acme = _bearer("acme", "acme-alice")
    assert server.post("acme", "tools/list", {}, acme).status_code == 200
    assert server.post("globex", "tools/list", {}, acme).status_code == 401
    # Neither the right audience from the wrong issuer, nor the reverse.
    for wrong in (
        _bearer("acme", "acme-alice", iss=_issuer("globex")),
        _bearer("acme", "acme-alice", aud=_url("globex")),
    ):
        assert server.post("acme", "tools/list", {}, wrong).status_code == 401
    # A subject is a user only in the tenant whose scope file names it.
    is_error, message = server.call(
        "globex", _bearer("globex", "acme-alice"), "get_ticket", {"number": "INC0010001"}
    )
    assert is_error
    assert "has no scope" in message


@needs_postgres
def test_one_tenant_cannot_read_approve_or_commit_anothers_change(
    server: Server, database: Database
) -> None:
    import json

    is_error, text = server.call(
        "acme", _bearer("acme", "acme-alice", WRITE), "update_ticket", DRY_RUN
    )
    assert not is_error, text
    change_id = json.loads(text)["change_id"]

    # globex's operator sees no such change, and an empty queue.
    assert server.page("globex", f"/api/changes/{change_id}", "globex-carol").status_code == 404
    queue = server.page("globex", "/api/overview", "globex-carol").json()["queue"]
    assert queue == []
    # acme's operator cannot use their token there either.
    acme_page = _bearer("acme", "acme-carol", "tickets:approve", client="acme-page")
    wrong = server.client.get(
        f"/t/globex/approve/api/changes/{change_id}",
        headers={"authorization": f"Bearer {acme_page}"},
    )
    assert wrong.status_code == 401

    shown = server.page("acme", f"/api/changes/{change_id}", "acme-carol")
    assert shown.status_code == 200, shown.text
    approved = server.page(
        "acme",
        f"/api/changes/{change_id}",
        "acme-carol",
        method="POST",
        json={"fingerprint": shown.json()["fingerprint"]},
    )
    assert approved.status_code == 200, approved.text
    commit = {"mode": "commit", "change_id": change_id, "approval_token": approved.json()["token"]}

    is_error, message = server.call(
        "globex", _bearer("globex", "globex-alice", WRITE), "update_ticket", commit
    )
    assert is_error, message
    is_error, message = server.call(
        "acme", _bearer("acme", "acme-alice", WRITE), "update_ticket", commit
    )
    assert not is_error, message

    with database.store("acme") as acme, database.store("globex") as globex:
        ours, theirs = acme.audit_snapshot(), globex.audit_snapshot()
    for entries, head in (ours, theirs):
        assert first_problem(entries, head) is None
    assert "committed" in {e.outcome for e in ours[0]}
    assert "committed" not in {e.outcome for e in theirs[0]}


@needs_postgres
def test_commands_act_on_the_selected_tenant_only(
    environment: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # In the server's own environment, a command must say which of its tenants it is for.
    for command in (["mode", "paused"], ["mode"], ["audit", "verify"], ["approve", "chg_1"]):
        assert main(command) == 2
        assert "set TICKET_MCP_TENANT to the tenant this is for: acme,globex" in (
            capsys.readouterr().err
        )
    monkeypatch.setenv("TICKET_MCP_TENANT", "acme")
    assert main(["mode", "paused"]) == 0
    monkeypatch.delenv("TICKET_MCP_TENANTS")
    assert main(["audit", "verify"]) == 0
    assert "1 entries" in capsys.readouterr().out
    assert main(["reviews"]) == 0

    monkeypatch.setenv("TICKET_MCP_TENANT", "globex")
    capsys.readouterr()
    assert main(["mode"]) == 0
    assert capsys.readouterr().out.strip() == "normal"
    assert main(["audit", "verify"]) == 0
    assert "0 entries" in capsys.readouterr().out

    monkeypatch.setenv("TICKET_MCP_TENANT", "initech")
    assert main(["mode"]) == 2
    assert "initech" in capsys.readouterr().err


def test_each_tenants_checkpoints_name_its_log(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*PER_TENANT, "TICKET_MCP_TENANT"):
        monkeypatch.delenv(name, raising=False)
    arguments = argparse.Namespace(log_name=None)
    assert cli._log_name(arguments) == "ticket-mcp"
    monkeypatch.setenv("TICKET_MCP_TENANT", "acme")
    monkeypatch.setenv("TENANT_ACME__TICKET_MCP_SCOPES", "a.toml")
    monkeypatch.setenv("TENANT_ACME__TICKET_MCP_BACKEND", "fake")
    assert cli._log_name(arguments) == "ticket-mcp/acme"


@needs_postgres
def test_add_tenant_is_the_owners_command(
    database: Database, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TICKET_MCP_STATE_OWNER_URL", PG_URL)
    monkeypatch.setenv("TICKET_MCP_STATE_SCHEMA", database.schema)
    assert main(["state", "add-tenant", "initech"]) == 0
    assert "added" in capsys.readouterr().out
    assert main(["state", "add-tenant", "initech"]) == 0
    assert "already there" in capsys.readouterr().out
    for wrong in (["state", "add-tenant"], ["state", "add-tenant", "No_Good"]):
        assert main(wrong) == 2
    assert main(["state", "migrate", "initech"]) == 2
    # The server's role cannot add one: it may not write a log's head.
    monkeypatch.setenv("TICKET_MCP_STATE_OWNER_URL", database.url)
    assert main(["state", "add-tenant", "umbrella"]) == 2


@pytest.mark.parametrize(
    ("change", "command", "message"),
    [
        ({"TICKET_MCP_TENANT": "acme"}, ["serve", "--http"], "unset it to serve"),
        ({"TICKET_MCP_STATE_URL": ""}, ["serve", "--http"], "PostgreSQL"),
        ({}, ["serve"], "serve --http"),
        ({"TICKET_MCP_TENANTS": "acme,ACME"}, ["serve", "--http"], "tenant name"),
        ({"SERVICENOW_PASSWORD": "synthetic"}, ["serve", "--http"], "for each tenant"),
        (
            {"TENANT_GLOBEX__TICKET_MCP_PUBLIC_URL": "http://127.0.0.1:8000/mcp"},
            ["serve", "--http"],
            "tenant globex: ",
        ),
        ({"TICKET_MCP_TENANT": "acme", "TICKET_MCP_STATE_URL": ""}, ["mode"], "PostgreSQL"),
        ({"TICKET_MCP_TENANT": "Bad Name"}, ["mode"], "TICKET_MCP_TENANT"),
    ],
)
def test_a_tenant_setup_that_would_not_hold_is_refused(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    change: dict[str, str],
    command: list[str],
    message: str,
) -> None:
    """All refused before anything is opened, so no database is needed."""
    for name in (*PER_TENANT, "TICKET_MCP_TENANT", "TICKET_MCP_USER"):
        monkeypatch.delenv(name, raising=False)
    # A port nothing listens on: reaching the database would be the failure.
    monkeypatch.setenv("TICKET_MCP_STATE_URL", "postgresql://x@127.0.0.1:1/y?connect_timeout=1")
    monkeypatch.setenv("TICKET_MCP_TENANTS", "globex,acme")
    for tenant in TENANTS:
        for name, value in _settings(
            tenant,
            TICKET_MCP_SCOPES=str(_scope_file(tmp_path, tenant)),
            TICKET_MCP_BACKEND="fake",
            TICKET_MCP_PUBLIC_URL=_url(tenant),
            TICKET_MCP_ISSUER=_issuer(tenant),
            TICKET_MCP_JWKS_URL=f"{_issuer(tenant)}/jwks",
        ).items():
            monkeypatch.setenv(name, value)
    for name, value in change.items():
        monkeypatch.setenv(name, value)
    assert main(command) == 2
    assert message in capsys.readouterr().err


def test_the_demo_needs_no_tenant(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """It uses sample tickets and a state of its own, whatever the server is set up for."""
    for name in (*PER_TENANT, "TICKET_MCP_TENANT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("TICKET_MCP_TENANTS", "globex,acme")
    assert main(["demo", "--state", str(tmp_path / "demo.sqlite")]) == 0
    assert "hash chain: intact" in capsys.readouterr().out


def _serve(monkeypatch: pytest.MonkeyPatch, path: str) -> list[int]:
    """Run `serve --http`, and in place of listening, ask the app for ``path``."""
    seen: list[int] = []

    def run(app: Any, **options: Any) -> None:
        with TestClient(app, base_url=BASE) as client:
            seen.append(client.get(path).status_code)

    monkeypatch.setattr(cli.uvicorn, "run", run)
    assert main(["serve", "--http"]) == 0
    return seen


@needs_postgres
def test_serve_runs_every_tenant(environment: None, monkeypatch: pytest.MonkeyPatch) -> None:
    where = "/.well-known/oauth-protected-resource/t/globex/mcp"
    assert _serve(monkeypatch, where) == [200]


def _without_ticketing(monkeypatch: pytest.MonkeyPatch, *tenants: str) -> None:
    """These tenants' ticketing systems cannot be asked about their scope files."""
    real = cli._backend

    def backend(policy: Any, users: Any, env: Any = None, transport: Any = None) -> Any:
        if any(env["TICKET_MCP_SCOPES"].endswith(f"{tenant}.toml") for tenant in tenants):
            raise cli.SiteError("could not check the scope file against Zendesk")
        return real(policy, users, env, transport)

    monkeypatch.setattr(cli, "_backend", backend)


@needs_postgres
def test_one_tenants_ticketing_system_does_not_keep_the_others_down(
    environment: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _without_ticketing(monkeypatch, "globex")
    where = "/.well-known/oauth-protected-resource/t/{}/mcp"
    assert _serve(monkeypatch, where.format("acme")) == [200]
    assert _serve(monkeypatch, where.format("globex")) == [404]
    assert "tenant globex is NOT being served" in capsys.readouterr().err


@needs_postgres
def test_a_server_with_no_tenant_to_serve_does_not_start(
    environment: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _without_ticketing(monkeypatch, *TENANTS)
    assert main(["serve", "--http"]) == 2
    assert "no tenant could be served" in capsys.readouterr().err


def test_serve_without_tenants_is_the_single_server_it_was(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name in (*PER_TENANT, "TICKET_MCP_TENANT", "TICKET_MCP_TENANTS", "TICKET_MCP_USER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("TICKET_MCP_STATE_URL", raising=False)
    monkeypatch.setenv("TICKET_MCP_STATE", str(tmp_path / "state.sqlite"))
    monkeypatch.setenv("TICKET_MCP_SCOPES", str(_scope_file(tmp_path, "acme")))
    monkeypatch.setenv("TICKET_MCP_PUBLIC_URL", f"{BASE}/mcp")
    monkeypatch.setenv("TICKET_MCP_ISSUER", _issuer("acme"))
    monkeypatch.setenv("TICKET_MCP_JWKS_URL", f"{_issuer('acme')}/jwks")
    assert _serve(monkeypatch, "/.well-known/oauth-protected-resource/mcp") == [200]
