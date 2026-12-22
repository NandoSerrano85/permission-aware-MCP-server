"""Cedar as the policy engine: it decides as the scope file does, a rule of its own can
narrow it (a state transition, a priority), a failing rule refuses, and log-only mode
changes nothing while it reports where Cedar would differ."""

from __future__ import annotations

import logging
import sys
import tomllib
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from mcp import Client

from tests.conftest import World, call, run
from tests.test_cli import env  # noqa: F401  (a fixture)
from ticketmcp import cli
from ticketmcp.adapters.cedar import INSTALL_HINT, CedarEngine, CedarPolicyError, LogOnly
from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.domain.models import TOOLS, Change, Ticket
from ticketmcp.domain.policy import SCHEMA, compile_scopes
from ticketmcp.domain.scopes import ScopePolicy, UserScope, parse_policy
from ticketmcp.operator import approve
from ticketmcp.remote import ServiceDirectory
from ticketmcp.server import build_server
from ticketmcp.service import NOT_FOUND, Denied, TicketService

NEW, WORKING, CRITICAL = "INC0010001", "INC0010002", "INC0010004"

# Alice may put a ticket on hold, but not one nobody has started on.
NO_HOLD_BEFORE_WORK = """
@id("no hold before work starts")
forbid (principal, action == Action::"change_ticket", resource)
when { resource.state == "New" && context has to_state && context.to_state == "On Hold" };
"""


def _service(world: World, user: str, engine: object) -> TicketService:
    return TicketService(
        world.backend,
        world.policy,
        world.state,
        user,
        world.clock,
        session=f"s-{user}",
        engine=engine,  # type: ignore[arg-type]
    )


def _last(world: World) -> tuple[str, str]:
    entry = world.state.audit_entries()[-1]
    return entry.outcome, entry.detail


def _ticket(group: str, state: str = "New", priority: str = "3 - Moderate") -> Ticket:
    return Ticket("INC0000001", "sys1", "short", "long", state, group, priority, "v1")


# --- the compiled scope file decides exactly as the scope file ------------------------

names = st.text(min_size=1, max_size=8)
groups = st.text(min_size=1, max_size=8).filter(lambda group: "^" not in group)


@st.composite
def scope_files(draw: st.DrawFn) -> ScopePolicy:
    users = {}
    for name in draw(st.lists(names, min_size=1, max_size=3, unique=True)):
        users[name] = UserScope(
            tools=frozenset(draw(st.lists(st.sampled_from(TOOLS), unique=True))),
            assignment_groups=frozenset(draw(st.lists(groups, max_size=3))),
            may_add_work_notes=draw(st.booleans()),
            may_set_states=frozenset(draw(st.lists(names, max_size=3))),
        )
    return ScopePolicy(users=users)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(policy=scope_files(), data=st.data())
def test_the_compiled_scope_file_decides_exactly_as_the_scope_file(
    policy: ScopePolicy, data: st.DataObject
) -> None:
    # Names and groups may hold quotes, backslashes, line breaks and any Unicode: each
    # becomes an escaped Cedar string, and none can end its literal early.
    cedar = CedarEngine(policy)
    known_groups = sorted({g for scope in policy.users.values() for g in scope.assignment_groups})
    known_states = sorted({s for scope in policy.users.values() for s in scope.may_set_states})
    ticket = _ticket(
        data.draw(st.sampled_from(known_groups) | groups if known_groups else groups),
        state=data.draw(names),
    )
    state = data.draw(st.none() | st.sampled_from(known_states) | names if known_states else names)
    note = data.draw(st.none() | st.just("a note")) if state is not None else "a note"
    change = Change(work_note=note, state=state)
    for user in [*policy.users, "stranger"]:
        for tool in TOOLS:
            assert (cedar.check_tool(user, tool) is None) == (
                policy.check_tool(user, tool) is None
            ), (user, tool)
        assert (cedar.check_ticket(user, ticket) is None) == (
            policy.check_ticket(user, ticket) is None
        ), (user, ticket)
        assert (cedar.check_change(user, change, ticket) is None) == (
            policy.check_change(user, change) is None
        ), (user, change)


def test_the_repository_scope_file_compiles_to_valid_readable_cedar(world: World) -> None:
    text = compile_scopes(world.policy)
    assert '@id("scope alice: tools")' in text
    assert '["Service Desk"].contains(resource.assignment_group)' in text
    assert '["In Progress", "On Hold"].contains(context.to_state)' in text
    # Bob may change nothing, so he has no policy for changes: Cedar denies by default.
    assert "scope bob: changes" not in text
    CedarEngine(world.policy)  # validates against the schema, or raises


def test_a_refusal_names_the_rule_or_says_nothing_permits_it(world: World) -> None:
    cedar = CedarEngine(world.policy, NO_HOLD_BEFORE_WORK)
    new = world.backend.get_ticket(NEW)
    assert new is not None
    assert cedar.check_tool("bob", "update_ticket") == (
        "no Cedar policy permits tool 'update_ticket' for user 'bob'"
    )
    assert cedar.check_change("alice", Change(state="On Hold"), new) == (
        "forbidden by Cedar policy 'no hold before work starts'"
    )
    assert cedar.check_change("alice", Change(state="Resolved"), new) == (
        f"no Cedar policy lets user 'alice' set state 'Resolved' on {NEW}, which is 'New'"
    )
    assert cedar.check_change("alice", Change(state="In Progress")) == (
        "a change can only be checked against its ticket"
    )
    assert cedar.check_tool("mallory", "get_ticket") == "user 'mallory' has no scope"
    assert cedar.check_ticket("mallory", new) == "user 'mallory' has no scope"
    assert cedar.check_change("mallory", Change(work_note="x"), new) == (
        "user 'mallory' has no scope"
    )
    assert cedar.check_tool("alice", "drop_tables") == (
        "tool 'drop_tables' is not in the scope of user 'alice'"
    )


# --- rules the scope file cannot express ---------------------------------------------


def test_a_state_transition_rule_refuses_one_move_and_allows_another(world: World) -> None:
    alice = _service(world, "alice", CedarEngine(world.policy, NO_HOLD_BEFORE_WORK))
    with pytest.raises(Denied, match="forbidden by Cedar policy 'no hold before work starts'"):
        alice.preview_change(NEW, None, "On Hold")
    assert _last(world) == ("denied", "forbidden by Cedar policy 'no hold before work starts'")
    # The same move on a ticket already in progress, and another move on the new one.
    assert alice.preview_change(WORKING, None, "On Hold")["written"] is False
    assert alice.preview_change(NEW, None, "In Progress")["written"] is False


def test_a_rule_added_after_the_preview_stops_the_commit(world: World) -> None:
    before = _service(world, "alice", CedarEngine(world.policy))
    preview = before.preview_change(NEW, "Waiting on the vendor.", "On Hold")
    token = approve(world.state, preview["change_id"], "operator", world.policy.limits, world.clock)
    after = _service(world, "alice", CedarEngine(world.policy, NO_HOLD_BEFORE_WORK))
    with pytest.raises(Denied, match="not permitted: forbidden by Cedar policy"):
        after.commit_change(preview["change_id"], token)
    ticket = world.backend.get_ticket(NEW)
    assert ticket is not None
    assert ticket.state == "New"


def test_a_rule_can_hide_tickets_from_reads_and_from_search(world: World) -> None:
    rule = """
@id("critical tickets stay with the network team")
forbid (principal == User::"bob", action == Action::"read_ticket", resource)
when { resource.priority == "1 - Critical" };
"""
    bob = _service(world, "bob", CedarEngine(world.policy, rule))
    with pytest.raises(Denied, match=NOT_FOUND):
        bob.get_ticket(CRITICAL)
    assert _last(world) == (
        "denied",
        "forbidden by Cedar policy 'critical tickets stay with the network team'",
    )
    plain = _service(world, "bob", world.policy).search_tickets("o", 20)
    found = bob.search_tickets("o", 20)
    assert CRITICAL in {t["number"] for t in plain["tickets"]}
    assert CRITICAL not in {t["number"] for t in found["tickets"]}
    assert "dropped: outside the user's scope" in _last(world)[1]


def test_a_tool_cedar_refuses_is_not_listed(world: World) -> None:
    rule = 'forbid (principal == User::"alice", action == Action::"update_ticket", resource);'
    service = _service(world, "alice", CedarEngine(world.policy, rule))

    async def body() -> None:
        async with Client(build_server(service)) as client:
            listed = {tool.name for tool in (await client.list_tools()).tools}
            assert "update_ticket" not in listed
            assert "get_ticket" in listed
            is_error, text = await call(
                client, "update_ticket", {"number": NEW, "state": "In Progress"}
            )
            assert is_error
            assert "not permitted" in text

    run(body())


def test_remote_mode_asks_the_engine_who_may_write(world: World) -> None:
    rule = 'forbid (principal == User::"alice", action == Action::"update_ticket", resource);'
    directory = ServiceDirectory(
        world.backend, world.policy, world.state, engine=CedarEngine(world.policy, rule)
    )
    assert not directory.may_write("alice")
    assert ServiceDirectory(world.backend, world.policy, world.state).may_write("alice")
    service = directory.service_for("alice")
    with pytest.raises(Denied, match="not permitted"):
        service.preview_change(NEW, None, "In Progress")


# --- failing closed --------------------------------------------------------------------


def test_a_rule_that_fails_while_deciding_refuses_instead_of_being_skipped(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    # Cedar itself skips a policy that fails, so a failing forbid would let the permit
    # through. Here any failure refuses.
    rule = """
@id("overflows")
forbid (principal, action == Action::"get_ticket", resource)
when { 9223372036854775807 + 1 > 0 };
"""
    alice = _service(world, "alice", CedarEngine(world.policy, rule))
    with caplog.at_level(logging.WARNING), pytest.raises(Denied, match="a Cedar policy failed"):
        alice.get_ticket(NEW)
    assert "integer overflow" in caplog.text
    assert alice.search_tickets("o", 5)["tickets"]  # other tools are untouched


def test_an_engine_that_cannot_decide_refuses(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import cedarpy

    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("boom")

    cedar = CedarEngine(world.policy)
    monkeypatch.setattr(cedarpy, "is_authorized", broken)
    with caplog.at_level(logging.ERROR):
        assert cedar.check_tool("alice", "get_ticket") == (
            "the policy engine failed; see the server log"
        )
    assert "boom" in caplog.text


@pytest.mark.parametrize(
    ("rule", "problem"),
    [
        ("permit (principal, action, resource", "cannot parse the policies"),
        (
            '@id("colour rule")\nforbid (principal, action == Action::"read_ticket", resource)'
            '\nwhen { resource.colour == "red" };',
            "for policy 'colour rule', attribute `colour` on entity type `Ticket` not found",
        ),
        (
            'permit (principal, action == Action::"delete_ticket", resource);',
            'unrecognized action `Action::"delete_ticket"`',
        ),
    ],
)
def test_policies_that_do_not_fit_the_schema_stop_the_engine(
    world: World, rule: str, problem: str
) -> None:
    with pytest.raises(CedarPolicyError) as caught:
        CedarEngine(world.policy, rule)
    assert problem in str(caught.value)


def test_without_cedarpy_the_engine_says_how_to_install_it(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "cedarpy", None)
    with pytest.raises(CedarPolicyError, match=r"pip install 'ticketmcp\[cedar\]'"):
        CedarEngine(world.policy)
    assert "cedar" in INSTALL_HINT


# --- log only ----------------------------------------------------------------------------


def test_log_only_keeps_the_scope_file_in_charge_and_reports_each_difference(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    engine = LogOnly(world.policy, CedarEngine(world.policy, NO_HOLD_BEFORE_WORK))
    alice = _service(world, "alice", engine)
    with caplog.at_level(logging.WARNING):
        preview = alice.preview_change(NEW, None, "On Hold")
    assert preview["written"] is False  # the scope file allowed it, so it went ahead
    assert (
        f"policy trial: Cedar would refuse set state 'On Hold' on {NEW} for alice, which the "
        "scope file allows. Cedar: forbidden by Cedar policy 'no hold before work starts'"
    ) in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        alice.preview_change(WORKING, None, "On Hold")
        alice.get_ticket(NEW)
    assert "policy trial" not in caplog.text  # they agree, so nothing to report


def test_log_only_reports_a_cedar_permit_the_scope_file_lacks(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    rule = (
        'permit (principal == User::"bob", action == Action::"update_ticket", '
        'resource == Server::"ticket-mcp");'
    )
    engine = LogOnly(world.policy, CedarEngine(world.policy, rule))
    with caplog.at_level(logging.WARNING):
        assert engine.check_tool("bob", "update_ticket") is not None
    assert "Cedar would allow update_ticket for bob, which the scope file refuses" in caplog.text
    new = world.backend.get_ticket(NEW)
    assert new is not None
    assert engine.check_change("bob", Change(work_note="x")) is not None  # no ticket: no trial
    assert engine.check_ticket("bob", new) is None


def test_log_only_ignores_a_failing_cedar(world: World, caplog: pytest.LogCaptureFixture) -> None:
    class Broken(CedarEngine):
        def check_tool(self, user: str, tool: str) -> str | None:
            raise RuntimeError("boom")

    engine = LogOnly(world.policy, Broken(world.policy))
    with caplog.at_level(logging.ERROR):
        assert engine.check_tool("alice", "get_ticket") is None
    assert "Cedar (log only) failed" in caplog.text


# --- the command line ---------------------------------------------------------------------


def _clear(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TICKET_MCP_POLICY_ENGINE", raising=False)
    monkeypatch.delenv("TICKET_MCP_CEDAR_POLICIES", raising=False)


def test_policy_command_prints_the_schema_and_the_compiled_scope_file(
    env: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _clear(monkeypatch)
    assert cli.main(["policy", "schema"]) == cli.EXIT_OK
    assert capsys.readouterr().out == SCHEMA
    assert cli.main(["policy", "compile"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert out == compile_scopes(
        parse_policy(tomllib.loads(Path("config/scopes.toml").read_text()))
    )
    assert cli.main(["policy", "check"]) == cli.EXIT_OK
    assert "the scope file: valid Cedar" in capsys.readouterr().out


def test_policy_check_explains_each_problem(
    env: Path,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _clear(monkeypatch)
    good = tmp_path / "good.cedar"
    good.write_text(NO_HOLD_BEFORE_WORK)
    assert cli.main(["policy", "check", "--cedar", str(good)]) == cli.EXIT_OK
    assert f"the scope file and {good}: valid Cedar" in capsys.readouterr().out
    bad = tmp_path / "bad.cedar"
    bad.write_text('@id("typo")\nforbid (principal, action, resource) when { resource.stat == 1 };')
    monkeypatch.setenv("TICKET_MCP_CEDAR_POLICIES", str(bad))
    assert cli.main(["policy", "check"]) == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "for policy 'typo'" in err
    assert "problem(s) with the Cedar policies" in err
    assert cli.main(["policy", "check", "--cedar", str(tmp_path / "absent")]) == cli.EXIT_ERROR
    assert "cannot read Cedar policies" in capsys.readouterr().err


def test_the_engine_setting_builds_the_engine_it_names(
    env: Path,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear(monkeypatch)
    policy = cli._policy()
    assert cli._engine(policy) is policy
    rules = tmp_path / "rules.cedar"
    rules.write_text(NO_HOLD_BEFORE_WORK)
    monkeypatch.setenv("TICKET_MCP_CEDAR_POLICIES", str(rules))
    with pytest.raises(cli.CliError, match="those policies would be ignored"):
        cli._engine(policy)
    monkeypatch.setenv("TICKET_MCP_POLICY_ENGINE", "cedar")
    cedar = cli._engine(policy)
    assert isinstance(cedar, CedarEngine)
    assert "no hold before work starts" in cedar.text
    monkeypatch.setenv("TICKET_MCP_POLICY_ENGINE", "cedar-log-only")
    assert isinstance(cli._engine(policy), LogOnly)
    monkeypatch.setenv("TICKET_MCP_POLICY_ENGINE", "opa")
    with pytest.raises(cli.CliError, match="must be one of scopes, cedar, cedar-log-only"):
        cli._engine(policy)
    monkeypatch.setenv("TICKET_MCP_POLICY_ENGINE", "cedar")
    rules.write_text("permit (")
    with pytest.raises(cli.CliError, match=f"{rules} with the scope file: cannot parse"):
        cli._engine(policy)


def test_serve_refuses_to_start_on_policies_that_do_not_check(
    env: Path,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _clear(monkeypatch)
    rules = tmp_path / "rules.cedar"
    rules.write_text('forbid (principal, action == Action::"nope", resource);')
    monkeypatch.setenv("TICKET_MCP_USER", "alice")
    monkeypatch.setenv("TICKET_MCP_POLICY_ENGINE", "cedar")
    monkeypatch.setenv("TICKET_MCP_CEDAR_POLICIES", str(rules))
    assert cli.main(["serve"]) == cli.EXIT_ERROR
    assert 'unrecognized action `Action::"nope"`' in capsys.readouterr().err


def test_a_fake_backend_world_is_unchanged_by_the_default_engine(world: World) -> None:
    # TicketService without an engine asks the scope file, as before.
    service = TicketService(FakeBackend([], []), world.policy, world.state, "alice")
    assert service.may_use("update_ticket")
    assert not TicketService(FakeBackend([], []), world.policy, world.state, "bob").may_use(
        "update_ticket"
    )


def test_the_sample_policies_check_and_do_what_they_say(world: World, root: Path) -> None:
    sample = (root / "src/ticketmcp/samples/policies.cedar").read_text()
    for scopes in ("config/scopes.toml", "src/ticketmcp/samples/scopes.toml"):
        CedarEngine(parse_policy(tomllib.loads((root / scopes).read_text())), sample)
    cedar = CedarEngine(world.policy, sample)
    new, critical = (
        world.backend.get_ticket(NEW),
        _ticket("Service Desk", "In Progress", "1 - Critical"),
    )
    assert new is not None
    assert cedar.check_change("alice", Change(state="On Hold"), new) is not None
    assert cedar.check_change("alice", Change(state="In Progress"), critical) is not None
    assert cedar.check_change("alice", Change(work_note="Rebooted the switch."), critical) is None
