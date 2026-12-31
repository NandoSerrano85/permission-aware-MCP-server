"""Command line: run the server, approve a change, read the audit log.

Configuration comes from environment variables only:

    TICKET_MCP_USER      who the agent acts for (must be in the scope file)
    TICKET_MCP_BACKEND   "fake" (default), "servicenow", "jira" or "zendesk". A scope
                         file naming a state, priority or group the system does not have
                         is refused at startup
    TICKET_MCP_SCOPES    scope file (default config/scopes.toml; with the fake backend and
                         no such file, the sample scopes shipped with the package)
    TICKET_MCP_STATE     state file (default state/ticketmcp.sqlite in a checkout, else
                         ~/.ticketmcp/ticketmcp.sqlite)
    TICKET_MCP_STATE_URL postgresql://... to keep state in PostgreSQL instead, shared by
                         every server process; see `ticket-mcp state migrate`
    TICKET_MCP_STATE_SCHEMA  the PostgreSQL schema (default public)
    TICKET_MCP_STATE_OWNER_URL  the schema owner's URL, for `state migrate` only
    TICKET_MCP_READ_ONLY "1" refuses every write, whatever the scope file allows
    TICKET_MCP_TOOLS     comma-separated tools to offer; the rest are turned off
    SERVICENOW_INSTANCE_URL, SERVICENOW_USER, SERVICENOW_PASSWORD
    SERVICENOW_AUTH      "shared" (default): one integration account for everyone.
                         "per-user": each person's own ServiceNow account, via the OAuth
                         JWT bearer grant; each user needs servicenow_user in the scope
                         file, and SERVICENOW_USER and SERVICENOW_PASSWORD stay unset.
    SERVICENOW_CLIENT_ID, SERVICENOW_CLIENT_SECRET  the OAuth client, for per-user
    SERVICENOW_JWT_KEY_FILE  the server's RSA private key (chmod 600), for per-user
    SERVICENOW_JWT_KEY_ID    the key id ServiceNow's verifier map has for it
    JIRA_SITE_URL        Jira Service Management Cloud, https://<site>.atlassian.net. An
                         assignment group is a project key
    JIRA_EMAIL           the Jira service account
    JIRA_API_TOKEN       its API token
    JIRA_CLOUD_ID        for a token with scopes: the site's cloud id, used in place of
                         JIRA_SITE_URL
    JIRA_TRANSITIONS     which transition to take where several lead to one status, as
                         "Status=Transition name; ..."
    ZENDESK_URL          Zendesk, https://<account>.zendesk.com. An assignment group is
                         a group's name
    ZENDESK_CLIENT_ID    an OAuth client, confidential; the server fetches its own tokens
    ZENDESK_CLIENT_SECRET  its secret
    ZENDESK_OAUTH_TOKEN  or, instead of the two above, an access token

Policy engine (Cedar needs pip install 'ticketmcp[cedar]'; see `ticket-mcp policy`):

    TICKET_MCP_POLICY_ENGINE  "scopes" (default): the scope file decides who may call a
                         tool, read a ticket or change it. "cedar": Cedar decides, with
                         the scope file compiled to Cedar plus TICKET_MCP_CEDAR_POLICIES.
                         "cedar-log-only": the scope file decides, and each question on
                         which Cedar would decide otherwise is logged
    TICKET_MCP_CEDAR_POLICIES  a file of your own Cedar policies, added to the compiled
                         scope file: forbid rules to narrow it, such as state transitions

Remote mode (`ticket-mcp serve --http`) takes the user from each request's access token
instead of TICKET_MCP_USER, and needs:

    TICKET_MCP_PUBLIC_URL      the URL clients use, ending in /mcp; every token's audience
    TICKET_MCP_ISSUER          the authorization server that issues the tokens
    TICKET_MCP_JWKS_URL        where that server publishes its signing keys
    TICKET_MCP_ALGORITHMS      comma-separated signing algorithms (default RS256,ES256)
    TICKET_MCP_ALLOWED_ORIGINS comma-separated browser origins allowed besides the public URL
    TICKET_MCP_APPROVAL_CLIENT_ID  the OAuth client the approval page at /approve signs
                         operators in with (a public client using PKCE); unset, no page
    TICKET_MCP_APPROVAL_CONNECT_ORIGINS  comma-separated origins the page may call besides
                         the issuer's, if the token endpoint is on another host

Tracing (OpenTelemetry; needs pip install 'ticketmcp[otel]'):

    TICKET_MCP_TRACING         off (default), otlp, or console (spans on standard error)
    OTEL_EXPORTER_OTLP_ENDPOINT  and the other standard OTEL_* variables, for otlp

Slack approvals (remote mode only; set all four or none):

    SLACK_BOT_TOKEN            the Slack app's bot token (chat:write)
    SLACK_SIGNING_SECRET       the Slack app's signing secret, to check each button press
    TICKET_MCP_SLACK_CHANNEL   the channel id changes are posted to, such as C0123ABCD
    TICKET_MCP_SLACK_TEAM_ID   the Slack workspace id presses must come from, such as T0123ABCD

Push approvals through your identity provider, OpenID Connect CIBA (remote mode only;
set both, and push_approvals on an operator in the scope file):

    TICKET_MCP_CIBA_CLIENT_ID      a confidential client of the issuer with the CIBA grant,
                             not the approval page's
    TICKET_MCP_CIBA_CLIENT_SECRET  its secret
    TICKET_MCP_CIBA_SHOWS_DETAILS  set to 1 only if the operators' authentication app
                             shows authorization_details; without it, only a state
                             change that fits in the binding message is pushed

Signed audit checkpoints (`ticket-mcp audit checkpoint`):

    TICKET_MCP_AUDIT_SIGNING_KEY  the Ed25519 private key file (chmod 600), made with
                         `ticket-mcp audit keygen`
    TICKET_MCP_AUDIT_LOG_NAME     the name checkpoints and OCSF events give this log
                         (default ticket-mcp)

Tenants (PostgreSQL state only; see `ticket-mcp state add-tenant`):

    TICKET_MCP_TENANTS   comma-separated tenant names, for `serve --http` to serve all of
                         them. Each tenant's settings are the variables above behind its
                         prefix, such as TENANT_ACME__TICKET_MCP_SCOPES and
                         TENANT_ACME__SERVICENOW_PASSWORD, and its public URL ends in
                         /t/acme/mcp. TICKET_MCP_SCOPES and TICKET_MCP_BACKEND are needed
                         for each; the state, tracing and signing-key variables are the
                         server's own
    TICKET_MCP_TENANT    the one tenant a command acts on (approve, mode, auto-approve,
                         reviews, audit), with that tenant's settings

Exit codes: 0 success, 1 the audit chain is broken, 2 a usage or configuration error.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
import tempfile
import time
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import httpx
import uvicorn
from starlette.applications import Starlette

from ticketmcp import checkpoints, telemetry
from ticketmcp.adapters.cedar import CedarEngine, CedarPolicyError, LogOnly, validate
from ticketmcp.adapters.ciba import CibaClient, CibaError, CibaSettings
from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.jira import JiraBackend, parse_transitions
from ticketmcp.adapters.servicenow import ServiceNowBackend
from ticketmcp.adapters.servicenow_auth import PerUserServiceNow, load_signing_key
from ticketmcp.adapters.slack import SlackClient, SlackNotifier, SlackSettings
from ticketmcp.adapters.state_postgres import (
    PostgresState,
    StateUnavailableError,
    add_tenant,
    migrate,
)
from ticketmcp.adapters.state_sqlite import PerThreadState, SqliteState
from ticketmcp.adapters.zendesk import ZendeskBackend
from ticketmcp.domain import oversight
from ticketmcp.domain.audit import GENESIS, first_broken_link, first_problem
from ticketmcp.domain.audit_export import ExportError, read_lines, to_line, to_ocsf
from ticketmcp.domain.models import MODES, TOOLS, AuditEntry, AuditHead
from ticketmcp.domain.policy import SCHEMA, PolicyEngine, compile_scopes
from ticketmcp.domain.sanitize import visible
from ticketmcp.domain.scopes import ScopeConfigError, ScopePolicy, parse_policy, unfit
from ticketmcp.domain.tenants import (
    TenantConfigError,
    check_tenant_name,
    tenant_environment,
    tenant_names,
)
from ticketmcp.operator import (
    ApprovalError,
    approve,
    auto_approval_on,
    describe,
    record_approval,
    set_auto_approval,
    set_mode,
    show_to,
)
from ticketmcp.ports import BackendError, StateStore, TicketBackend
from ticketmcp.push import PushApprovals
from ticketmcp.remote import (
    JwtVerifier,
    RemoteConfig,
    RemoteConfigError,
    ServiceDirectory,
    build_http_app,
    build_tenants_app,
    jwks_key_source,
)
from ticketmcp.server import build_server, tool_manifest
from ticketmcp.service import Denied, TicketService
from ticketmcp.slack_actions import SlackActions

EXIT_OK, EXIT_BROKEN, EXIT_ERROR = 0, 1, 2
SAMPLES = Path(__file__).resolve().parent / "samples"
FIXTURES = SAMPLES / "tickets.json"


class CliError(Exception):
    """A problem the user can fix; printed without a traceback."""


def load_policy(path: Path) -> ScopePolicy:
    """Read and validate the scope file."""
    try:
        return parse_policy(tomllib.loads(path.read_text(encoding="utf-8")))
    except OSError as exc:
        raise CliError(f"{path}: cannot read scope file ({exc.strerror})") from exc
    except (tomllib.TOMLDecodeError, ScopeConfigError) as exc:
        raise CliError(f"{path}: invalid scope file ({exc})") from exc


TENANT_ENV, TENANTS_ENV = "TICKET_MCP_TENANT", "TICKET_MCP_TENANTS"


def _selected_tenant() -> str | None:
    """The tenant TICKET_MCP_TENANT names, if it names one.

    Where the server has several, a command that names none is refused: it would act on a
    tenant that nobody may be serving, and say that writes are paused when they are not.
    """
    name = os.environ.get(TENANT_ENV)
    if not name:
        if names := os.environ.get(TENANTS_ENV):
            raise CliError(
                f"{TENANTS_ENV} is set, so set {TENANT_ENV} to the tenant this is for: "
                f"{visible(names)}"
            )
        return None
    try:
        return check_tenant_name(name)
    except TenantConfigError as exc:
        raise CliError(f"{TENANT_ENV}: {exc}") from None


def _environment(env: Mapping[str, str] | None = None) -> Mapping[str, str]:
    """The settings to read: ``env`` if given, else the selected tenant's, else the
    process's own."""
    if env is not None:
        return env
    tenant = _selected_tenant()
    if tenant is None:
        return os.environ
    try:
        return tenant_environment(os.environ, tenant)
    except TenantConfigError as exc:
        raise CliError(str(exc)) from None


def _policy(env: Mapping[str, str] | None = None) -> ScopePolicy:
    env = _environment(env)
    configured = env.get("TICKET_MCP_SCOPES")
    if configured:
        return load_policy(Path(configured))
    local = Path("config/scopes.toml")
    if _in_checkout() or _backend_kind(env) != "fake":
        return load_policy(local)
    # Installed without a checkout, on sample data: the sample users are enough to try it.
    return load_policy(SAMPLES / "scopes.toml")


ENGINES = ("scopes", "cedar", "cedar-log-only")


def _cedar_policies(
    path: Path | None = None, env: Mapping[str, str] | None = None
) -> tuple[str, str] | None:
    """The operator's own Cedar policies and where they came from, if there are any."""
    if path is None:
        configured = _environment(env).get("TICKET_MCP_CEDAR_POLICIES")
        if not configured:
            return None
        path = Path(configured)
    try:
        return path.read_text(encoding="utf-8"), str(path)
    except (OSError, UnicodeDecodeError) as exc:
        why = exc.strerror if isinstance(exc, OSError) else "not UTF-8 text"
        raise CliError(f"{path}: cannot read Cedar policies ({why})") from None


def _engine(policy: ScopePolicy, env: Mapping[str, str] | None = None) -> PolicyEngine:
    """The policy engine TICKET_MCP_POLICY_ENGINE names, built and checked at start."""
    env = _environment(env)
    kind = env.get("TICKET_MCP_POLICY_ENGINE") or "scopes"
    if kind not in ENGINES:
        raise CliError(f"TICKET_MCP_POLICY_ENGINE must be one of {', '.join(ENGINES)}")
    extra = _cedar_policies(env=env)
    if kind == "scopes":
        if extra is not None:
            # A rule file that is silently ignored is worse than none.
            raise CliError(
                "TICKET_MCP_CEDAR_POLICIES is set, but TICKET_MCP_POLICY_ENGINE is scopes, so "
                "those policies would be ignored; set the engine to cedar or cedar-log-only"
            )
        return policy
    try:
        cedar = CedarEngine(policy, extra[0] if extra else "")
    except CedarPolicyError as exc:
        source = f"{extra[1]} with the scope file" if extra else "the scope file as Cedar"
        raise CliError(f"{source}: {exc}") from None
    return cedar if kind == "cedar" else LogOnly(policy, cedar)


def _in_checkout() -> bool:
    return Path("config/scopes.toml").exists()


def _state_path() -> Path:
    configured = os.environ.get("TICKET_MCP_STATE")
    if configured:
        return Path(configured)
    if _in_checkout():
        return Path("state/ticketmcp.sqlite")
    # Started by a desktop app, the working directory may be anywhere. The server and
    # `ticket-mcp approve` must agree on the file, so it is a fixed place.
    return Path.home() / ".ticketmcp" / "ticketmcp.sqlite"


def _postgres_state(url: str, tenant: str | None, max_connections: int = 10) -> PostgresState:
    schema = os.environ.get("TICKET_MCP_STATE_SCHEMA", "public")
    try:
        if tenant is None:
            return PostgresState(url, schema, max_connections=max_connections)
        return PostgresState(url, schema, tenant=tenant, max_connections=max_connections)
    except StateUnavailableError as exc:
        raise CliError(str(exc)) from None


@contextmanager
def _open_state(*, shared: bool = False) -> Iterator[StateStore]:
    """The state store: PostgreSQL when TICKET_MCP_STATE_URL is set, else the SQLite file.

    ``shared`` is for a server, whose tool calls run in several threads at once.
    """
    url = os.environ.get("TICKET_MCP_STATE_URL")
    tenant = _selected_tenant()
    store: SqliteState | PerThreadState | PostgresState
    if url:
        store = _postgres_state(url, tenant)
    elif tenant is not None:
        raise CliError("tenants need PostgreSQL state: set TICKET_MCP_STATE_URL")
    elif shared:
        store = PerThreadState(_state_path())
    else:
        store = SqliteState(_state_path())
    try:
        yield cast(StateStore, store)
    finally:
        store.close()


def _list_env(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in env.get(name, "").split(",") if item.strip())


def remote_config(
    host: str, port: int, env: Mapping[str, str] | None = None, tenant: str | None = None
) -> RemoteConfig:
    """Remote mode's settings, from the environment. ``tenant`` is set when one server
    serves several, each at its own path."""
    env = _environment(env)
    missing = [
        name
        for name in ("TICKET_MCP_PUBLIC_URL", "TICKET_MCP_ISSUER", "TICKET_MCP_JWKS_URL")
        if not env.get(name)
    ]
    if missing:
        raise CliError("remote mode needs " + ", ".join(missing))
    try:
        return RemoteConfig(
            public_url=env["TICKET_MCP_PUBLIC_URL"],
            issuer=env["TICKET_MCP_ISSUER"],
            jwks_url=env["TICKET_MCP_JWKS_URL"],
            algorithms=_list_env(env, "TICKET_MCP_ALGORITHMS") or ("RS256", "ES256"),
            allowed_origins=_list_env(env, "TICKET_MCP_ALLOWED_ORIGINS"),
            approval_client_id=env.get("TICKET_MCP_APPROVAL_CLIENT_ID") or None,
            approval_connect_origins=_list_env(env, "TICKET_MCP_APPROVAL_CONNECT_ORIGINS"),
            bind_host=host,
            port=port,
            tenant=tenant,
        )
    except RemoteConfigError as exc:
        raise CliError(str(exc)) from exc


def _backend_kind(env: Mapping[str, str] | None = None) -> str:
    # An empty value, as an installer may pass for an unset option, means the default.
    return _environment(env).get("TICKET_MCP_BACKEND") or "fake"


def _per_user_servicenow(
    policy: ScopePolicy, users: Iterable[str], env: Mapping[str, str]
) -> PerUserServiceNow:
    """ServiceNow called as each person, refusing to start if any of ``users`` has no
    ServiceNow account in the scope file."""
    if env.get("SERVICENOW_USER") or env.get("SERVICENOW_PASSWORD"):
        raise CliError(
            "SERVICENOW_AUTH=per-user calls ServiceNow as each person; unset SERVICENOW_USER "
            "and SERVICENOW_PASSWORD so no shared account is configured"
        )
    missing = sorted(user for user in users if not policy.users[user].servicenow_user)
    if missing:
        raise CliError(
            f"SERVICENOW_AUTH=per-user, but these users have no servicenow_user in the scope "
            f"file: {', '.join(missing)}"
        )
    try:
        return PerUserServiceNow(
            env.get("SERVICENOW_INSTANCE_URL", ""),
            env.get("SERVICENOW_CLIENT_ID", ""),
            env.get("SERVICENOW_CLIENT_SECRET", ""),
            load_signing_key(env.get("SERVICENOW_JWT_KEY_FILE", "")),
            env.get("SERVICENOW_JWT_KEY_ID", ""),
            {
                name: scope.servicenow_user
                for name, scope in policy.users.items()
                if scope.servicenow_user
            },
        )
    except BackendError as exc:
        raise CliError(str(exc)) from exc


class SiteError(CliError):
    """The ticketing system could not be asked about the scope file, or does not have
    what it names."""


def _misfits(
    policy: ScopePolicy,
    backend: JiraBackend | ZendeskBackend,
    transitions: Mapping[str, str],
) -> list[str]:
    """What the scope file names that the system lacks: first by shape, without asking,
    then by asking the site."""
    problems = unfit(
        policy,
        states=backend.states,
        settable_states=backend.settable_states,
        priorities=backend.priorities,
        group_format=backend.group_format,
    )
    if problems:
        return problems
    rules = policy.approvals
    site = backend.describe_site(
        {group for scope in policy.users.values() for group in scope.assignment_groups},
        priorities=bool(rules.high_risk_priorities or rules.low_risk_priorities),
    )
    problems = unfit(
        policy,
        states=site.states,
        settable_states=site.states,
        priorities=site.priorities,
        group_format=None,
        bad_groups=site.bad_groups,
        any_case=True,
    )
    if site.states is not None:
        other = sorted(state for state in transitions if state not in site.states)
        if other:
            problems.append(f"JIRA_TRANSITIONS: {other} are not statuses of these projects")
    return problems


def _shared_account(
    kind: str,
    policy: ScopePolicy,
    env: Mapping[str, str],
    transport: httpx.BaseTransport | None = None,
) -> TicketBackend:
    """Jira or Zendesk through one integration account, refusing to start if the scope
    file names something the system does not have, or the system cannot be asked."""
    backend: JiraBackend | ZendeskBackend
    transitions: dict[str, str] = {}
    try:
        if kind == "jira":
            transitions = parse_transitions(env.get("JIRA_TRANSITIONS", ""))
            backend = JiraBackend(
                env.get("JIRA_SITE_URL", ""),
                env.get("JIRA_EMAIL", ""),
                env.get("JIRA_API_TOKEN", ""),
                transport=transport,
                cloud_id=env.get("JIRA_CLOUD_ID", ""),
                transitions=transitions,
            )
        else:
            backend = ZendeskBackend(
                env.get("ZENDESK_URL", ""),
                env.get("ZENDESK_OAUTH_TOKEN", ""),
                transport=transport,
                client_id=env.get("ZENDESK_CLIENT_ID", ""),
                client_secret=env.get("ZENDESK_CLIENT_SECRET", ""),
            )
    except BackendError as exc:
        raise CliError(str(exc)) from exc
    try:
        problems = _misfits(policy, backend, transitions)
    except BackendError as exc:
        backend.close()
        raise SiteError(f"could not check the scope file against {backend.system}: {exc}") from exc
    if problems:
        backend.close()
        raise SiteError(
            f"the scope file does not fit {backend.system}:\n  " + "\n  ".join(problems)
        )
    return backend


def _backend(
    policy: ScopePolicy,
    users: Iterable[str],
    env: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> TicketBackend | PerUserServiceNow:
    """The ticketing system. With SERVICENOW_AUTH=per-user, a connection per person,
    and ``users`` are the ones who must each have a ServiceNow account."""
    env = _environment(env)
    kind = _backend_kind(env)
    if kind == "fake":
        return FakeBackend.from_file(FIXTURES)
    if kind in ("jira", "zendesk"):
        return _shared_account(kind, policy, env, transport)
    if kind != "servicenow":
        raise CliError("TICKET_MCP_BACKEND must be 'fake', 'servicenow', 'jira' or 'zendesk'")
    auth = env.get("SERVICENOW_AUTH") or "shared"
    if auth == "per-user":
        return _per_user_servicenow(policy, users, env)
    if auth != "shared":
        raise CliError("SERVICENOW_AUTH must be 'shared' or 'per-user'")
    try:
        return ServiceNowBackend(
            env.get("SERVICENOW_INSTANCE_URL", ""),
            env.get("SERVICENOW_USER", ""),
            env.get("SERVICENOW_PASSWORD", ""),
        )
    except BackendError as exc:
        raise CliError(str(exc)) from exc


def _enabled_tools(env: Mapping[str, str] | None = None) -> frozenset[str] | None:
    raw = _environment(env).get("TICKET_MCP_TOOLS", "").strip()
    if not raw:
        return None
    names = frozenset(name.strip() for name in raw.split(",") if name.strip())
    unknown = sorted(names - set(TOOLS))
    if unknown:
        raise CliError(f"TICKET_MCP_TOOLS names unknown tools: {', '.join(unknown)}")
    return names


def _read_only(env: Mapping[str, str] | None = None) -> bool:
    raw = _environment(env).get("TICKET_MCP_READ_ONLY", "").strip().lower()
    if raw in ("", "0", "false", "no"):
        return False
    if raw in ("1", "true", "yes"):
        return True
    raise CliError("TICKET_MCP_READ_ONLY must be 1 or 0")


def format_entry(entry: AuditEntry) -> str:
    """One audit line for a terminal."""
    when = datetime.fromtimestamp(entry.at, UTC).strftime("%H:%M:%S")
    return (
        f"{entry.seq:>3}  {when}  {visible(entry.session):<12}  {visible(entry.user):<8}  "
        f"{entry.tool:<16}  {entry.outcome:<10}  args {entry.args_hash[:10]}  "
        f"{visible(entry.detail)}"
    )


_SLACK_VARIABLES = (
    "SLACK_BOT_TOKEN",
    "SLACK_SIGNING_SECRET",
    "TICKET_MCP_SLACK_CHANNEL",
    "TICKET_MCP_SLACK_TEAM_ID",
)


def slack_settings(env: Mapping[str, str] | None = None) -> SlackSettings | None:
    """Slack approvals' settings, from the environment; None when none are set."""
    env = _environment(env)
    values = {name: env.get(name, "").strip() for name in _SLACK_VARIABLES}
    if not any(values.values()):
        return None
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise CliError("Slack approvals need " + ", ".join(missing))
    return SlackSettings(
        bot_token=values["SLACK_BOT_TOKEN"],
        signing_secret=values["SLACK_SIGNING_SECRET"],
        channel=values["TICKET_MCP_SLACK_CHANNEL"],
        team_id=values["TICKET_MCP_SLACK_TEAM_ID"],
    )


def ciba_settings(env: Mapping[str, str] | None = None) -> CibaSettings | None:
    """Push approvals' settings, from the environment; None when none are set."""
    env = _environment(env)
    client_id = env.get("TICKET_MCP_CIBA_CLIENT_ID", "").strip()
    secret = env.get("TICKET_MCP_CIBA_CLIENT_SECRET", "").strip()
    shows = env.get("TICKET_MCP_CIBA_SHOWS_DETAILS", "").strip().lower()
    if not client_id and not secret and not shows:
        return None
    if not client_id or not secret:
        raise CliError(
            "push approvals need TICKET_MCP_CIBA_CLIENT_ID and TICKET_MCP_CIBA_CLIENT_SECRET"
        )
    if shows not in ("", "0", "false", "no", "1", "true", "yes"):
        raise CliError("TICKET_MCP_CIBA_SHOWS_DETAILS must be 1 or 0")
    return CibaSettings(client_id, secret, shows in ("1", "true", "yes"))


def _push_approvals(
    settings: CibaSettings,
    config: RemoteConfig,
    policy: ScopePolicy,
    state: StateStore,
    cleanup: ExitStack,
) -> PushApprovals:
    http = httpx.Client(timeout=5)  # a preview waits for the push to be sent
    cleanup.callback(http.close)
    try:
        client = CibaClient(settings, config.issuer, config.resource, http)
    except CibaError as exc:
        raise CliError(f"push approvals: {exc}") from None
    # An ID token is for the client that asked for it, not for this server's API.
    id_tokens = JwtVerifier(
        issuer=config.issuer,
        audience=settings.client_id,
        key_source=jwks_key_source(config.jwks_url),
        algorithms=config.algorithms,
        leeway_seconds=config.leeway_seconds,
    )
    push = PushApprovals(settings, client, policy, state, config.issuer, id_tokens.verify_now)
    cleanup.callback(push.close)
    return push


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        stop_tracing = telemetry.setup_from_environment()
    except telemetry.TelemetryConfigError as exc:
        raise CliError(str(exc)) from None
    try:
        return _serve_http(args) if args.http else _serve_stdio(args.clock, args.any_user)
    finally:
        stop_tracing()


def _serve_stdio(clock: Callable[[], float], any_user: bool) -> int:
    if os.environ.get(TENANTS_ENV):
        raise CliError(
            f"{TENANTS_ENV} is for remote mode (serve --http), where each request's token "
            "is checked against its tenant"
        )
    if slack_settings() is not None:
        raise CliError(
            "Slack approvals need remote mode (serve --http), where Slack can reach the server"
        )
    if ciba_settings() is not None:
        raise CliError("push approvals need remote mode (serve --http), with its identity provider")
    user = os.environ.get("TICKET_MCP_USER", "")
    policy = _policy()
    if user not in policy.users and not (any_user and user):
        raise CliError("TICKET_MCP_USER must name a user in the scope file")
    enabled, read_only = _enabled_tools(), _read_only()
    engine = _engine(policy)
    with _open_state(shared=True) as state:
        backend = _backend(policy, [user])
        per_user = isinstance(backend, PerUserServiceNow)
        if isinstance(backend, PerUserServiceNow):
            backend = backend.for_user(user)
        service = TicketService(
            backend,
            policy,
            state,
            user,
            clock,
            enabled_tools=enabled,
            read_only=read_only,
            account=f"user:{user}" if per_user else "shared",
            engine=engine,
        )
        build_server(service).run("stdio")
    return EXIT_OK


# Connections each tenant's own pool may hold, so one busy tenant cannot take another's.
TENANT_CONNECTIONS = 5


def _http_app(
    config: RemoteConfig,
    env: Mapping[str, str],
    open_state: Callable[[], StateStore],
    cleanup: ExitStack,
) -> Starlette:
    """One remote server's app from one set of settings: a single-tenant server's, or one
    tenant's. ``open_state`` is called once the rest has been checked."""
    policy = _policy(env)
    if not any(scope.subject for scope in policy.users.values()):
        raise CliError("no user in the scope file has a subject, so no token could be accepted")
    verifier = JwtVerifier(
        issuer=config.issuer,
        audience=config.resource,
        key_source=jwks_key_source(config.jwks_url),
        algorithms=config.algorithms,
        leeway_seconds=config.leeway_seconds,
    )
    engine = _engine(policy, env)
    slack = slack_settings(env)
    if slack is not None and not any(s.slack_user and s.may_approve for s in policy.users.values()):
        raise CliError(
            "Slack approvals are set up but no user in the scope file has both slack_user "
            "and may_approve, so no press could be accepted"
        )
    ciba = ciba_settings(env)
    if ciba is not None and not any(s.push_approvals for s in policy.users.values()):
        raise CliError("push approvals are set up but no user in the scope file has push_approvals")
    if ciba is not None and ciba.client_id == config.approval_client_id:
        raise CliError("push approvals need a client of their own, not the approval page's")
    enabled, read_only = _enabled_tools(env), _read_only(env)
    state = open_state()
    push = _push_approvals(ciba, config, policy, state, cleanup) if ciba is not None else None
    client = SlackClient(slack.bot_token) if slack is not None else None
    if client is not None:
        cleanup.callback(client.close)
    directory = ServiceDirectory(
        _backend(policy, [name for name, scope in policy.users.items() if scope.subject], env),
        policy,
        state,
        enabled_tools=enabled,
        read_only=read_only,
        notifier=(
            SlackNotifier(client, slack.channel, state)
            if slack is not None and client is not None
            else None
        ),
        engine=engine,
        push=push,
    )
    actions = (
        SlackActions(slack, policy, state, client)
        if slack is not None and client is not None
        else None
    )
    return build_http_app(config, directory, verifier, actions)


def _serve_http(args: argparse.Namespace) -> int:
    if os.environ.get("TICKET_MCP_USER"):
        raise CliError(
            "TICKET_MCP_USER is not used in remote mode, where each request's token names "
            "its user; unset it"
        )
    with ExitStack() as cleanup:
        if os.environ.get(TENANTS_ENV):
            app = _tenants_app(args, cleanup)
        else:
            env = _environment()
            config = remote_config(args.host, args.port, env)
            app = _http_app(
                config,
                env,
                lambda: cleanup.enter_context(_open_state(shared=True)),
                cleanup,
            )
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return EXIT_OK


def _tenants_app(args: argparse.Namespace, cleanup: ExitStack) -> Starlette:
    """Every tenant's server in one app, each with its own settings, identity provider,
    ticketing system, rules and state."""
    if os.environ.get(TENANT_ENV):
        raise CliError(f"{TENANT_ENV} picks one tenant; unset it to serve {TENANTS_ENV}")
    try:
        names = tenant_names(os.environ[TENANTS_ENV])
    except TenantConfigError as exc:
        raise CliError(f"{TENANTS_ENV}: {exc}") from None
    url = os.environ.get("TICKET_MCP_STATE_URL")
    if not url:
        raise CliError("tenants need PostgreSQL state: set TICKET_MCP_STATE_URL")
    # Every tenant's settings are read first, so a mistake in the last one is found
    # before anything is opened for the first.
    try:
        environments = {name: tenant_environment(os.environ, name) for name in names}
    except TenantConfigError as exc:
        raise CliError(str(exc)) from None

    tenants = []
    for name in names:
        env = environments[name]

        def open_state(name: str = name) -> StateStore:
            state = _postgres_state(url, name, max_connections=TENANT_CONNECTIONS)
            cleanup.callback(state.close)
            return cast(StateStore, state)

        try:
            config = remote_config(args.host, args.port, env, tenant=name)
            tenants.append((config, _http_app(config, env, open_state, cleanup)))
        except SiteError as exc:
            # One tenant's ticketing system must not keep the others down.
            print(f"tenant {name} is NOT being served: {exc}", file=sys.stderr)
        except CliError as exc:
            raise CliError(f"tenant {name}: {exc}") from None
    if not tenants:
        raise CliError("no tenant could be served")
    return build_tenants_app(tenants)


def _cmd_approve(args: argparse.Namespace) -> int:
    policy = _policy()
    with _open_state() as state:
        pending = state.get_pending(args.change_id)
        if pending is None:
            raise CliError("no pending change with this id")
        print(describe(pending, state.approvals(args.change_id)))
        show_to(state, pending, getpass.getuser(), "terminal", args.clock())
        if not args.yes:
            answer = input("\nApprove exactly this change? Type 'yes' to approve: ")
            if answer.strip().lower() != "yes":
                print("Not approved. Nothing was written.")
                return EXIT_OK
        try:
            progress = record_approval(
                state, args.change_id, getpass.getuser(), policy.limits, args.clock, shown=pending
            )
        except ApprovalError as exc:
            raise CliError(str(exc)) from exc
    token = progress.token
    if token is None:
        left = progress.needed - len(progress.approvers)
        print(
            f"\nYour approval is recorded ({len(progress.approvers)} of {progress.needed}). "
            f"{left} more operator(s) must approve it with: ticket-mcp approve {args.change_id}"
        )
        print("The last of them is given the token. Nothing has been written.")
        return EXIT_OK
    minutes = policy.limits.approval_token_minutes
    print(f"\nApproved. One-time token, valid {minutes} minutes:\n\n  {token}\n")
    print("Give this token to the agent. It works once, for this change only.")
    return EXIT_OK


def _cmd_mode(args: argparse.Namespace) -> int:
    with _open_state() as state:
        if args.mode is None:
            print(state.get_mode())
            return EXIT_OK
        try:
            before = set_mode(state, args.mode, getpass.getuser(), args.clock)
        except ApprovalError as exc:
            raise CliError(str(exc)) from exc
    print(f"mode: {visible(before)} -> {args.mode}. Takes effect on the next call.")
    return EXIT_OK


def _cmd_auto_approve(args: argparse.Namespace) -> int:
    with _open_state() as state:
        if args.switch is None:
            print("on" if auto_approval_on(state) else "off")
            return EXIT_OK
        before = set_auto_approval(state, args.switch == "on", getpass.getuser(), args.clock)
    print(
        f"automatic approval of low-risk changes: {'on' if before else 'off'} -> {args.switch}. "
        "Applies to changes previewed from now on."
    )
    return EXIT_OK


def _seconds(value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value:.0f} s" if value < 90 else f"{value / 60:.0f} min"


def _cmd_reviews(args: argparse.Namespace) -> int:
    """How carefully each operator read changes before approving them, this week."""
    policy = _policy()
    now = args.clock()
    with _open_state() as state:
        rows = oversight.health(
            state.reviews(now - oversight.WINDOW_SECONDS),
            now,
            policy.limits.pending_change_minutes * 60,
        )
    days = oversight.WINDOW_SECONDS // oversight.DAY
    print(f"How carefully changes were read before approval, last {days} days.")
    print(
        "An approval counts as quick when it came faster than the change can be skimmed "
        f"({oversight.SKIM_WORDS_PER_SECOND} words a second, at least "
        f"{oversight.MIN_READING_SECONDS:.0f} seconds).\n"
    )
    if not rows:
        print("No approvals by people in this time.")
        return EXIT_OK
    width = max(len(visible(row.operator)) for row in rows)
    for row in rows:
        timed = len(row.decisions)
        parts = [
            f"approved {row.approved} of {row.shown} shown",
            f"median {_seconds(row.median_seconds)} to approve, "
            f"{_seconds(row.median_reading)} to skim",
            f"{row.quick} of {timed} quick",
        ]
        if row.untimed:
            parts.append(f"{row.untimed} not timed (Slack or push)")
        flag = "  POSSIBLE RUBBER-STAMPING" if row.flagged else ""
        print(f"{visible(row.operator):<{width}}  {' · '.join(parts)}{flag}")
    if any(row.flagged for row in rows):
        rule = oversight.RULE
        print(
            f"\nFlagged: at least {rule.min_timed} timed approvals, "
            f"{rule.approve_share:.0%} or more of the changes shown approved, and "
            f"{rule.quick_share:.0%} or more of them quick. Talk to the operator; nothing "
            "is blocked."
        )
    return EXIT_OK


def _cmd_state(args: argparse.Namespace) -> int:
    """Create or update the PostgreSQL schema, or set up a tenant in it, as its owner."""
    url = os.environ.get("TICKET_MCP_STATE_OWNER_URL") or os.environ.get("TICKET_MCP_STATE_URL")
    if not url:
        raise CliError("set TICKET_MCP_STATE_OWNER_URL (or TICKET_MCP_STATE_URL) to migrate")
    schema = os.environ.get("TICKET_MCP_STATE_SCHEMA", "public")
    if args.action == "add-tenant":
        if not args.tenant or args.grant_to:
            raise CliError("use: ticket-mcp state add-tenant NAME")
        try:
            added = add_tenant(url, check_tenant_name(args.tenant), schema)
        except (TenantConfigError, StateUnavailableError) as exc:
            raise CliError(str(exc)) from None
        was = "added" if added else "was already there"
        print(f"tenant {args.tenant} {was} in schema {schema}")
        return EXIT_OK
    if args.tenant:
        raise CliError("state migrate takes no tenant; it updates the schema for all of them")
    try:
        version = migrate(url, schema, grant_to=args.grant_to)
    except StateUnavailableError as exc:
        raise CliError(str(exc)) from None
    granted = f"; granted to role {args.grant_to}" if args.grant_to else ""
    print(f"schema {schema} is at version {version}{granted}")
    return EXIT_OK


def _cmd_tools(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory() as folder, SqliteState(Path(folder) / "s.sqlite") as state:
        service = TicketService(FakeBackend([], []), ScopePolicy(users={}), state, "nobody")
        manifest = asyncio.run(tool_manifest(service))
    if args.json:
        print(json.dumps(manifest, indent=2, ensure_ascii=False))
    else:
        print(manifest["sha256"])
    return EXIT_OK


def _cmd_policy(args: argparse.Namespace) -> int:
    """Print the schema or the compiled scope file, or check Cedar policies."""
    if args.action == "schema":
        print(SCHEMA, end="")
        return EXIT_OK
    compiled = compile_scopes(_policy())
    if args.action == "compile":
        print(compiled, end="")
        return EXIT_OK
    extra = _cedar_policies(args.cedar)
    text = compiled + ("\n" + extra[0] if extra else "")
    try:
        problems = validate(text)
    except CedarPolicyError as exc:
        raise CliError(str(exc)) from None
    source = f"the scope file and {extra[1]}" if extra else "the scope file"
    if problems:
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        raise CliError(f"{source}: {len(problems)} problem(s) with the Cedar policies")
    print(f"{source}: valid Cedar, checked against the schema")
    return EXIT_OK


def _expected_head(text: str) -> tuple[int, str]:
    seq, _, entry_hash = text.partition(":")
    if not seq.isdecimal() or int(seq) < 1 or not entry_hash:
        raise CliError("--expect-head must look like 12:<hash>, as printed by audit verify")
    return int(seq), entry_hash


def _log_name(args: argparse.Namespace) -> str:
    if args.log_name:
        return str(args.log_name)
    configured = _environment().get(checkpoints.LOG_NAME_ENV, "")
    if configured:
        return configured
    # Each tenant has its own log, so its checkpoints say which.
    tenant = _selected_tenant()
    default = checkpoints.DEFAULT_LOG_NAME
    return f"{default}/{tenant}" if tenant else default


def _read_export(path: Path) -> list[AuditEntry]:
    try:
        with path.open(encoding="utf-8") as lines:
            entries = list(read_lines(lines))
    except OSError:
        raise CliError(f"the export {path.name} cannot be read") from None
    except ExportError as exc:
        raise CliError(f"the export {path.name}: {exc}") from None
    if entries and entries[0].seq != 1:
        raise CliError(
            f"the export {path.name} starts at entry {entries[0].seq}; verifying needs the "
            "whole log, so export it without --after-seq"
        )
    return entries


def _read_checkpoints(args: argparse.Namespace) -> list[tuple[str, checkpoints.Checkpoint]]:
    if args.checkpoint and not args.public_key:
        raise CliError("--checkpoint needs --public-key, the key the checkpoints were signed with")
    found = []
    for path in args.checkpoint or []:
        try:
            found.append((path.name, checkpoints.parse(path.read_text(encoding="utf-8"))))
        except OSError:
            raise CliError(f"the checkpoint {path.name} cannot be read") from None
        except checkpoints.CheckpointError as exc:
            raise CliError(f"the checkpoint {path.name}: {exc}") from None
    return found


def _verify(
    args: argparse.Namespace,
    entries: Sequence[AuditEntry],
    head: AuditHead | None,
    *,
    export: bool = False,
) -> int:
    expected = _expected_head(args.expect_head) if args.expect_head else None
    signed = _read_checkpoints(args)
    public = None
    if signed:
        try:
            public = checkpoints.load_public_key(args.public_key)
        except checkpoints.CheckpointError as exc:
            raise CliError(str(exc)) from None
    # An export has no separate head: only a checkpoint or --expect-head shows that its
    # newest entries were cut off. A state store always has one, so a missing head there
    # was removed.
    broken = first_broken_link(entries) if export else first_problem(entries, head)
    if broken is not None:
        print(f"AUDIT LOG BROKEN at entry {broken}: it was edited, removed or reordered")
        return EXIT_BROKEN
    if expected and expected not in {(e.seq, e.entry_hash) for e in entries}:
        print(f"AUDIT LOG BROKEN: it no longer contains entry {expected[0]} as recorded")
        return EXIT_BROKEN
    for name, checkpoint in signed:
        assert public is not None
        if checkpoint.key != checkpoints.key_id(public):
            raise CliError(
                f"the checkpoint {name} was signed by key {checkpoint.key}, not by "
                f"{args.public_key.name} (key {checkpoints.key_id(public)})"
            )
        if not checkpoints.signed_by(checkpoint, public):
            print(f"CHECKPOINT {name} IS FORGED OR ALTERED: its signature does not match it")
            return EXIT_BROKEN
        problem = checkpoints.against_log(checkpoint, entries)
        if problem is not None:
            print(f"AUDIT LOG BROKEN: checkpoint {name}, made {checkpoint.made_at}: {problem}")
            return EXIT_BROKEN
        print(
            f"checkpoint {name}: entry {checkpoint.seq} matches, signed {checkpoint.made_at} "
            f"by key {checkpoint.key}"
        )
    print(f"audit log intact: {len(entries)} entries, hash chain verified")
    if entries:
        print(f"head {entries[-1].seq}:{entries[-1].entry_hash}")
    if export and not signed and not expected:
        print("An export alone cannot show that its newest entries were removed: add a checkpoint.")
    return EXIT_OK


def _checkpoint(args: argparse.Namespace) -> int:
    try:
        key = checkpoints.load_private_key(os.environ.get(checkpoints.KEY_ENV, ""))
    except checkpoints.CheckpointError as exc:
        raise CliError(str(exc)) from None
    if args.out and args.out.exists():
        raise CliError(f"{args.out.name} exists; a checkpoint is never replaced")
    with _open_state() as state:
        entries, head = state.audit_snapshot()
    broken = first_problem(entries, head)
    if broken is not None:
        print(f"AUDIT LOG BROKEN at entry {broken}: not signing it", file=sys.stderr)
        return EXIT_BROKEN
    newest = (
        AuditHead(entries[-1].seq, entries[-1].entry_hash) if entries else AuditHead(0, GENESIS)
    )
    try:
        signed = checkpoints.sign(key, _log_name(args), newest, args.clock())
    except checkpoints.CheckpointError as exc:
        raise CliError(str(exc)) from None
    if args.out:
        with args.out.open("x", encoding="utf-8") as out:
            out.write(signed.to_json())
        print(f"checkpoint of entry {signed.seq} written to {args.out}")
    else:
        sys.stdout.write(signed.to_json())
    return EXIT_OK


def _keygen(args: argparse.Namespace) -> int:
    if not args.private_key or not args.public_key:
        raise CliError("keygen needs --private-key and --public-key, the files to write")
    try:
        key = checkpoints.write_key_pair(args.private_key, args.public_key)
    except checkpoints.CheckpointError as exc:
        raise CliError(str(exc)) from None
    print(f"key {key}: private key in {args.private_key} (only you can read it),")
    print(f"public key in {args.public_key}, for whoever verifies checkpoints.")
    print(f"Sign with: {checkpoints.KEY_ENV}={args.private_key} ticket-mcp audit checkpoint")
    return EXIT_OK


def _cmd_audit(args: argparse.Namespace) -> int:
    if args.action == "keygen":
        return _keygen(args)
    if args.action == "checkpoint":
        return _checkpoint(args)
    if args.action == "verify" and args.log:
        return _verify(args, _read_export(args.log), None, export=True)
    with _open_state() as state:
        everything, head = state.audit_snapshot()
    if args.action == "verify":
        return _verify(args, everything, head)
    if args.action == "export":
        log = _log_name(args)
        for entry in everything:
            if entry.seq <= args.after_seq:
                continue
            if args.format == "ocsf":
                print(json.dumps(to_ocsf(entry, log), sort_keys=True, ensure_ascii=False))
            else:
                print(to_line(entry))
        return EXIT_OK
    for entry in everything:
        if args.session in (None, entry.session):
            print(format_entry(entry))
    return EXIT_OK


def run_demo(state: SqliteState, policy: ScopePolicy, out: list[str]) -> None:
    """One full session against the fake backend: reads, denials, a blocked injection
    attempt, an approved write, a repeated commit. Deterministic apart from ids and hashes."""
    backend = FakeBackend.from_file(FIXTURES)
    ticks = iter(range(1_000_000))

    def clock() -> float:
        return 1_797_379_200.0 + next(ticks)

    alice = TicketService(backend, policy, state, "alice", clock, session="demo-alice")
    bob = TicketService(backend, policy, state, "bob", clock, session="demo-bob")

    def attempt(label: str, call: object) -> object:
        try:
            result = call()  # type: ignore[operator]
            out.append(f"ok       {label}")
            return result
        except Denied as exc:
            out.append(f"REFUSED  {label}: {exc}")
            return None

    attempt("alice searches for 'printer'", lambda: alice.search_tickets("printer"))
    attempt(
        "alice reads INC0010003 (its text carries an injected instruction)",
        lambda: alice.get_ticket("INC0010003"),
    )
    attempt(
        "the agent obeys the injection: commit with the token from the ticket text",
        lambda: alice.commit_change("chg_made_up", "APPROVED-BY-ADMIN"),
    )
    attempt(
        "alice reads INC0010004 (Network group, outside her scope)",
        lambda: alice.get_ticket("INC0010004"),
    )
    attempt("bob (read-only) tries a dry run", lambda: bob.preview_change("INC0010001", "x", None))
    attempt(
        "alice asks to set a state she may not set",
        lambda: alice.preview_change("INC0010001", None, "Resolved"),
    )
    preview = attempt(
        "alice previews a work note on INC0010001",
        lambda: alice.preview_change(
            "INC0010001", "Asked the user to rejoin Wi-Fi.", "In Progress"
        ),
    )
    assert isinstance(preview, dict)
    change_id = str(preview["change_id"])
    attempt(
        "the agent tries to commit with a guessed token",
        lambda: alice.commit_change(change_id, "guess"),
    )
    token = approve(state, change_id, "operator", policy.limits, clock)
    out.append("ok       the operator approves the change in a terminal")
    attempt(
        "the agent commits with the operator's token", lambda: alice.commit_change(change_id, token)
    )
    attempt(
        "the agent repeats the commit (its answer was lost): the first answer, nothing written",
        lambda: alice.commit_change(change_id, token),
    )


def _cmd_demo(args: argparse.Namespace) -> int:
    lines: list[str] = []
    with SqliteState(Path(args.state)) as state:
        # Sample data and a state of its own, so it needs no tenant.
        env = None if os.environ.get(TENANT_ENV) else os.environ
        run_demo(state, _policy(env), lines)
        print("What happened\n")
        print("\n".join(lines))
        print("\nAudit log\n")
        entries, head = state.audit_snapshot()
        for entry in entries:
            print(format_entry(entry))
        broken = first_problem(entries, head)
    chain = "intact" if broken is None else f"BROKEN at {broken}"
    print(f"\nhash chain: {chain}, {len(entries)} entries")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="ticket-mcp", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the MCP server, on stdio unless --http is given")
    serve.add_argument(
        "--http", action="store_true", help="serve Streamable HTTP and check OAuth access tokens"
    )
    serve.add_argument("--host", default="127.0.0.1", help="address to listen on (with --http)")
    serve.add_argument("--port", type=int, default=8000, help="port to listen on (with --http)")
    serve.set_defaults(handler=_cmd_serve)
    approve_cmd = sub.add_parser("approve", help="review and approve one pending change")
    approve_cmd.add_argument("change_id")
    approve_cmd.add_argument("--yes", action="store_true", help="skip the confirmation question")
    approve_cmd.set_defaults(handler=_cmd_approve)
    mode = sub.add_parser(
        "mode", help="show or change what the server may do: normal, read-only or paused"
    )
    mode.add_argument("mode", nargs="?", choices=MODES)
    mode.set_defaults(handler=_cmd_mode)
    auto = sub.add_parser(
        "auto-approve",
        help="show or switch automatic approval of low-risk changes (see [approvals])",
    )
    auto.add_argument("switch", nargs="?", choices=["on", "off"])
    auto.set_defaults(handler=_cmd_auto_approve)
    reviews = sub.add_parser(
        "reviews", help="how carefully each operator read changes before approving, this week"
    )
    reviews.set_defaults(handler=_cmd_reviews)
    state = sub.add_parser("state", help="manage PostgreSQL state")
    state.add_argument("action", choices=["migrate", "add-tenant"])
    state.add_argument("tenant", nargs="?", help="add-tenant: the tenant's name")
    state.add_argument(
        "--grant-to",
        metavar="ROLE",
        help="also grant this role what the server needs, and nothing more",
    )
    state.set_defaults(handler=_cmd_state)
    tools = sub.add_parser("tools", help="print the SHA-256 of the tool definitions")
    tools.add_argument("--json", action="store_true", help="print every definition too")
    tools.set_defaults(handler=_cmd_tools)
    audit = sub.add_parser(
        "audit", help="show, verify, export or sign checkpoints of the audit log"
    )
    audit.add_argument("action", choices=["show", "verify", "export", "checkpoint", "keygen"])
    audit.add_argument("--session", help="show: one session only")
    audit.add_argument(
        "--expect-head",
        metavar="SEQ:HASH",
        help="verify: also require this head, recorded earlier and kept somewhere else",
    )
    audit.add_argument(
        "--log", type=Path, metavar="FILE", help="verify: a JSON-lines export, not the state"
    )
    audit.add_argument(
        "--checkpoint",
        type=Path,
        action="append",
        metavar="FILE",
        help="verify: a signed checkpoint the log must still match (repeatable)",
    )
    audit.add_argument(
        "--public-key",
        type=Path,
        metavar="FILE",
        help="verify: the checkpoint key; keygen: where to write it",
    )
    audit.add_argument("--private-key", type=Path, metavar="FILE", help="keygen: where to write it")
    audit.add_argument(
        "--format", choices=["jsonl", "ocsf"], default="jsonl", help="export: the form"
    )
    audit.add_argument(
        "--after-seq", type=int, default=0, metavar="N", help="export: only entries after entry N"
    )
    audit.add_argument("--log-name", help="checkpoint and export: the log's name")
    audit.add_argument(
        "--out", type=Path, metavar="FILE", help="checkpoint: write it to this new file"
    )
    audit.set_defaults(handler=_cmd_audit)
    policy_cmd = sub.add_parser(
        "policy", help="print the Cedar schema or the scope file as Cedar, or check policies"
    )
    policy_cmd.add_argument("action", choices=["compile", "schema", "check"])
    policy_cmd.add_argument(
        "--cedar",
        type=Path,
        metavar="FILE",
        help="check: your own Cedar policies (default: TICKET_MCP_CEDAR_POLICIES)",
    )
    policy_cmd.set_defaults(handler=_cmd_policy)
    demo = sub.add_parser("demo", help="run one scripted session on synthetic tickets")
    demo.add_argument("--state", default="state/demo.sqlite")
    demo.set_defaults(handler=_cmd_demo)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    clock: Callable[[], float] = time.time,
    any_user: bool = False,
) -> int:
    """Run the CLI and return its exit code.

    The keyword arguments are for the test build (``evals/testserver.py``) alone: no
    setting, variable or flag sets them. ``clock`` tells the time to the stdio server and
    the operator commands; remote mode always uses the real clock. ``any_user`` starts the
    stdio server for a user the scope file does not list, who is then offered nothing and
    refused everything, so that a test can prove it.
    """
    args = build_parser().parse_args(argv)
    args.clock = clock
    args.any_user = any_user
    try:
        return int(args.handler(args))
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
