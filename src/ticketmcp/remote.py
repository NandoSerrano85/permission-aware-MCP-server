"""Remote mode: the server over Streamable HTTP, as an OAuth 2.1 resource server.

Under the 2026-07-28 specification an HTTP server only checks tokens. An external
authorization server (Okta, Entra, Auth0, Keycloak and so on) signs users in and issues
them; this module checks each one and maps it to a user in the scope file:

- the signature, against the issuer's published keys, with an allowlist of algorithms;
- the issuer, the expiry, and an audience equal to this server's URL (RFC 8707), so a
  token issued for some other service is refused;
- the `sub` claim, which must be a user's `subject` in the scope file. Nothing else
  names the user: not the client, not a header, not an argument.

A token issued to a program for itself (the client credentials extension) is accepted
only for a user the scope file marks `service = true`. Enterprise-managed authorization
needs nothing here: the authorization server takes the identity provider's assertion and
issues an ordinary token.

Every request carries its own token, so one process serves many users. Each user has
their own ``TicketService``, built on first use. Rate limits are counted in the state
store, so every replica shares them. Pending changes
and search cursors are bound to that user, so a change proposed under one person's token
cannot be committed under another's.

Reading needs the `tickets:read` scope. Calling the write tool also needs
`tickets:write`: a token without it is answered with a 403 `insufficient_scope`
challenge, so the client can ask the user for more access (step-up), and the service
refuses the call again on its own in case a client reaches it without that header.

One server can serve several tenants. Each is an app of its own, as above, at
``/t/<tenant>/``: its own authorization server, scope file, ticketing system and state.
The tenant comes from the URL and is proven by the token, whose issuer and audience must
be that tenant's, so a token for one tenant is refused at every other.

The client's token is never sent on to the ticketing system: that keeps its own
credential, as in local mode.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import anyio.to_thread
import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.routes import build_resource_metadata_url
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from opentelemetry.trace import SpanKind
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.routing import BaseRoute, Mount, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ticketmcp import telemetry
from ticketmcp.adapters.servicenow_auth import PerUserServiceNow
from ticketmcp.approval_page import ApprovalPage, ApprovalPageConfig
from ticketmcp.domain.models import WRITE_TOOL
from ticketmcp.domain.policy import PolicyEngine
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.ports import ApprovalNotifier, StateStore, TicketBackend
from ticketmcp.push import PushApprovals
from ticketmcp.server import ScopedServer, build_server, refusals
from ticketmcp.service import TicketService
from ticketmcp.slack_actions import SlackActions

log = logging.getLogger(__name__)

READ_SCOPE = "tickets:read"
WRITE_SCOPE = "tickets:write"
MCP_PATH = "/mcp"

# Asymmetric only. "none" and the HMAC family are refused outright: with HS256 the
# issuer's public key could be used as a shared secret to forge a token.
ALLOWED_ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)


class RemoteConfigError(ValueError):
    """Remote mode is configured in a way that would not be safe to run."""


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class RemoteConfig:
    """How the server is reached and whose tokens it accepts.

    ``public_url`` is the URL clients use, ending in ``/mcp``. It is also the resource
    identifier: every token's audience must be exactly this.
    """

    public_url: str
    issuer: str
    jwks_url: str
    algorithms: tuple[str, ...] = ("RS256", "ES256")
    allowed_origins: tuple[str, ...] = ()
    bind_host: str = "127.0.0.1"
    port: int = 8000
    leeway_seconds: int = 30
    extra_hosts: tuple[str, ...] = field(default=())
    # The OAuth client the approval page signs operators in with. Without it there is
    # no approval page.
    approval_client_id: str | None = None
    # Origins the approval page may call besides the issuer's (a token endpoint on
    # another host).
    approval_connect_origins: tuple[str, ...] = ()
    # The tenant this is the server for, when one process serves several.
    tenant: str | None = None

    def __post_init__(self) -> None:
        url = urlsplit(self.public_url)
        if url.scheme not in ("http", "https") or not url.hostname:
            raise RemoteConfigError("the public URL must be an http or https URL")
        expected = f"{self.path_prefix}{MCP_PATH}"
        if self.tenant is None:
            if url.path.rstrip("/") != MCP_PATH:
                raise RemoteConfigError(f"the public URL must end in {MCP_PATH}")
        elif url.path.rstrip("/") != expected:
            raise RemoteConfigError(f"tenant {self.tenant}'s public URL must end in {expected}")
        if url.query or url.fragment:
            raise RemoteConfigError("the public URL must not have a query or fragment")
        if url.scheme != "https" and not _is_loopback(url.hostname):
            raise RemoteConfigError("the public URL must use https unless it is on this machine")
        for label, value in (("issuer", self.issuer), ("JWKS URL", self.jwks_url)):
            parsed = urlsplit(value)
            if parsed.scheme != "https" and not (
                parsed.scheme == "http" and parsed.hostname and _is_loopback(parsed.hostname)
            ):
                raise RemoteConfigError(f"the {label} must use https")
        if not self.algorithms:
            raise RemoteConfigError("at least one token signing algorithm is needed")
        refused = sorted(set(self.algorithms) - ALLOWED_ALGORITHMS)
        if refused:
            raise RemoteConfigError(
                f"refused signing algorithms {refused}: only asymmetric ones are allowed"
            )
        for origin in self.allowed_origins:
            parsed = urlsplit(origin)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.path:
                raise RemoteConfigError(
                    f"allowed origin {origin!r} must be a scheme and host, such as "
                    "https://app.example.com"
                )
        if not 0 < self.port < 65536:
            raise RemoteConfigError("the port must be between 1 and 65535")
        if not 0 <= self.leeway_seconds <= 300:
            raise RemoteConfigError("clock leeway must be between 0 and 300 seconds")
        if self.approval_client_id is not None and (
            not self.approval_client_id.strip() or not self.approval_client_id.isprintable()
        ):
            raise RemoteConfigError("the approval page's client id must be a non-empty string")
        for origin in self.approval_connect_origins:
            parsed = urlsplit(origin)
            if parsed.scheme != "https" or not parsed.hostname or parsed.path:
                raise RemoteConfigError(
                    f"approval page origin {origin!r} must be https and a host only, such as "
                    "https://login.example.com"
                )

    @property
    def path_prefix(self) -> str:
        """Where this server's paths start: nowhere in particular, or under its tenant."""
        return f"/t/{self.tenant}" if self.tenant else ""

    @property
    def resource(self) -> str:
        return self.public_url.rstrip("/")

    def transport_security(self) -> TransportSecuritySettings:
        """Host and Origin checks, always on. A browser page on another site cannot reach
        the server through a user's browser (DNS rebinding), whatever host it binds to."""
        url = urlsplit(self.public_url)
        host = url.hostname or ""
        hosts = {url.netloc.lower(), host.lower(), *(h.lower() for h in self.extra_hosts)}
        origins = {
            f"{url.scheme}://{url.netloc}".lower(),
            *(o.lower() for o in self.allowed_origins),
        }
        if _is_loopback(host):
            hosts |= {"127.0.0.1:*", "localhost:*", "[::1]:*"}
            origins |= {"http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"}
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=sorted(hosts),
            allowed_origins=sorted(origins),
        )

    def auth_settings(self) -> AuthSettings:
        return AuthSettings(
            issuer_url=AnyHttpUrl(self.issuer),
            resource_server_url=AnyHttpUrl(self.resource),
            required_scopes=[READ_SCOPE],
            scopes_supported=[READ_SCOPE, WRITE_SCOPE],
            # The SDK leaves this off unless asked; without it, a token issued for any
            # other resource at the same authorization server would be accepted.
            validate_token_resource=True,
        )


KeySource = Callable[[str], Any]
"""Given a token, the public key that should have signed it. Raises when there is none."""


def jwks_key_source(jwks_url: str) -> KeySource:
    """Keys from the issuer's JWKS endpoint, cached for five minutes, and fetched again when
    a token names a key ID the cache does not have (the issuer has rotated its keys)."""
    # Not cache_keys: that cache never expires, so a key the issuer withdraws, as after a
    # leak, would be trusted for as long as the server runs.
    client = jwt.PyJWKClient(jwks_url, cache_keys=False, lifespan=300, timeout=10)

    def key_for(token: str) -> Any:
        return client.get_signing_key_from_jwt(token).key

    return key_for


class JwtVerifier:
    """Checks a JWT access token and reports who it was issued to.

    Returns ``None`` for any token that fails a check, so the SDK answers 401; the reason
    is logged here without the token.
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        key_source: KeySource,
        algorithms: Sequence[str],
        leeway_seconds: int = 30,
    ) -> None:
        refused = sorted(set(algorithms) - ALLOWED_ALGORITHMS)
        if refused or not algorithms:
            raise RemoteConfigError(f"refused signing algorithms {refused}")
        self._issuer = issuer
        self._audience = audience
        self._key_source = key_source
        self._algorithms = list(algorithms)
        self._leeway = leeway_seconds

    async def verify_token(self, token: str) -> AccessToken | None:
        # Fetching keys is network I/O: keep it off the event loop.
        return await anyio.to_thread.run_sync(self.verify_now, token)

    def verify_now(self, token: str) -> AccessToken | None:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") not in self._algorithms:
                log.warning("token refused: algorithm %r is not allowed", header.get("alg"))
                return None
            claims = jwt.decode(
                token,
                self._key_source(token),
                algorithms=self._algorithms,
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except Exception as exc:
            # Not only PyJWTError: a key of the wrong type for the token's algorithm
            # raises TypeError, and a key source can fail in its own ways. A verifier that
            # crashes answers 500, which some clients retry; this one answers 401.
            log.warning("token refused: %s", type(exc).__name__)
            return None
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            log.warning("token refused: no subject")
            return None
        client = _client(claims)
        return AccessToken(
            token=token,
            client_id=client or "unknown",
            scopes=_scopes(claims),
            expires_at=int(claims["exp"]),
            # Checked against the audience above; reported so the SDK checks it again.
            resource=self._audience,
            subject=subject,
            claims={"iss": claims["iss"], "machine": _is_machine(claims, subject, client)},
        )


def _client(claims: dict[str, Any]) -> str | None:
    """The client the token was issued to: `client_id` (RFC 9068), `azp` (Auth0, Entra,
    Keycloak), `cid` (Okta) or `appid` (Entra's older tokens)."""
    for name in ("client_id", "azp", "cid", "appid"):
        value = claims.get(name)
        if isinstance(value, str) and value:
            return value
    return None


def _is_machine(claims: dict[str, Any], subject: str, client: str | None) -> bool:
    """Whether the token says it was issued to a program for itself, with no person:
    its subject is the client (RFC 9068), or Entra's `idtyp` or Auth0's `gty` says so.
    Not every authorization server says, so this is a backstop to `service = true`."""
    return (
        subject == client
        or claims.get("idtyp") == "app"
        or claims.get("gty") == "client-credentials"
    )


def _scopes(claims: dict[str, Any]) -> list[str]:
    """Scopes from `scope` (a space-separated string, RFC 9068) or `scp` (a list, as
    Entra and Okta send it)."""
    raw = claims.get("scope", claims.get("scp", ""))
    items: Iterable[Any] = (
        raw.split() if isinstance(raw, str) else raw if isinstance(raw, list) else ()
    )
    return sorted({item for item in items if isinstance(item, str) and item})


def _token_check(tool: str) -> str | None:
    """Why the current request's token may not call this tool, if it may not."""
    token = get_access_token()
    if token is None:
        return "no access token"
    if tool == WRITE_TOOL and WRITE_SCOPE not in token.scopes:
        return f"the access token lacks the {WRITE_SCOPE} scope"
    if READ_SCOPE not in token.scopes:
        return f"the access token lacks the {READ_SCOPE} scope"
    return None


def unmapped_user(subject: str) -> str:
    """The audit name for a token whose subject matches no user. It is never a key in
    the scope file, so every check refuses it, and every refusal is still audited."""
    return f"unmapped:{subject[:64]}"


class ServiceDirectory:
    """One ``TicketService`` per user, chosen by the current request's token."""

    def __init__(
        self,
        backend: TicketBackend | PerUserServiceNow,
        policy: ScopePolicy,
        state: StateStore,
        *,
        enabled_tools: frozenset[str] | None = None,
        read_only: bool = False,
        notifier: ApprovalNotifier | None = None,
        engine: PolicyEngine | None = None,
        push: PushApprovals | None = None,
    ) -> None:
        """``backend`` is one shared connection, or ``PerUserServiceNow`` to call the
        ticketing system as each user. ``notifier`` tells operators about each change
        that awaits approval. ``engine`` decides access, the scope file unless given."""
        self._backend = backend
        self._policy = policy
        self._engine: PolicyEngine = engine if engine is not None else policy
        self._state = state
        self._enabled_tools = enabled_tools
        self._read_only = read_only
        self._notifier = notifier
        self._push = push
        self._services: dict[str, TicketService] = {}
        self._lock = threading.Lock()

    def user_for(self, token: AccessToken | None) -> str:
        subject = token.subject if token is not None else None
        if not subject:
            return unmapped_user("")
        user = self._policy.user_for_subject(subject)
        if user is None:
            return unmapped_user(subject)
        machine = token is not None and bool((token.claims or {}).get("machine"))
        if machine and not self._policy.is_service(user):
            log.warning("token refused: issued to a program, and %r is not a service", user)
            # No such user, so every check refuses it and the refusal says why.
            return f"unmarked-service:{user}"
        return user

    def service_for(self, user: str) -> TicketService:
        with self._lock:
            service = self._services.get(user)
            if service is None:
                per_user = isinstance(self._backend, PerUserServiceNow)
                backend = (
                    self._backend.for_user(user)
                    if isinstance(self._backend, PerUserServiceNow)
                    else self._backend
                )
                service = TicketService(
                    backend,
                    self._policy,
                    self._state,
                    user,
                    enabled_tools=self._enabled_tools,
                    read_only=self._read_only,
                    token_check=_token_check,
                    account=f"user:{user}" if per_user else "shared",
                    notifier=self._notifier,
                    engine=self._engine,
                    push=self._push,
                )
                self._services[user] = service
            return service

    @property
    def push(self) -> PushApprovals | None:
        return self._push

    @property
    def policy(self) -> ScopePolicy:
        return self._policy

    @property
    def state(self) -> StateStore:
        return self._state

    def current(self) -> TicketService:
        """The service for whoever sent the request being handled."""
        return self.service_for(self.user_for(get_access_token()))

    def may_write(self, user: str) -> bool:
        return self._engine.check_tool(user, WRITE_TOOL) is None


class StepUpForWrites:
    """Answers a call to the write tool with a 403 `insufficient_scope` challenge when the
    user's scope allows writing but their token lacks `tickets:write`.

    Under 2026-07-28 every request names its method and tool in the `Mcp-Method` and
    `Mcp-Name` headers, and the SDK refuses a request whose headers disagree with its
    body, so the tool can be known here without reading the body. A request without the
    headers is still refused by the service; it just gets no challenge.
    """

    def __init__(self, app: ASGIApp, directory: ServiceDirectory, metadata_url: str) -> None:
        self._app = app
        self._directory = directory
        self._metadata_url = metadata_url

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        user = scope.get("user")
        if (
            scope["type"] == "http"
            and scope["method"] == "POST"
            and isinstance(user, AuthenticatedUser)
        ):
            headers = Headers(scope=scope)
            token = user.access_token
            if (
                headers.get("mcp-method") == "tools/call"
                and headers.get("mcp-name") == WRITE_TOOL
                and WRITE_SCOPE not in token.scopes
            ):
                name = self._directory.user_for(token)
                if self._directory.may_write(name):
                    service = self._directory.service_for(name)
                    await anyio.to_thread.run_sync(
                        service.record_refusal,
                        WRITE_TOOL,
                        f"step-up: the access token lacks the {WRITE_SCOPE} scope",
                    )
                    await self._challenge(send)
                    return
        await self._app(scope, receive, send)

    async def _challenge(self, send: Send) -> None:
        challenge = (
            'Bearer error="insufficient_scope", '
            f'error_description="Required scope: {WRITE_SCOPE}", '
            f'resource_metadata="{self._metadata_url}", '
            f'scope="{READ_SCOPE} {WRITE_SCOPE}"'
        )
        body = (
            b'{"error":"insufficient_scope","error_description":"Required scope: '
            + WRITE_SCOPE.encode()
            + b'"}'
        )
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", challenge.encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class AuditRefusedCalls:
    """Audits the tool calls that the SDK's transport refuses on its own: a body that is not
    a well-formed request, an incomplete envelope, or headers that say something other than
    the body, which could have got a call past a gateway. The server's middleware, which
    audits the other refusals, never sees these."""

    def __init__(self, app: ASGIApp, server: ScopedServer) -> None:
        self._app = app
        self._server = server

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        body = bytearray()  # no longer than the SDK's limit: it stops reading there
        held: Message | None = None
        audited: list[str] = []

        async def receiving() -> Message:
            message = await receive()
            if message["type"] == "http.request":
                body.extend(message.get("body", b""))
            return message

        async def sending(message: Message) -> None:
            nonlocal held
            if (
                message["type"] == "http.response.start"
                and message["status"] == 400
                and Headers(raw=message["headers"]).get("content-type") == "application/json"
            ):
                held = message
                return
            if held is not None:
                if not audited:
                    error = json.loads(message["body"])["error"]
                    await anyio.to_thread.run_sync(self._server.refused_post, bytes(body), error)
                await send(held)
                held = None
            await send(message)

        marker = refusals.set(audited)
        try:
            await self._app(scope, receiving, sending)
        finally:
            refusals.reset(marker)


def build_http_app(
    config: RemoteConfig,
    directory: ServiceDirectory,
    verifier: JwtVerifier,
    slack: SlackActions | None = None,
) -> Starlette:
    """The ASGI app: the MCP endpoint at ``/mcp``, the Protected Resource Metadata
    document clients read to find the authorization server, and the approval page at
    ``/approve`` when an approval client id is configured, and ``/slack/actions`` when
    Slack approvals are."""
    server = build_server(directory.current, auth=config.auth_settings(), token_verifier=verifier)
    app = server.streamable_http_app(
        streamable_http_path=MCP_PATH,
        # 2026-07-28 has no protocol sessions: any replica can serve any request.
        stateless_http=True,
        json_response=True,
        transport_security=config.transport_security(),
        host=config.bind_host,
    )
    metadata_url = str(build_resource_metadata_url(AnyHttpUrl(config.resource)))
    for route in app.routes:
        if isinstance(route, Route) and route.path == MCP_PATH:
            # Outside the token checks, but those never answer 400.
            audited = AuditRefusedCalls(route.app, server)
            route.app = StepUpForWrites(audited, directory, metadata_url)
            break
    else:  # pragma: no cover - the SDK always adds the route
        raise RuntimeError("the MCP route is missing")
    if config.approval_client_id:
        page = ApprovalPage(
            ApprovalPageConfig(
                client_id=config.approval_client_id,
                issuer=config.issuer,
                resource=config.resource,
                connect_origins=config.approval_connect_origins,
            ),
            directory.policy,
            directory.state,
            verifier.verify_now,
            released=directory.push.released if directory.push else None,
        )
        app.router.routes.extend(page.routes())
    if slack is not None:
        app.router.routes.extend(slack.routes())
    app.add_middleware(
        TracedHTTP,
        routes=frozenset(r.path for r in app.router.routes if isinstance(r, Route)),
    )
    return app


def build_tenants_app(tenants: Sequence[tuple[RemoteConfig, Starlette]]) -> Starlette:
    """Each tenant's app under ``/t/<tenant>/``, and its Protected Resource Metadata at
    the well-known path clients derive from its URL (RFC 9728)."""
    routes: list[BaseRoute] = []
    for config, app in tenants:
        if config.tenant is None:
            raise RemoteConfigError("every app served together needs its tenant")
        metadata = urlsplit(str(build_resource_metadata_url(AnyHttpUrl(config.resource)))).path
        found = [r for r in app.routes if isinstance(r, Route) and r.path == metadata]
        if not found:  # pragma: no cover - the SDK always adds the route
            raise RuntimeError("the protected resource metadata route is missing")
        routes.extend(found)
        routes.append(Mount(config.path_prefix, app=app))

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        # A mounted app's lifespan is not run by itself, and the MCP transport needs it.
        async with AsyncExitStack() as running:
            for _config, app in tenants:
                await running.enter_async_context(app.router.lifespan_context(app))
            yield

    return Starlette(routes=routes, lifespan=lifespan)


_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


class TracedHTTP:
    """A server span for each HTTP request: the method, the route if it is one of the
    server's own, and the status. Never the query, the headers or the body. A W3C
    ``traceparent`` header continues the caller's trace."""

    def __init__(self, app: ASGIApp, routes: frozenset[str]) -> None:
        self._app = app
        self._routes = routes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        method = scope["method"] if scope["method"] in _METHODS else "_OTHER"
        # Under a tenant's mount the path still starts with the mount's.
        root = scope.get("root_path", "")
        own = scope["path"].removeprefix(root)
        route = f"{root}{own}" if own in self._routes else None
        carrier = {
            key.decode("latin-1"): value.decode("latin-1")
            for key, value in scope["headers"]
            if key in (b"traceparent", b"tracestate")
        }
        attributes = {"http.request.method": method}
        if route is not None:
            attributes["http.route"] = route
        with telemetry.span(
            f"{method} {route}" if route else method,
            attributes,
            kind=SpanKind.SERVER,
            parent=telemetry.parent_from(carrier),
        ) as span:

            async def sending(message: Message) -> None:
                if message["type"] == "http.response.start":
                    span.set_attribute("http.response.status_code", message["status"])
                    if message["status"] >= 500:
                        telemetry.failed(str(message["status"]))
                await send(message)

            await self._app(scope, receive, sending)
