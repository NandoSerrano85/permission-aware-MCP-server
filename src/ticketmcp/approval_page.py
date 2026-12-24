"""The approval page: operators approve pending changes in a browser, in remote mode.

The page is a static browser app. It signs the operator in with the same authorization
server the MCP clients use (authorization code with PKCE, RFC 7636), asking for a token
whose audience is this server and whose scope includes `tickets:approve`. It then calls
the two endpoints below with that token as a bearer. The server stays a resource
server: it keeps no session and sets no cookie, so another site cannot make an
operator's browser approve anything.

An operator is a user in the scope file with ``may_approve = true`` and a ``subject``.
The token must also have been issued to this page's own client. An agent's client can get
a token for the same person, with no one present to see it (enterprise-managed
authorization), and it must not be able to approve with it.
That puts operators and requesters in one namespace, so a high-risk change is refused to
the person who asked for it here as at the terminal.

What the operator approves is what they were shown: the page sends back the fingerprint
of the change it displayed, and nothing is approved if the stored change differs. The
token is shown once, to the operator whose approval completes the change.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

import anyio.to_thread
from mcp.server.auth.provider import AccessToken
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ticketmcp.dashboard import RangeError, overview
from ticketmcp.domain.audit import hash_arguments
from ticketmcp.domain.models import PendingChange
from ticketmcp.domain.outcomes import was_rejected
from ticketmcp.domain.sanitize import visible
from ticketmcp.domain.scopes import ScopePolicy
from ticketmcp.operator import (
    ApprovalError,
    UnknownChangeError,
    approve_as_shown,
    describe,
    show_to,
)
from ticketmcp.ports import StateStore

log = logging.getLogger(__name__)

APPROVE_SCOPE = "tickets:approve"
PAGE_PATH = "/approve"
SESSION = "approval-page"
_MAX_BODY = 4096
_CHANGE_ID_MAX = 64
_NO_STORE = {"cache-control": "no-store", "pragma": "no-cache"}

Verify = Callable[[str], AccessToken | None]


@dataclass(frozen=True, slots=True)
class ApprovalPageConfig:
    """What the page needs to sign an operator in."""

    client_id: str
    issuer: str
    resource: str
    # Origins the page may call besides this server: the authorization server's, for
    # its discovery document and token endpoint.
    connect_origins: tuple[str, ...] = ()

    def connect_src(self) -> str:
        issuer = urlsplit(self.issuer)
        origins = {f"{issuer.scheme}://{issuer.netloc}", *self.connect_origins}
        return " ".join(["'self'", *sorted(origins)])


# The page's files besides index.html. The scripts are ES modules that import each other.
_ASSETS: dict[str, str] = {
    "app.css": "text/css",
    "app.js": "text/javascript",
    "dashboard.js": "text/javascript",
    "charts.js": "text/javascript",
}


def _asset(name: str) -> bytes:
    return (resources.files("ticketmcp") / "approval_assets" / name).read_bytes()


class _RefusedError(Exception):
    def __init__(self, status: int, message: str, challenge: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.challenge = challenge


def _error(exc: _RefusedError) -> JSONResponse:
    headers = dict(_NO_STORE)
    if exc.challenge:
        headers["www-authenticate"] = exc.challenge
    return JSONResponse({"error": str(exc)}, status_code=exc.status, headers=headers)


class ApprovalPage:
    """The page's routes, bound to one state store and scope policy."""

    def __init__(
        self,
        config: ApprovalPageConfig,
        policy: ScopePolicy,
        state: StateStore,
        verify: Verify,
        clock: Callable[[], float] = time.time,
        released: Callable[[PendingChange], bool] | None = None,
    ) -> None:
        """``released`` says whether a push completed a change's approval."""
        self._released = released
        self._config = config
        self._policy = policy
        self._state = state
        self._verify = verify
        self._clock = clock

    def routes(self) -> list[Route]:
        return [
            Route(PAGE_PATH, self._page, methods=["GET"]),
            *(Route(f"{PAGE_PATH}/{name}", self._file(name), methods=["GET"]) for name in _ASSETS),
            Route(f"{PAGE_PATH}/config.json", self._settings, methods=["GET"]),
            Route(f"{PAGE_PATH}/api/overview", self._overview, methods=["GET"]),
            Route(
                f"{PAGE_PATH}/api/changes/{{change_id}}",
                self._guarded(self._show),
                methods=["GET"],
            ),
            Route(
                f"{PAGE_PATH}/api/changes/{{change_id}}",
                self._guarded(self._approve),
                methods=["POST"],
            ),
        ]

    # --- the static page ---

    def _headers(self) -> dict[str, str]:
        return {
            "content-security-policy": (
                "default-src 'none'; script-src 'self'; style-src 'self'; "
                f"connect-src {self._config.connect_src()}; img-src 'self'; "
                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            ),
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "x-frame-options": "DENY",
            "cache-control": "no-cache",
        }

    async def _page(self, request: Request) -> Response:
        return Response(_asset("index.html"), media_type="text/html", headers=self._headers())

    def _file(self, name: str) -> Callable[[Request], Awaitable[Response]]:
        kind = _ASSETS[name]

        async def endpoint(request: Request) -> Response:
            return Response(_asset(name), media_type=kind, headers=self._headers())

        return endpoint

    async def _settings(self, request: Request) -> Response:
        return JSONResponse(
            {
                "issuer": self._config.issuer,
                "client_id": self._config.client_id,
                "resource": self._config.resource,
                "scope": APPROVE_SCOPE,
            },
            headers=self._headers(),
        )

    # --- the API ---

    def _guarded(
        self, handler: Callable[[Request, str, str], Awaitable[Response]]
    ) -> Callable[[Request], Awaitable[Response]]:
        async def endpoint(request: Request) -> Response:
            try:
                operator = await self._operator(request)
                change_id = request.path_params["change_id"]
                if not change_id.startswith("chg_") or len(change_id) > _CHANGE_ID_MAX:
                    raise _RefusedError(404, "no pending change with this id")
                return await handler(request, operator, change_id)
            except _RefusedError as exc:
                return _error(exc)

        return endpoint

    async def _operator(self, request: Request) -> str:
        """The scope-file user the request's token names, if they may approve."""
        challenge = f'Bearer resource="{self._config.resource}", scope="{APPROVE_SCOPE}"'
        scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not bearer.strip():
            raise _RefusedError(401, "sign in to approve changes", challenge)
        token = await anyio.to_thread.run_sync(self._verify, bearer.strip())
        if token is None or not token.subject:
            raise _RefusedError(401, "the sign-in is not valid; sign in again", challenge)
        if APPROVE_SCOPE not in token.scopes:
            raise _RefusedError(
                403,
                f"the sign-in lacks the {APPROVE_SCOPE} scope",
                f'Bearer error="insufficient_scope", scope="{APPROVE_SCOPE}"',
            )
        user = self._policy.user_for_subject(token.subject)
        name = user or f"unmapped:{token.subject[:64]}"
        machine = bool((token.claims or {}).get("machine"))
        if machine or token.client_id != self._config.client_id:
            client = visible(token.client_id[:64])
            await anyio.to_thread.run_sync(
                self._refusal,
                name,
                f"the token is a program's, or was issued to another client ({client})",
            )
            raise _RefusedError(403, "this sign-in was not made by the approval page")
        scope = self._policy.users.get(user) if user else None
        if user is None or scope is None or not scope.may_approve:
            await anyio.to_thread.run_sync(self._refusal, name, "not an operator")
            raise _RefusedError(403, "you are not an operator on this server")
        return user

    def _refusal(self, operator: str, detail: str) -> None:
        self._state.append_audit(
            self._clock(),
            SESSION,
            operator,
            "approve",
            hash_arguments({}),
            "refused",
            f"approval page: {detail}",
        )

    def _view(self, pending: PendingChange) -> dict[str, Any]:
        approvers = self._state.approvals(pending.change_id)
        now = self._clock()
        status = (
            "rejected"
            if was_rejected(pending.outcome)
            else "committed"
            if pending.used_at is not None
            else "approved"
            if pending.token_hash is not None
            else "expired"
            if now >= pending.expires_at
            else "awaiting approval"
        )
        return {
            "change_id": pending.change_id,
            "ticket": visible(pending.ticket_number),
            "requested_by": visible(pending.user),
            "risk": pending.risk,
            "approvals_needed": pending.approvals_needed,
            "approved_by": [visible(name) for name in approvers],
            "status": status,
            "by_push": self._released is not None and self._released(pending),
            "expires_in_seconds": max(0, int(pending.expires_at - now)),
            # The same screen the terminal shows, escaped the same way.
            "screen": describe(pending, approvers),
            "fingerprint": pending.fingerprint,
        }

    async def _overview(self, request: Request) -> Response:
        """The dashboard: the queue, outcomes and approvals over a range, and the limits."""
        try:
            operator = await self._operator(request)
            try:
                tz_offset = int(request.query_params.get("tz", "0"))
            except ValueError:
                raise _RefusedError(400, "tz must be minutes east of UTC") from None
            range_name = request.query_params.get("range", "7d")
            try:
                view = await anyio.to_thread.run_sync(
                    lambda: overview(
                        self._state, self._policy, self._clock(), range_name, tz_offset
                    )
                )
            except RangeError as exc:
                raise _RefusedError(400, str(exc)) from None
        except _RefusedError as exc:
            return _error(exc)
        return JSONResponse({**view, "you": visible(operator)}, headers=_NO_STORE)

    async def _show(self, request: Request, operator: str, change_id: str) -> Response:
        pending = await anyio.to_thread.run_sync(self._state.get_pending, change_id)
        if pending is None:
            raise _RefusedError(404, "no pending change with this id")
        view = await anyio.to_thread.run_sync(self._view, pending)
        await anyio.to_thread.run_sync(
            lambda: show_to(self._state, pending, operator, "approval page", self._clock())
        )
        return JSONResponse({**view, "you": visible(operator)}, headers=_NO_STORE)

    async def _approve(self, request: Request, operator: str, change_id: str) -> Response:
        body = await request.body()
        if len(body) > _MAX_BODY:
            raise _RefusedError(413, "the request is too large")
        try:
            shown = json.loads(body)["fingerprint"]
        except (ValueError, KeyError, TypeError):
            raise _RefusedError(400, "send the fingerprint of the change you were shown") from None
        if not isinstance(shown, str):
            raise _RefusedError(400, "send the fingerprint of the change you were shown")
        return await anyio.to_thread.run_sync(self._record, operator, change_id, shown)

    def _record(self, operator: str, change_id: str, shown: str) -> Response:
        try:
            progress = approve_as_shown(
                self._state,
                change_id,
                operator,
                shown,
                self._policy.limits,
                self._clock,
                channel="approval page",
                session=SESSION,
            )
        except UnknownChangeError as exc:
            raise _RefusedError(404, str(exc)) from None
        except ApprovalError as exc:
            raise _RefusedError(409, str(exc)) from None
        return JSONResponse(
            {
                "approved_by": [visible(name) for name in progress.approvers],
                "approvals_needed": progress.needed,
                "token": progress.token,
                "token_minutes": self._policy.limits.approval_token_minutes,
            },
            headers=_NO_STORE,
        )
