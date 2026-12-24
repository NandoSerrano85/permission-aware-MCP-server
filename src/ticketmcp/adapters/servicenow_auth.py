"""Call ServiceNow as each person, not as one shared integration account.

ServiceNow's OAuth JWT bearer grant: the server signs a short JWT whose ``sub`` names a
ServiceNow user, posts it to ``/oauth_token.do`` with the OAuth client's id and secret,
and gets an access token for that user. ServiceNow checks the signature against the
certificate its admin registered for the key id, and matches ``sub`` against the user
field the admin chose (user name or email). Every call then runs with that user's roles
and ACLs, and the ticket's history names that user.

The grant issues no refresh token, so a new JWT is exchanged when the access token is
about to expire, or once after ServiceNow refuses one.

The private key, the client secret and the tokens appear in no log line, no error
message and no ``repr``.
"""

from __future__ import annotations

import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from ticketmcp.adapters.servicenow import ServiceNowBackend, instance_base
from ticketmcp.domain import sanitize
from ticketmcp.domain.models import Change, Ticket
from ticketmcp.ports import BackendError

GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ASSERTION_SECONDS = 300
# Exchange a new token this long before the current one expires.
EARLY_SECONDS = 60


def load_signing_key(path: str) -> RSAPrivateKey:
    """The RSA private key the server signs its JWTs with.

    Raises:
        BackendError: if the file is missing, readable by other users, or not an
            unencrypted RSA private key in PEM form.
    """
    if not path:
        raise BackendError("SERVICENOW_JWT_KEY_FILE must name the server's private key file")
    file = Path(path)
    try:
        mode = file.stat().st_mode
        data = file.read_bytes()
    except OSError:
        raise BackendError("SERVICENOW_JWT_KEY_FILE cannot be read") from None
    if os.name == "posix" and stat.S_IMODE(mode) & 0o077:
        raise BackendError(
            "SERVICENOW_JWT_KEY_FILE is readable by other users; run chmod 600 on it"
        )
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError):
        raise BackendError(
            "SERVICENOW_JWT_KEY_FILE is not an unencrypted PEM private key"
        ) from None
    if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
        raise BackendError("SERVICENOW_JWT_KEY_FILE must hold an RSA key of 2048 bits or more")
    return key


class JwtBearerAuth(httpx.Auth):
    """httpx authentication that acts as one ServiceNow user via the JWT bearer grant."""

    def __init__(
        self,
        token_url: str,
        client_id: str,
        client_secret: str,
        key: RSAPrivateKey,
        key_id: str,
        servicenow_user: str,
        *,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        timeout: float = 15.0,
    ) -> None:
        if not client_id or not client_secret or not key_id:
            raise BackendError(
                "SERVICENOW_CLIENT_ID, SERVICENOW_CLIENT_SECRET and SERVICENOW_JWT_KEY_ID "
                "must all be set"
            )
        if not servicenow_user:
            raise BackendError("no ServiceNow user is configured for this user")
        self._token_url = token_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._key = key
        self._key_id = key_id
        self.servicenow_user = servicenow_user
        self._clock = clock
        self._http = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False)
        self._lock = threading.Lock()
        self._token: str | None = None
        self._expires_at = 0.0

    def __repr__(self) -> str:
        return "JwtBearerAuth(<credentials hidden>)"

    def close(self) -> None:
        self._http.close()

    def _assertion(self) -> str:
        now = int(self._clock())
        claims = {
            "iss": self._client_id,
            "aud": self._client_id,
            "sub": self.servicenow_user,
            "iat": now,
            "exp": now + ASSERTION_SECONDS,
            "jti": secrets.token_urlsafe(16),
        }
        return jwt.encode(claims, self._key, algorithm="RS256", headers={"kid": self._key_id})

    def _exchange(self) -> None:
        try:
            response = self._http.post(
                self._token_url,
                data={
                    "grant_type": GRANT_TYPE,
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "assertion": self._assertion(),
                },
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise BackendError(f"ticketing system unreachable ({type(exc).__name__})") from None
        if response.status_code != 200:
            # The body is not repeated: it may echo what was sent.
            raise BackendError(
                f"ticketing system would not issue a token for this user "
                f"(HTTP {response.status_code}); check the user mapping and the OAuth client"
            )
        try:
            body: dict[str, Any] = response.json()
            token = body["access_token"]
            lifetime = float(body.get("expires_in", 0))
        except (ValueError, KeyError, TypeError):
            raise BackendError("ticketing system returned an unexpected token response") from None
        if not isinstance(token, str) or not token or lifetime <= 0:
            raise BackendError("ticketing system returned an unexpected token response")
        self._token = token
        self._expires_at = self._clock() + lifetime

    def _current(self, refused: str | None = None) -> str:
        with self._lock:
            # After a refusal, exchange again only if no other request already did.
            stale = refused is not None and self._token == refused
            if stale or self._token is None or self._clock() >= self._expires_at - EARLY_SECONDS:
                self._exchange()
            assert self._token is not None
            return self._token

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        token = self._current()
        request.headers["Authorization"] = f"Bearer {token}"
        response = yield request
        if response.status_code == 401:
            # Revoked or expired early: one fresh token, one retry.
            request.headers["Authorization"] = f"Bearer {self._current(refused=token)}"
            yield request


class PerUserServiceNow:
    """Builds the ServiceNow connection for each user, acting as that user."""

    def __init__(
        self,
        instance_url: str,
        client_id: str,
        client_secret: str,
        key: RSAPrivateKey,
        key_id: str,
        servicenow_users: dict[str, str],
        *,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._base = instance_base(instance_url)
        self._client_id = client_id
        self._client_secret = client_secret
        self._key = key
        self._key_id = key_id
        self._users = dict(servicenow_users)
        self._transport = transport
        self._clock = clock

    def __repr__(self) -> str:
        return "PerUserServiceNow(<instance and credentials hidden>)"

    def for_user(self, user: str) -> ServiceNowBackend | NoIdentityBackend:
        """A backend that calls ServiceNow as ``user``'s ServiceNow account.

        A user with no ServiceNow account configured gets a backend that refuses every
        call: no request is ever made as anyone else.
        """
        servicenow_user = self._users.get(user)
        if servicenow_user is None:
            return NoIdentityBackend()
        auth = JwtBearerAuth(
            f"{self._base}/oauth_token.do",
            self._client_id,
            self._client_secret,
            self._key,
            self._key_id,
            servicenow_user,
            transport=self._transport,
            clock=self._clock,
        )
        return ServiceNowBackend(self._base, auth=auth, transport=self._transport)


class NoIdentityBackend:
    """Refuses every call, for a user who has no ServiceNow account configured."""

    states: frozenset[str] | None = None
    settable_states: frozenset[str] | None = None
    priorities: frozenset[str] | None = None
    group_format: re.Pattern[str] | None = None

    def ticket_number(self, text: str) -> str:
        return sanitize.ticket_number(text)

    def check_change(self, ticket: Ticket, change: Change) -> None:
        """Nothing can be written, so there is nothing to check."""

    def check_note(self, note: str) -> None:
        """Nothing is stored, so there is nothing to check."""

    def _refuse(self, *_: Any, **__: Any) -> Any:
        raise BackendError("no ServiceNow account is configured for this user")

    search_tickets = get_ticket = search_knowledge = update_ticket = read_back = _refuse
