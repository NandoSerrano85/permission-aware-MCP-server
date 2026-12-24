"""The identity provider's backchannel endpoint: OpenID Connect CIBA, poll mode.

The server is a confidential client of the same authorization server that signs operators
in. It asks that server to reach one operator on their own device, then polls the token
endpoint until they answer. Endpoints come from the issuer's discovery document.

The client secret comes from the environment and is never logged. Errors name the HTTP
status and the OAuth error code only, never a response body.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

GRANT_TYPE = "urn:openid:params:grant-type:ciba"
# CIBA's default when the response names no interval.
DEFAULT_INTERVAL = 5
_ERROR_CODE = re.compile(r"[a-z_]{1,64}")


class CibaError(Exception):
    """The authorization server refused or could not be reached. ``transient`` when the
    same request may succeed later."""

    def __init__(self, message: str, *, transient: bool = False) -> None:
        super().__init__(message)
        self.transient = transient


@dataclass(frozen=True, slots=True)
class CibaSettings:
    """The client that asks operators, and what their authentication app shows."""

    client_id: str
    client_secret: str = field(repr=False)
    # The operator's app displays `authorization_details`, so the whole change. Only the
    # person who set the app up can know; without it, only a change that fits in the
    # binding message is pushed.
    shows_details: bool = False


@dataclass(frozen=True, slots=True)
class Started:
    auth_req_id: str = field(repr=False)
    expires_in: int
    interval: int


@dataclass(frozen=True, slots=True)
class Answer:
    status: str  # "pending", "slow_down", "rejected", "expired" or "approved"
    id_token: str | None = field(default=None, repr=False)


def _safe_endpoint(value: Any, name: str) -> str:
    """An endpoint the secret may be sent to: https, or http on this machine."""
    url = urlsplit(value) if isinstance(value, str) else None
    if url is None or not url.hostname:
        raise CibaError(f"the discovery document has no {name}")
    local = url.hostname == "localhost"
    if not local:
        try:
            local = ipaddress.ip_address(url.hostname).is_loopback
        except ValueError:
            local = False
    if url.scheme != "https" and not (url.scheme == "http" and local):
        raise CibaError(f"the {name} must use https")
    return str(value)


class CibaClient:
    """One authorization server's backchannel and token endpoints."""

    def __init__(
        self, settings: CibaSettings, issuer: str, resource: str, http: httpx.Client
    ) -> None:
        self._settings = settings
        self._resource = resource
        self._http = http
        found = self._discover(issuer)
        self._start_url = _safe_endpoint(
            found.get("backchannel_authentication_endpoint"),
            "backchannel_authentication_endpoint",
        )
        self._token_url = _safe_endpoint(found.get("token_endpoint"), "token_endpoint")
        modes = found.get("backchannel_token_delivery_modes_supported")
        if isinstance(modes, list) and "poll" not in modes:
            raise CibaError("the authorization server does not offer CIBA's poll mode")

    def _discover(self, issuer: str) -> dict[str, Any]:
        url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
        try:
            response = self._http.get(url)
            response.raise_for_status()
            found = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise CibaError(f"discovery failed: {type(exc).__name__}") from None
        if not isinstance(found, dict) or str(found.get("issuer", "")).rstrip("/") != issuer.rstrip(
            "/"
        ):
            raise CibaError("the discovery document is for another issuer")
        return found

    def _post(self, url: str, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
        credentials = {
            "client_id": self._settings.client_id,
            "client_secret": self._settings.client_secret,
        }
        try:
            response = self._http.post(url, data={**form, **credentials}, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise CibaError(
                f"the authorization server: {type(exc).__name__}", transient=True
            ) from None
        try:
            body = response.json()
        except ValueError:
            body = None
        return response.status_code, body if isinstance(body, dict) else {}

    @staticmethod
    def _failure(status: int, body: dict[str, Any]) -> CibaError:
        code = body.get("error")
        named = code if isinstance(code, str) and _ERROR_CODE.fullmatch(code) else "no error code"
        return CibaError(
            f"the authorization server answered {status} ({named})",
            transient=status == 429 or status >= 500,
        )

    def start(
        self,
        login_hint: str,
        binding_message: str,
        lifetime: int,
        details: Sequence[dict[str, Any]] | None = None,
    ) -> Started:
        """Ask the server to reach the operator ``login_hint`` names."""
        form = {
            "scope": "openid",
            "login_hint": login_hint,
            "binding_message": binding_message,
            "requested_expiry": str(lifetime),
        }
        if details is not None:
            form["authorization_details"] = json.dumps(list(details), ensure_ascii=False)
            # The API the detail type is registered on (RFC 9396).
            form["audience"] = self._resource
        status, body = self._post(self._start_url, form)
        request_id, expires_in = body.get("auth_req_id"), body.get("expires_in")
        if status != 200 or not isinstance(request_id, str) or not isinstance(expires_in, int):
            raise self._failure(status, body)
        interval = body.get("interval")
        if not isinstance(interval, int) or interval < 1:
            interval = DEFAULT_INTERVAL
        return Started(request_id, expires_in, interval)

    def poll(self, auth_req_id: str) -> Answer:
        """The operator's answer so far."""
        status, body = self._post(
            self._token_url, {"grant_type": GRANT_TYPE, "auth_req_id": auth_req_id}
        )
        if status == 200:
            id_token = body.get("id_token")
            if not isinstance(id_token, str):
                raise CibaError("the authorization server sent no ID token")
            return Answer("approved", id_token)
        code = body.get("error")
        if code == "authorization_pending":
            return Answer("pending")
        if code == "slow_down":
            return Answer("slow_down")
        if code == "access_denied":
            return Answer("rejected")
        if code == "expired_token":
            return Answer("expired")
        raise self._failure(status, body)
