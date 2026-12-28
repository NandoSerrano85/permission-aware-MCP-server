"""How a ticketing system's adapter is recorded for a port to match.

A case is a few calls, one after another, to one adapter against a stand-in system. The
stand-in gives its answers in turn, whatever is asked, and the last one repeats. What is
recorded is every request each call sent and what the call returned. A port passes when
it sends the same requests and returns the same from the same answers.

Everything recorded is synthetic: the sites, the accounts and the tokens do not exist.
"""

from __future__ import annotations

import base64
import dataclasses
import json
from collections.abc import Callable
from typing import Any

import httpx

from ticketmcp.domain.models import Change, Site, Ticket
from ticketmcp.domain.sanitize import InvalidInput
from ticketmcp.ports import BackendError, HalfWrittenError, RateLimitedError

NOW = 1_800_000_000.0


def answer(status: int = 200, body: Any = None, **headers: str) -> dict[str, Any]:
    """One answer of the stand-in. ``body`` is sent as JSON unless it is already text."""
    text = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
    return {"status": status, "headers": headers, "body": "" if body is None else text}


def too_fast(seconds: str = "7") -> dict[str, Any]:
    return answer(429, None, **{"Retry-After": seconds})


def call(operation: str, after: float = 0, **arguments: Any) -> dict[str, Any]:
    """One call. ``after`` is how many seconds pass before it."""
    made: dict[str, Any] = {"operation": operation, "arguments": arguments}
    if after:
        made["after"] = after
    return made


def _authorization(request: httpx.Request) -> str | None:
    header: str | None = request.headers.get("Authorization")
    if header is not None and header.startswith("Basic "):
        return "Basic " + base64.b64decode(header.removeprefix("Basic ")).decode()
    return header


def sent(request: httpx.Request) -> dict[str, Any]:
    """A request as far as a port must send the same."""
    return {
        "method": request.method,
        "to": f"{request.url.scheme}://{request.url.host}",
        "path": request.url.path,
        "query": dict(request.url.params),
        "accept": request.headers.get("Accept"),
        "content_type": request.headers.get("Content-Type"),
        "authorization": _authorization(request),
        "body": request.content.decode(),
    }


def _shown(value: Any) -> Any:
    if isinstance(value, Site):
        return {
            "states": None if value.states is None else sorted(value.states),
            "priorities": None if value.priorities is None else sorted(value.priorities),
            "bad_groups": dict(sorted(value.bad_groups.items())),
        }
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    if isinstance(value, list):
        return [_shown(item) for item in value]
    return value


def _made(backend: Any, operation: str, arguments: dict[str, Any]) -> Any:
    given = dict(arguments)
    if "ticket" in given:
        given["ticket"] = Ticket(**given["ticket"])
    if operation in ("update_ticket", "check_change"):
        given["change"] = Change(work_note=given.pop("work_note"), state=given.pop("state"))
    if operation == "describe_site":
        return backend.describe_site(set(given["groups"]), priorities=given["priorities"])
    return getattr(backend, operation)(**given)


def run(
    make: Callable[[httpx.BaseTransport, Callable[[], float]], Any],
    calls: list[dict[str, Any]],
    answers: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """What each of ``calls`` sent and returned. ``make`` builds the adapter from the
    stand-in's transport and its clock."""
    requests: list[dict[str, Any]] = []
    now = [NOW]

    def handle(request: httpx.Request) -> httpx.Response:
        given = answers[min(len(requests), len(answers) - 1)] if answers else answer(500)
        requests.append(sent(request))
        return httpx.Response(given["status"], headers=given["headers"], text=given["body"])

    backend = make(httpx.MockTransport(handle), lambda: now[0])
    outcomes = []
    seen = 0
    for made in calls:
        now[0] += made.get("after", 0)
        outcome: dict[str, Any] = {}
        try:
            outcome["result"] = _shown(_made(backend, made["operation"], made["arguments"]))
        except RateLimitedError as exc:
            outcome.update(error=str(exc), kind="RateLimitedError", retry_after=exc.retry_after)
        except HalfWrittenError as exc:
            outcome.update(error=str(exc), kind="HalfWrittenError", retry_after=exc.retry_after)
        except BackendError as exc:
            outcome.update(error=str(exc), kind="BackendError")
        except InvalidInput as exc:
            outcome.update(error=str(exc), kind="InvalidInput")
        outcomes.append({"requests": requests[seen:], **outcome})
        seen = len(requests)
    return outcomes


def refusal(make: Callable[[], Any]) -> str | None:
    """What stops an adapter from being made, or None."""
    try:
        make()
    except BackendError as exc:
        return str(exc)
    return None
