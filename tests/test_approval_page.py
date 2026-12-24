"""The approval page, in remote mode: operators sign in with the same authorization
server, see the change exactly as the terminal shows it, and approve that change only.
"""

from __future__ import annotations

import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient
from test_remote import ALICE, BOB, ISSUER, PUBLIC_URL, ROOT, _key_source, token

from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.state_sqlite import PerThreadState
from ticketmcp.domain.scopes import ScopeConfigError, parse_policy
from ticketmcp.remote import (
    JwtVerifier,
    RemoteConfig,
    RemoteConfigError,
    ServiceDirectory,
    build_http_app,
)
from ticketmcp.service import TicketService

CAROL, DANA, ERIN = "00u-carol-5b1e", "00u-dana-c4d0", "00u-erin-0a9f"
APPROVE = "tickets:approve"
CLIENT = "approval-page"
WRITE = "tickets:read tickets:write"


def _policy(**approvals: Any) -> Any:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    raw["users"]["alice"].update(subject=ALICE, may_approve=True)
    raw["users"]["bob"]["subject"] = BOB
    raw["users"]["carol"] = {"subject": CAROL, "may_approve": True}
    raw["users"]["dana"] = {"subject": DANA, "may_approve": True}
    raw["users"]["erin"] = {"subject": ERIN}
    if approvals:
        raw["approvals"] = approvals
    return parse_policy(raw)


class Page:
    def __init__(self, tmp_path: Path, client_id: str | None = "approval-page", **rules: Any):
        self.state = PerThreadState(tmp_path / "state.sqlite")
        self.policy = _policy(**rules)
        self.backend = FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json")
        directory = ServiceDirectory(
            self.backend,
            self.policy,
            self.state,  # type: ignore[arg-type]
        )
        config = RemoteConfig(
            public_url=PUBLIC_URL,
            issuer=ISSUER,
            jwks_url=f"{ISSUER}/jwks",
            approval_client_id=client_id,
        )
        verifier = JwtVerifier(
            issuer=ISSUER,
            audience=config.resource,
            key_source=_key_source,
            algorithms=config.algorithms,
        )
        self.client = TestClient(
            build_http_app(config, directory, verifier), base_url="http://127.0.0.1:8000"
        )

    def service(self, user: str) -> TicketService:
        """The agent's side, as the MCP endpoint would call it once its token checked out."""
        return TicketService(self.backend, self.policy, self.state, user)  # type: ignore[arg-type]

    def preview(self, number: str = "INC0010001", state: str | None = None) -> str:
        result = self.service("alice").preview_change(number, "Rebooted the AP.", state)
        return str(result["change_id"])

    def show(self, change_id: str, sub: str = CAROL, scope: str = APPROVE) -> Any:
        return self.client.get(
            f"/approve/api/changes/{change_id}",
            headers={"authorization": f"Bearer {token(sub, scope, client=CLIENT)}"},
        )

    def approve(self, change_id: str, sub: str = CAROL, fingerprint: str | None = None) -> Any:
        if fingerprint is None:
            fingerprint = self.show(change_id, sub).json()["fingerprint"]
        return self.client.post(
            f"/approve/api/changes/{change_id}",
            json={"fingerprint": fingerprint},
            headers={"authorization": f"Bearer {token(sub, APPROVE, client=CLIENT)}"},
        )

    def audit(self) -> list[tuple[str, str, str, str]]:
        return [(e.user, e.tool, e.outcome, e.detail) for e in self.state.audit_entries()]


@pytest.fixture
def page(tmp_path: Path) -> Iterator[Page]:
    p = Page(tmp_path)
    with p.client:
        yield p
    p.state.close()


# --- the static page ----------------------------------------------------------------------


def test_without_a_client_id_there_is_no_page(tmp_path: Path) -> None:
    p = Page(tmp_path, client_id=None)
    with p.client:
        assert p.client.get("/approve").status_code == 404
        assert p.client.get("/approve/api/changes/chg_x").status_code == 404
    p.state.close()


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("/approve", "text/html"),
        ("/approve/app.js", "text/javascript"),
        ("/approve/dashboard.js", "text/javascript"),
        ("/approve/charts.js", "text/javascript"),
        ("/approve/app.css", "text/css"),
    ],
)
def test_the_page_is_served_with_a_strict_policy(page: Page, path: str, kind: str) -> None:
    response = page.client.get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(kind)
    policy = response.headers["content-security-policy"]
    assert "default-src 'none'" in policy
    assert "script-src 'self'" in policy
    assert f"connect-src 'self' {ISSUER}" in policy
    assert "frame-ancestors 'none'" in policy
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "set-cookie" not in response.headers


def test_the_page_has_no_inline_script_or_html_injection_sink(page: Page) -> None:
    html = page.client.get("/approve").text
    assert "<script>" not in html
    assert "onclick" not in html
    assert " style=" not in html, "the policy forbids inline style"
    for name in ("app.js", "dashboard.js", "charts.js"):
        script = page.client.get(f"/approve/{name}").text
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            assert sink not in script, name
        assert "localStorage" not in script, "the token is kept in memory only"
        assert 'setAttribute("style"' not in script, "the policy forbids inline style"
        assert "cssText" not in script, "the policy forbids inline style"


def test_only_the_pages_own_files_are_served(page: Page) -> None:
    assert page.client.get("/approve/../pyproject.toml").status_code == 404
    assert page.client.get("/approve/index.html").status_code == 404
    assert page.client.get("/approve/nothing.js").status_code == 404


def test_the_page_is_told_how_to_sign_in(page: Page) -> None:
    assert page.client.get("/approve/config.json").json() == {
        "issuer": ISSUER,
        "client_id": "approval-page",
        "resource": PUBLIC_URL,
        "scope": APPROVE,
    }


# --- who may use it -----------------------------------------------------------------------


def test_the_api_needs_a_sign_in(page: Page) -> None:
    change_id = page.preview()
    response = page.client.get(f"/approve/api/changes/{change_id}")
    assert response.status_code == 401
    assert f'scope="{APPROVE}"' in response.headers["www-authenticate"]
    assert response.headers["cache-control"] == "no-store"


def test_a_bad_token_is_refused(page: Page) -> None:
    change_id = page.preview()
    response = page.client.get(
        f"/approve/api/changes/{change_id}",
        headers={"authorization": f"Bearer {token(CAROL, APPROVE, aud='https://other')}"},
    )
    assert response.status_code == 401


def test_a_token_without_the_approve_scope_is_refused(page: Page) -> None:
    change_id = page.preview()
    response = page.show(change_id, CAROL, "tickets:read tickets:write")
    assert response.status_code == 403
    assert 'error="insufficient_scope"' in response.headers["www-authenticate"]


@pytest.mark.parametrize("sub", [ERIN, BOB, "00u-nobody"])
def test_someone_who_is_not_an_operator_is_refused_and_logged(page: Page, sub: str) -> None:
    change_id = page.preview()
    response = page.show(change_id, sub)
    assert response.status_code == 403
    assert response.json()["error"] == "you are not an operator on this server"
    user, tool, outcome, detail = page.audit()[-1]
    assert (tool, outcome, detail) == ("approve", "refused", "approval page: not an operator")
    assert user in {"erin", "bob", "unmapped:00u-nobody"}


def test_an_unknown_or_malformed_change_id_is_not_found(page: Page) -> None:
    assert page.show("chg_unknown").status_code == 404
    assert page.show("not-a-change").status_code == 404
    assert page.show("chg_" + "x" * 80).status_code == 404


# --- showing and approving ----------------------------------------------------------------


def test_the_operator_sees_the_terminals_screen(page: Page) -> None:
    change_id = page.preview()
    shown = page.show(change_id).json()
    assert shown["you"] == "carol"
    assert shown["status"] == "awaiting approval"
    assert (shown["risk"], shown["approvals_needed"], shown["approved_by"]) == ("normal", 1, [])
    assert shown["screen"].startswith(f"Change      {change_id}\n")
    assert "Add note    Rebooted the AP." in shown["screen"]
    assert "token" not in shown


def test_an_approval_returns_the_token_once_and_the_agent_commits_with_it(page: Page) -> None:
    change_id = page.preview()
    response = page.approve(change_id)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["approved_by"] == ["carol"]
    assert body["token"]
    result = page.service("alice").commit_change(change_id, body["token"])
    assert result["written"] is True
    assert page.show(change_id).json()["status"] == "committed"
    again = page.approve(change_id)
    assert again.status_code == 409
    assert "already approved or committed" in again.json()["error"]
    assert ("carol", "approve", "approved", f"{change_id} on INC0010001 for 'alice'") in (
        page.audit()
    )


def test_a_change_different_from_the_one_shown_is_not_approved(page: Page) -> None:
    change_id = page.preview()
    response = page.approve(change_id, fingerprint="0" * 64)
    assert response.status_code == 409
    assert "differs from the one you were shown" in response.json()["error"]
    assert page.state.approvals(change_id) == []
    assert page.audit()[-1][2:] == (
        "refused",
        f"approval page: {change_id} differs from the change shown; not approved",
    )


@pytest.mark.parametrize(
    "body", [b"", b"not json", b'{"fingerprint": 5}', b"[]", b'{"other": "x"}']
)
def test_a_malformed_approval_is_refused(page: Page, body: bytes) -> None:
    change_id = page.preview()
    response = page.client.post(
        f"/approve/api/changes/{change_id}",
        content=body,
        headers={"authorization": f"Bearer {token(CAROL, APPROVE, client=CLIENT)}"},
    )
    assert response.status_code == 400
    assert page.state.approvals(change_id) == []


def test_an_oversized_approval_is_refused(page: Page) -> None:
    change_id = page.preview()
    response = page.client.post(
        f"/approve/api/changes/{change_id}",
        content=b'{"fingerprint": "' + b"a" * 5000 + b'"}',
        headers={"authorization": f"Bearer {token(CAROL, APPROVE, client=CLIENT)}"},
    )
    assert response.status_code == 413


def test_a_high_risk_change_takes_two_operators_and_never_the_requester(tmp_path: Path) -> None:
    p = Page(tmp_path, high_risk_states=["On Hold"])
    with p.client:
        change_id = p.preview(state="On Hold")
        refused = p.approve(change_id, ALICE)
        assert refused.status_code == 409
        assert "you asked for this change" in refused.json()["error"]
        first = p.approve(change_id, CAROL).json()
        assert (first["approved_by"], first["approvals_needed"], first["token"]) == (
            ["carol"],
            2,
            None,
        )
        assert p.approve(change_id, CAROL).status_code == 409
        shown = p.show(change_id, DANA).json()
        assert shown["approved_by"] == ["carol"]
        assert "so far 'carol'" in shown["screen"]
        second = p.approve(change_id, DANA).json()
        assert second["approved_by"] == ["carol", "dana"]
        assert second["token"]
        written = p.service("alice").commit_change(change_id, second["token"])
        assert written["written"] is True
    p.state.close()


# --- configuration --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"approval_client_id": " "}, "client id"),
        ({"approval_connect_origins": ("http://login.example.com",)}, "must be https"),
        ({"approval_connect_origins": ("https://login.example.com/path",)}, "host only"),
    ],
)
def test_unsafe_page_settings_are_refused(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(RemoteConfigError, match=message):
        RemoteConfig(public_url=PUBLIC_URL, issuer=ISSUER, jwks_url=f"{ISSUER}/jwks", **changes)


def test_may_approve_must_be_a_boolean() -> None:
    raw = tomllib.loads((ROOT / "config/scopes.toml").read_text(encoding="utf-8"))
    raw["users"]["carol"] = {"may_approve": "yes"}
    with pytest.raises(ScopeConfigError, match="may_approve must be true or false"):
        parse_policy(raw)
