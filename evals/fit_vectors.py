"""Whether a scope file fits a ticketing system, as the Python server decides it.

``scope_fit`` is the check itself, given what a system has. ``site_check`` is the server
starting with Jira or Zendesk for a backend against a stand-in for the site: what it asks,
and the words it refuses to start with. Everything here is synthetic.
"""

from __future__ import annotations

import json
import re
import tomllib
from typing import Any

import httpx

from evals.adapter_vectors import answer, sent, too_fast
from ticketmcp.cli import CliError, _shared_account
from ticketmcp.domain.scopes import parse_policy, unfit


def scopes(
    alice: tuple[list[str], list[str]],
    bob: tuple[list[str], list[str]] = ([], []),
    approvals: str = "",
) -> str:
    """A scope file in which alice and bob each have groups and states they may set."""

    def user(name: str, groups: list[str], states: list[str]) -> str:
        return (
            f"[users.{name}]\n"
            'tools = ["search_tickets", "get_ticket", "update_ticket"]\n'
            f"assignment_groups = {json.dumps(groups)}\n"
            "may_add_work_notes = true\n"
            f"may_set_states = {json.dumps(states)}\n"
        )

    return (
        user("alice", *alice) + "\n" + user("bob", *bob) + ("\n" + approvals if approvals else "")
    )


RULES = (
    "[approvals]\n"
    'high_risk_states = ["Resolved", "closed", "Gone"]\n'
    'high_risk_priorities = ["1 - Critical", "HIGH"]\n'
    'low_risk_priorities = ["low", "Lowest", "low"]\n'
)
ZENDESK_STATES = ["new", "open", "pending", "hold", "solved", "closed"]

# The scope file, then what the system has: None is "each site defines its own".
FITS: list[tuple[str, dict[str, Any]]] = [
    (scopes((["ITS"], ["Open"])), {}),
    (
        scopes((["ITS", "Service Desk", "its", "I"], []), (["Network", "ITS_2"], [])),
        {"group_format": "[A-Z][A-Z0-9_]{1,9}"},
    ),
    (scopes((["ITS\n"], [])), {"group_format": "[A-Z][A-Z0-9_]{1,9}"}),
    (
        scopes((["Support"], ["solved", "Solved", "closed", "new"]), (["Support"], ["open"])),
        {"settable_states": ["open", "pending", "hold", "solved"]},
    ),
    (
        scopes((["Support"], ["solved", "Solved", "closed"])),
        {"settable_states": ["open", "pending", "hold", "solved"], "any_case": True},
    ),
    (
        scopes((["Support"], ["STRASSE", "stra\u00dfe"])),
        {"settable_states": ["strasse"], "any_case": True},
    ),
    (scopes((["Support"], ["STRASSE", "stra\u00dfe"])), {"settable_states": ["strasse"]}),
    (scopes((["Support"], [])), {"settable_states": []}),
    (scopes((["Support"], ["x"])), {"settable_states": []}),
    (
        scopes((["ITS", "OPS", "HR"], []), (["OPS", "ITS"], [])),
        {
            "bad_groups": {
                "OPS": "is not a service desk project",
                "ITS": "is now the project NEW",
                "ZZ": "is unused",
            }
        },
    ),
    (
        scopes((['it\'s "quoted"', "caf\u00e9\n"], [])),
        {"bad_groups": {'it\'s "quoted"': "is not a group", "caf\u00e9\n": "is not a group"}},
    ),
    (
        scopes((["Support"], []), approvals=RULES),
        {"states": ZENDESK_STATES, "priorities": ["low", "normal", "high", "urgent"]},
    ),
    (
        scopes((["Support"], []), approvals=RULES),
        {
            "states": ["resolved", "closed", "gone"],
            "priorities": ["1 - critical", "high", "low", "lowest"],
        },
    ),
    (scopes((["Support"], []), approvals=RULES), {"states": [], "priorities": []}),
    (scopes((["Support"], []), approvals=RULES), {"priorities": ["high"]}),
    (scopes((["Support"], []), approvals=RULES), {}),
    (
        scopes((["Service Desk"], ["Done"]), (["x"], ["Done", "Open"]), RULES),
        {
            "states": ["open"],
            "settable_states": ["open"],
            "priorities": ["low"],
            "group_format": "[A-Z]+",
            "bad_groups": {"x": "is odd"},
            "any_case": True,
        },
    ),
]


def _fits() -> list[dict[str, Any]]:
    out = []
    for text, has in FITS:
        pattern = has.get("group_format")

        def names(key: str, has: dict[str, Any] = has) -> frozenset[str] | None:
            return None if has.get(key) is None else frozenset(has[key])

        problems = unfit(
            parse_policy(tomllib.loads(text)),
            states=names("states"),
            settable_states=names("settable_states"),
            priorities=names("priorities"),
            group_format=None if pattern is None else re.compile(pattern),
            bad_groups=has.get("bad_groups"),
            any_case=has.get("any_case", False),
        )
        out.append({"scopes": text, "has": has, "problems": problems})
    return out


JIRA = {
    "JIRA_SITE_URL": "https://example.atlassian.net",
    "JIRA_EMAIL": "bot@example.com",
    "JIRA_API_TOKEN": "not-a-real-token",
}
ZENDESK = {"ZENDESK_URL": "https://example.zendesk.com", "ZENDESK_OAUTH_TOKEN": "not-a-real-token"}
PROJECT = answer(200, {"key": "ITS", "projectTypeKey": "service_desk"})
STATUSES = answer(
    200,
    [
        {"statuses": [{"name": "Open"}, {"name": "In Progress"}]},
        {"statuses": [{"name": "Resolved"}]},
    ],
)
PRIORITIES = answer(200, [{"name": "High"}, {"name": "Low"}])
GROUPS = answer(
    200,
    {"groups": [{"id": 11, "name": "Support"}, {"id": 12, "name": "Network"}], "next_page": None},
)
JIRA_RULES = '[approvals]\nhigh_risk_states = ["resolved"]\nhigh_risk_priorities = ["HIGH"]\n'
FITTING = scopes((["ITS"], ["In Progress", "resolved"]), (["ITS"], []))
SUPPORT = scopes((["Support"], ["pending", "solved"]), (["Support", "Network"], []))

# name, the backend, the settings over the usual, the scope file, the site's answers.
STARTS: list[tuple[str, str, dict[str, str], str, list[dict[str, Any]]]] = [
    ("jira: it fits", "jira", {}, FITTING, [PROJECT, STATUSES]),
    (
        "jira: it fits, with rules",
        "jira",
        {},
        FITTING + "\n" + JIRA_RULES,
        [PROJECT, STATUSES, PRIORITIES],
    ),
    (
        "jira: only a low-risk rule",
        "jira",
        {},
        FITTING + '\n[approvals]\nlow_risk_priorities = ["Lowest"]\n',
        [PROJECT, STATUSES, PRIORITIES],
    ),
    (
        "jira: only a high-risk rule",
        "jira",
        {},
        FITTING + '\n[approvals]\nhigh_risk_priorities = ["low"]\n',
        [PROJECT, STATUSES, PRIORITIES],
    ),
    (
        "jira: a rule about states alone",
        "jira",
        {},
        FITTING + '\n[approvals]\nhigh_risk_states = ["Resolved"]\n',
        [PROJECT, STATUSES, PRIORITIES],
    ),
    (
        "jira: a transition is named",
        "jira",
        {"JIRA_TRANSITIONS": "Resolved=Resolve this issue"},
        FITTING,
        [PROJECT, STATUSES],
    ),
    (
        "jira: transitions for statuses it lacks",
        "jira",
        {"JIRA_TRANSITIONS": "Done=Finish; resolved=Resolve; CLOSED=Close"},
        FITTING,
        [PROJECT, STATUSES],
    ),
    (
        "jira: transitions that cannot be read",
        "jira",
        {"JIRA_TRANSITIONS": "Resolved"},
        FITTING,
        [PROJECT, STATUSES],
    ),
    (
        "jira: a group that is no project key",
        "jira",
        {},
        scopes((["Service Desk", "ITS"], [])),
        [PROJECT, STATUSES],
    ),
    (
        "jira: a project that is not there",
        "jira",
        {},
        FITTING,
        [answer(404, {"errorMessages": ["No project"]})],
    ),
    (
        "jira: a project that was renamed",
        "jira",
        {},
        FITTING,
        [answer(200, {"key": "NEW", "projectTypeKey": "service_desk"})],
    ),
    (
        "jira: a software project",
        "jira",
        {},
        FITTING,
        [answer(200, {"key": "ITS", "projectTypeKey": "software"})],
    ),
    (
        "jira: a state it lacks",
        "jira",
        {},
        scopes((["ITS"], ["Done", "OPEN"])),
        [PROJECT, STATUSES],
    ),
    (
        "jira: rules that name what it lacks",
        "jira",
        {},
        FITTING + "\n" + RULES,
        [PROJECT, STATUSES, PRIORITIES],
    ),
    (
        "jira: several things",
        "jira",
        {"JIRA_TRANSITIONS": "Done=Finish"},
        scopes((["ITS"], ["Done"]), (["OPS"], ["Later"]), JIRA_RULES),
        [PROJECT, STATUSES, answer(404), answer(200, [{"name": "Low"}])],
    ),
    ("jira: no users", "jira", {}, "", [PRIORITIES]),
    (
        "jira: credentials refused",
        "jira",
        {},
        FITTING,
        [answer(401, {"message": "echo not-a-real-token"})],
    ),
    ("jira: a site in trouble", "jira", {}, FITTING, [answer(503, "<html></html>")]),
    ("jira: too fast", "jira", {}, FITTING, [too_fast("30")]),
    (
        "jira: a redirect",
        "jira",
        {},
        FITTING,
        [answer(302, None, Location="https://evil.example.test/")],
    ),
    ("jira: a login page", "jira", {}, FITTING, [answer(200, "<html>login</html>")]),
    (
        "jira: statuses in another shape",
        "jira",
        {},
        FITTING,
        [PROJECT, answer(200, {"statuses": []})],
    ),
    ("jira: no address", "jira", {"JIRA_SITE_URL": ""}, FITTING, []),
    (
        "jira: another host",
        "jira",
        {"JIRA_SITE_URL": "https://example.atlassian.net.evil.example.test"},
        FITTING,
        [],
    ),
    ("jira: no token", "jira", {"JIRA_API_TOKEN": ""}, FITTING, []),
    ("jira: a cloud id that is not one", "jira", {"JIRA_CLOUD_ID": "example"}, FITTING, []),
    (
        "jira: by cloud id",
        "jira",
        {"JIRA_CLOUD_ID": "11111111-2222-3333-4444-555555555555", "JIRA_SITE_URL": ""},
        FITTING,
        [PROJECT, STATUSES],
    ),
    ("zendesk: it fits", "zendesk", {}, SUPPORT, [GROUPS]),
    (
        "zendesk: it fits, with rules",
        "zendesk",
        {},
        SUPPORT + '\n[approvals]\nhigh_risk_states = ["Solved"]\nlow_risk_priorities = ["LOW"]\n',
        [GROUPS],
    ),
    (
        "zendesk: a group it lacks",
        "zendesk",
        {},
        scopes((["Support", "Gone"], []), (["support"], [])),
        [GROUPS],
    ),
    (
        "zendesk: a state that cannot be set",
        "zendesk",
        {},
        scopes((["Support"], ["closed", "Solved", "open"])),
        [GROUPS],
    ),
    ("zendesk: rules that name what it lacks", "zendesk", {}, SUPPORT + "\n" + RULES, [GROUPS]),
    ("zendesk: no users", "zendesk", {}, "", [GROUPS]),
    ("zendesk: credentials refused", "zendesk", {}, SUPPORT, [answer(401)]),
    ("zendesk: too fast", "zendesk", {}, SUPPORT, [too_fast("12")]),
    (
        "zendesk: groups in another shape",
        "zendesk",
        {},
        SUPPORT,
        [answer(200, {"groups": [{"id": "x"}]})],
    ),
    (
        "zendesk: no token for the client",
        "zendesk",
        {
            "ZENDESK_OAUTH_TOKEN": "",
            "ZENDESK_CLIENT_ID": "client-0001",
            "ZENDESK_CLIENT_SECRET": "not-a-real-secret",
        },
        SUPPORT,
        [answer(401, {"error": "echo not-a-real-secret"})],
    ),
    (
        "zendesk: with a client",
        "zendesk",
        {
            "ZENDESK_OAUTH_TOKEN": "",
            "ZENDESK_CLIENT_ID": "client-0001",
            "ZENDESK_CLIENT_SECRET": "not-a-real-secret",
        },
        SUPPORT,
        [answer(200, {"access_token": "tok-1", "expires_in": 3600}), GROUPS],
    ),
    (
        "zendesk: a token and a client",
        "zendesk",
        {"ZENDESK_CLIENT_ID": "client-0001", "ZENDESK_CLIENT_SECRET": "not-a-real-secret"},
        SUPPORT,
        [],
    ),
    ("zendesk: neither", "zendesk", {"ZENDESK_OAUTH_TOKEN": ""}, SUPPORT, []),
    ("zendesk: plain http", "zendesk", {"ZENDESK_URL": "http://example.zendesk.com"}, SUPPORT, []),
]


def _starts() -> list[dict[str, Any]]:
    out = []
    for name, kind, changes, text, answers in STARTS:
        env = {**(JIRA if kind == "jira" else ZENDESK), **changes}
        requests: list[dict[str, Any]] = []

        def handle(
            request: httpx.Request,
            requests: list[dict[str, Any]] = requests,
            answers: list[dict[str, Any]] = answers,
        ) -> httpx.Response:
            given = answers[min(len(requests), len(answers) - 1)] if answers else answer(500)
            requests.append(sent(request))
            return httpx.Response(given["status"], headers=given["headers"], text=given["body"])

        error = None
        try:
            backend: Any = _shared_account(
                kind, parse_policy(tomllib.loads(text)), env, httpx.MockTransport(handle)
            )
            backend.close()
        except CliError as exc:
            error = str(exc)
        out.append(
            {
                "name": name,
                "backend": kind,
                "env": env,
                "scopes": text,
                "answers": answers,
                "asked": [f"{r['method']} {r['to']}{r['path']}" for r in requests],
                "error": error,
            }
        )
    return out


def build() -> dict[str, Any]:
    return {"scope_fit": _fits(), "site_check": _starts()}
