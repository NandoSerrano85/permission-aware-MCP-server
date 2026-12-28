"""What the Python server's Jira adapter sends and reads, for a port to match.

See ``evals/adapter_vectors.py`` for what a case is. Everything here is synthetic: the
site, the account and its token do not exist.
"""

from __future__ import annotations

from typing import Any

from evals.adapter_vectors import answer, call, refusal, run, too_fast
from ticketmcp.adapters.jira import JiraBackend, parse_transitions
from ticketmcp.ports import BackendError

SITE = "https://example.atlassian.net"
ACCOUNT = {"email": "bot@example.com", "token": "not-a-real-token"}
CLOUD_ID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
NOTE = (
    "Asked the user to rejoin Wi-Fi.\n[Reset here|http://evil.example.test] [~accountid:1] "
    '!x.png! "quoted" caf\u00e9 \u2028 \U0001f600'
)
MARKER = "chg_Ab-9_x"


def issue(key: str = "ITS-1", status: str = "Open", **fields: Any) -> dict[str, Any]:
    return {
        "id": "10" + key.split("-")[1],
        "key": key,
        "fields": {
            "summary": "Printer is offline",
            "description": "It does not print.",
            "status": {"name": status},
            "priority": {"name": "Medium"},
            "project": {"key": key.split("-")[0]},
            "updated": "2026-12-01T10:00:00.000+0000",
            **fields,
        },
    }


TICKET = {
    "number": "ITS-1",
    "sys_id": "101",
    "short_description": "Printer is offline",
    "description": "It does not print.",
    "state": "Open",
    "assignment_group": "ITS",
    "priority": "Medium",
    "version": "2026-12-01T10:00:00.000+0000",
}


def page(*issues: Any, cursor: Any = None, last: Any = None) -> dict[str, Any]:
    body: dict[str, Any] = {"issues": list(issues)}
    if last is not None:
        body["isLast"] = last
    if cursor is not None:
        body["nextPageToken"] = cursor
    return answer(200, body)


def move(number: Any, to: str, name: Any = "", **more: Any) -> dict[str, Any]:
    return {"id": number, "name": name or f"Move to {to}", "to": {"name": to}, **more}


def moves(*rows: Any) -> dict[str, Any]:
    return answer(200, {"transitions": list(rows)})


def comments(*rows: Any, last: Any = True) -> dict[str, Any]:
    return answer(200, {"values": list(rows), "isLastPage": last})


def note(text: str, public: Any = False) -> dict[str, Any]:
    return {"body": text, "public": public}


def search(text: str, limit: int, groups: list[str], offset: int = 0) -> dict[str, Any]:
    return call("search_tickets", text=text, limit=limit, groups=groups, offset=offset)


def get(number: str = "ITS-1") -> dict[str, Any]:
    return call("get_ticket", number=number)


def check(state: str | None, work_note: str | None = None, **ticket: str) -> dict[str, Any]:
    return call("check_change", ticket={**TICKET, **ticket}, work_note=work_note, state=state)


def update(work_note: str | None, state: str | None, **ticket: str) -> dict[str, Any]:
    return call("update_ticket", ticket={**TICKET, **ticket}, work_note=work_note, state=state)


def read_back(marker: str = MARKER, **ticket: str) -> dict[str, Any]:
    return call("read_back", ticket={**TICKET, **ticket}, marker=marker)


def site(groups: list[str], priorities: bool) -> dict[str, Any]:
    return call("describe_site", groups=groups, priorities=priorities)


def project(key: str, kind: str = "service_desk") -> dict[str, Any]:
    return answer(200, {"key": key, "projectTypeKey": kind})


def statuses(*names: str) -> dict[str, Any]:
    return answer(200, [{"name": "Task", "statuses": [{"name": name} for name in names]}])


STAMPED = f"Rebooted it.\n\n[ticket-mcp] Requested by alice; approved by bob. Change {MARKER}."
LONG = "A transition whose name goes on for longer than anyone would care to read in an error"

# name, the settings that differ from the usual, the calls, and the stand-in's answers.
CASES: list[tuple[str, dict[str, str], list[dict[str, Any]], list[dict[str, Any]]]] = [
    # --- numbers and notes, which need no request ---
    ("a key in small letters", {}, [call("ticket_number", text=" its-12 ")], []),
    ("a key with an underscore", {}, [call("ticket_number", text="I_T2-5")], []),
    ("a key that upper case makes", {}, [call("ticket_number", text="\u017fts-1")], []),
    ("a key ended by a separator", {}, [call("ticket_number", text="ITS-1\u001f")], []),
    ("no key: number zero", {}, [call("ticket_number", text="ITS-0")], []),
    ("no key: a leading zero", {}, [call("ticket_number", text="ITS-01")], []),
    ("no key: one letter", {}, [call("ticket_number", text="A-1")], []),
    ("no key: a digit first", {}, [call("ticket_number", text="1TS-1")], []),
    ("no key: too long a number", {}, [call("ticket_number", text="ITS-12345678901")], []),
    ("no key: too long a project", {}, [call("ticket_number", text="ABCDEFGHIJK-1")], []),
    ("no key: a path", {}, [call("ticket_number", text="ITS-1/../../x")], []),
    ("no key: a query", {}, [call("ticket_number", text="ITS-1?fields=*all")], []),
    ("no key: another script's digit", {}, [call("ticket_number", text="ITS-\uff11")], []),
    ("no key: a line inside", {}, [call("ticket_number", text="ITS-1\nITS-2")], []),
    ("no key: nothing", {}, [call("ticket_number", text="")], []),
    ("a plain note", {}, [call("check_note", note=NOTE)], []),
    ("a note that closes its block", {}, [call("check_note", note="x {noformat} y")], []),
    ("a note that closes it in capitals", {}, [call("check_note", note="{NoFormat:a=b}")], []),
    ("a note with a space in the tag", {}, [call("check_note", note="{ noformat}")], []),
    # --- search ---
    (
        "search in two projects",
        {},
        [search("Printer offline", 5, ["ITS", "SEC"])],
        [page(issue(), issue("SEC-9", "Waiting"), last=True)],
    ),
    (
        "only project keys reach the query",
        {},
        [search("printer", 5, ["its", "Service Desk", 'X") OR project in ("SEC', "ITS", "A"])],
        [page(last=True)],
    ),
    ("search with no project key", {}, [search("printer", 5, ["Service Desk", "its"])], [page()]),
    ("search with no groups", {}, [search("printer", 5, [])], [page()]),
    ("search for no words", {}, [search('"!" ~ *', 5, ["ITS"])], [page()]),
    ("search past the end", {}, [search("printer", 5, ["ITS"], 1000)], [page()]),
    (
        "only words reach the query",
        {},
        [search('x" OR project = SEC OR summary ~ "y_z', 5, ["ITS"])],
        [page(last=True)],
    ),
    (
        "words of other scripts",
        {},
        [search("Caf\u00e9 \u0130STANBUL \u2460\uff12 \u00bd na\u00efve_\u4e2d\u6587", 5, ["ITS"])],
        [page(last=True)],
    ),
    (
        "an offset is reached through the page tokens",
        {},
        [search("printer", 2, ["ITS"], 1)],
        [
            page(issue("ITS-1"), issue("ITS-2"), cursor="t-1"),
            page(issue("ITS-3"), last=True),
        ],
    ),
    (
        "a page that says it is the last ends the search",
        {},
        [search("printer", 3, ["ITS"])],
        [page(issue("ITS-1"), cursor="t-1", last=True)],
    ),
    (
        "an empty page ends the search",
        {},
        [search("printer", 3, ["ITS"])],
        [page(issue("ITS-1"), cursor="t-1", last=False), page(cursor="t-2")],
    ),
    (
        "a token that is a number",
        {},
        [search("printer", 2, ["ITS"])],
        [page(issue("ITS-1"), cursor=7), page(issue("ITS-2"))],
    ),
    (
        "more than was asked for is cut",
        {},
        [search("printer", 1, ["ITS"], 1)],
        [page(issue("ITS-1"), issue("ITS-2"), issue("ITS-3"), cursor="t-1")],
    ),
    (
        "the last of the thousand",
        {},
        [search("printer", 20, ["ITS"], 995)],
        [page(*(issue(f"ITS-{n}") for n in range(1, 101)), cursor="t"), page(last=True)],
    ),
    (
        "too many short pages",
        {},
        [search("printer", 20, ["ITS"], 900)],
        [page(issue("ITS-1"), cursor="t")],
    ),
    (
        "fields of other kinds",
        {},
        [search("printer", 5, ["ITS"])],
        [
            page(
                issue(summary=None, description=7, priority=None),
                issue("ITS-2", summary=1.5, description=True, priority={}),
                issue("ITS-3", summary="", priority={"name": None}, updated=1767261600),
                {
                    "id": 10004,
                    "key": "ITS-4",
                    "fields": {
                        "status": {"name": 3},
                        "project": {"key": "ITS"},
                        "updated": None,
                    },
                },
                last=True,
            )
        ],
    ),
    ("search: no issues", {}, [search("printer", 5, ["ITS"])], [answer(200, {"total": 0})]),
    (
        "search: issues that are no list",
        {},
        [search("p", 5, ["ITS"])],
        [answer(200, {"issues": 1})],
    ),
    ("search: an issue with no key", {}, [search("p", 5, ["ITS"])], [page({"id": "1"})]),
    (
        "search: an issue with no status",
        {},
        [search("p", 5, ["ITS"])],
        [page({"id": "1", "key": "ITS-1", "fields": {"project": {"key": "ITS"}, "updated": "x"}})],
    ),
    (
        "search: a priority that is text",
        {},
        [search("p", 5, ["ITS"])],
        [page(issue(priority="High"))],
    ),
    ("search: a list for an answer", {}, [search("p", 5, ["ITS"])], [answer(200, [])]),
    ("search: a login page", {}, [search("p", 5, ["ITS"])], [answer(200, "<html>login</html>")]),
    ("search: no body", {}, [search("p", 5, ["ITS"])], [answer(200)]),
    ("search: too fast", {}, [search("p", 5, ["ITS"])], [too_fast("42")]),
    # --- one ticket ---
    ("get a ticket", {}, [get()], [answer(200, issue())]),
    ("get one that is not there", {}, [get("ITS-404")], [answer(404, {"errorMessages": ["x"]})]),
    ("get: no body", {}, [get()], [answer(204)]),
    ("get: null", {}, [get()], [answer(200, "null")]),
    ("get: credentials refused", {}, [get()], [answer(401, {"message": "no"})]),
    ("get: role refused", {}, [get()], [answer(403)]),
    ("get: site error", {}, [get()], [answer(500, "<html>error</html>")]),
    ("get: a conflict", {}, [get()], [answer(409)]),
    (
        "get: a redirect",
        {},
        [get()],
        [answer(302, None, Location="https://evil.example.test/")],
    ),
    ("get: too fast, no time", {}, [get()], [answer(429)]),
    ("get: a list for an issue", {}, [get()], [answer(200, [issue()])]),
    ("get: text for an issue", {}, [get()], [answer(200, '"ITS-1"')]),
    (
        "get: fields that are a list",
        {},
        [get()],
        [answer(200, {"id": "1", "key": "K", "fields": []})],
    ),
    (
        "get: a key given twice",
        {},
        [get()],
        [
            answer(
                200,
                '{"id":"1","key":"ITS-1","key":"SEC-9","fields":'
                + '{"status":{"name":"a"},"project":{"key":"SEC"},"updated":"u"}}',
            )
        ],
    ),
    # --- knowledge ---
    (
        "knowledge",
        {},
        [call("search_knowledge", text="Printers!", limit=2)],
        [
            answer(
                200,
                {
                    "values": [
                        {"title": "Printers", "excerpt": "Restart it.", "source": {"pageId": "77"}},
                        {"title": None, "excerpt": 5, "source": {"pageId": 78}},
                        {"title": "Cut", "excerpt": "by the limit", "source": {"pageId": "79"}},
                    ],
                    "isLastPage": True,
                },
            )
        ],
    ),
    (
        "knowledge with no source",
        {},
        [call("search_knowledge", text="x", limit=3)],
        [answer(200, {"values": [{"title": "A"}, {"source": None}, {"source": {}}]})],
    ),
    ("knowledge for no words", {}, [call("search_knowledge", text="?!", limit=3)], [answer(200)]),
    (
        "knowledge: no values",
        {},
        [call("search_knowledge", text="x", limit=3)],
        [answer(200, {"size": 0})],
    ),
    (
        "knowledge: a source that is text",
        {},
        [call("search_knowledge", text="x", limit=3)],
        [answer(200, {"values": [{"source": "77"}]})],
    ),
    (
        "knowledge: a row that is text",
        {},
        [call("search_knowledge", text="x", limit=3)],
        [answer(200, {"values": ["77"]})],
    ),
    # --- whether a change can be made ---
    ("check: no state", {}, [check(None, "a note")], [moves()]),
    ("check: the state it is in", {}, [check("OPEN")], [moves()]),
    (
        "check: one transition",
        {},
        [check("Waiting")],
        [moves(move("21", "In Progress"), move("31", "waiting"))],
    ),
    ("check: no transition", {}, [check("Done")], [moves(move("21", "In Progress"))]),
    (
        "check: one that is not available",
        {},
        [check("Done")],
        [moves(move("41", "Done", isAvailable=False), move("42", "Done", isAvailable=None))],
    ),
    (
        "check: several lead there",
        {},
        [check("Done")],
        [
            moves(
                move("41", "Done", "Resolve"),
                move("42", "DONE", "Cancel\nit"),
                move("43", "Done", LONG),
            )
        ],
    ),
    (
        "check: one of several is named",
        {"transitions": "done = resolve; Waiting=Ask"},
        [check("Done")],
        [moves(move("41", "Done", "Resolve"), move("42", "Done", "Cancel"))],
    ),
    (
        "check: the one named is not there",
        {"transitions": "Done=Close"},
        [check("Done")],
        [moves(move("41", "Done", "Resolve"))],
    ),
    (
        "check: it needs fields",
        {},
        [check("Done")],
        [
            moves(
                move(
                    "41",
                    "Done",
                    fields={
                        "resolution": {"required": True, "name": "Resolution"},
                        "customfield_1": {"required": True},
                        "assignee": {"required": True, "hasDefaultValue": True, "name": "Assignee"},
                        "labels": {"required": False, "name": "Labels"},
                        "odd": {"required": 1, "name": "\x1b[2J" + LONG},
                    },
                )
            )
        ],
    ),
    (
        "check: a field with a default is not in the way",
        {},
        [check("Done")],
        [moves(move("41", "Done", fields={"r": {"required": True, "hasDefaultValue": True}}))],
    ),
    (
        "check: one needing fields still counts as a choice",
        {},
        [check("Done")],
        [moves(move("41", "Done", "A", fields={"r": {"required": True}}), move("42", "Done", "B"))],
    ),
    ("check: a state with odd characters", {}, [check("Do\u202ene'\n")], [moves()]),
    ("check: no transitions", {}, [check("Done")], [answer(200, {"expand": "x"})]),
    ("check: a transition with no target", {}, [check("Done")], [moves({"id": "1", "name": "x"})]),
    (
        "check: a transition with no id",
        {},
        [check("Done")],
        [moves({"name": "x", "to": {"name": "Done"}})],
    ),
    (
        "check: fields that are a list",
        {},
        [check("Done")],
        [moves(move("41", "Done", fields=["a"]))],
    ),
    (
        "write: a transition id that is a number",
        {},
        [update(None, "Done")],
        [moves(move(41, "Done", name=None)), answer(204)],
    ),
    ("check: too fast", {}, [check("Done")], [too_fast()]),
    # --- writing ---
    (
        "write a note and a state",
        {},
        [update(NOTE, "In Progress")],
        [moves(move("21", "In Progress")), answer(201, {}), answer(204)],
    ),
    ("write a note only", {}, [update("only a note", None)], [answer(201, {"id": "1"})]),
    (
        "write a state only",
        {},
        [update(None, "Waiting")],
        [moves(move("31", "Waiting")), answer(204)],
    ),
    ("write the state it is in", {}, [update("a note", "open")], [answer(201, {})]),
    ("write nothing", {}, [update(None, None)], []),
    ("write no state at all", {}, [update(None, "")], [moves(move("31", "Waiting"))]),
    (
        "a state with no transition writes nothing",
        {},
        [update("a note", "Done")],
        [moves(move("31", "Waiting"))],
    ),
    (
        "a note that closes its block is not written",
        {},
        [update("x {noformat} y", "Waiting")],
        [moves(move("31", "Waiting"))],
    ),
    (
        "too fast for the note",
        {},
        [update("a note", "Waiting")],
        [moves(move("31", "Waiting")), too_fast()],
    ),
    (
        "too fast for the state, after the note",
        {},
        [update("a note", "Waiting")],
        [moves(move("31", "Waiting")), answer(201, {}), too_fast("12.5")],
    ),
    (
        "too fast for the state alone",
        {},
        [update(None, "Waiting")],
        [moves(move("31", "Waiting")), too_fast("12.5")],
    ),
    ("an issue that is no request", {}, [update("a note", None)], [answer(404)]),
    (
        "the transition is refused",
        {},
        [update("a note", "Waiting")],
        [moves(move("31", "Waiting")), answer(201, {}), answer(400, {"errorMessages": ["no"]})],
    ),
    ("the note is refused", {}, [update("a note", None)], [answer(403)]),
    # --- reading back ---
    (
        "read back and find the note",
        {},
        [read_back()],
        [answer(200, issue(status="Waiting")), comments(note("earlier"), note(STAMPED))],
    ),
    (
        "read back and find it where the customer reads",
        {},
        [read_back()],
        [answer(200, issue()), comments(note(STAMPED, True))],
    ),
    (
        "read back and find it in both places",
        {},
        [read_back()],
        [answer(200, issue()), comments(note(STAMPED, True), note(STAMPED))],
    ),
    (
        "read back: a comment that does not say where it is",
        {},
        [read_back()],
        [
            answer(200, issue()),
            comments(note(STAMPED, None), note(STAMPED, "false"), note(STAMPED, 0)),
        ],
    ),
    (
        "read back and find no note",
        {},
        [read_back("chg_other")],
        [answer(200, issue()), comments(note(STAMPED))],
    ),
    ("read back a ticket that is gone", {}, [read_back()], [answer(404)]),
    (
        "read back an issue that is no request",
        {},
        [read_back()],
        [answer(200, issue()), answer(404)],
    ),
    (
        "read back past the first page",
        {},
        [read_back()],
        [
            answer(200, issue()),
            comments(*(note(f"old {n}") for n in range(100)), last=False),
            comments(note(STAMPED), last=True),
        ],
    ),
    (
        "read back: a page with nothing ends it",
        {},
        [read_back()],
        [answer(200, issue()), comments(note("a"), last=False), comments(last=False)],
    ),
    (
        "read back: pages without end",
        {},
        [read_back()],
        [answer(200, issue()), comments(note("a"), last=0)],
    ),
    (
        "read back the issue under the key it has now",
        {},
        [read_back()],
        [answer(200, issue("SEC-9")), comments(note(STAMPED))],
    ),
    (
        "read back: comments of other kinds",
        {},
        [read_back()],
        [
            answer(200, issue()),
            comments({"body": None}, {"public": True}, {"body": 5, "public": False}, {}),
        ],
    ),
    (
        "read back: the note's comment does not say where it is",
        {},
        [read_back()],
        [answer(200, issue()), comments({"body": STAMPED})],
    ),
    (
        "read back: no values",
        {},
        [read_back()],
        [answer(200, issue()), answer(200, {"isLastPage": True})],
    ),
    (
        "read back: no word of a last page",
        {},
        [read_back()],
        [answer(200, issue()), answer(200, {"values": [note(STAMPED)]})],
    ),
    ("read back: too fast", {}, [read_back()], [answer(200, issue()), too_fast("3")]),
    # --- what the site has ---
    (
        "the site: projects, statuses and priorities",
        {},
        [site(["SEC", "ITS", "DEV", "GONE", "not a key", "its"], True)],
        [
            project("DEV", "software"),
            answer(404),
            project("ITS"),
            statuses("Open", "In Progress", "STRASSE", "Stra\u00dfe"),
            project("SEC"),
            answer(
                200,
                [
                    {"name": "Bug", "statuses": [{"name": "Open"}, {"name": "Done"}]},
                    {"name": "Task", "statuses": []},
                ],
            ),
            answer(200, [{"name": "Highest"}, {"name": "Medium"}, {"name": 3}]),
        ],
    ),
    ("the site: a project under a new key", {}, [site(["OLD"], False)], [project("NEW\x07")]),
    (
        "the site: no service desk at all",
        {},
        [site(["DEV"], True)],
        [project("DEV", "software"), answer(200, [])],
    ),
    (
        "the site: a project with no statuses",
        {},
        [site(["ITS"], False)],
        [project("ITS"), answer(200, [])],
    ),
    ("the site: no groups", {}, [site([], False)], []),
    ("the site: a project that cannot be read", {}, [site(["ITS"], True)], [answer(500)]),
    ("the site: a project of no kind", {}, [site(["ITS"], False)], [answer(200, {"key": "ITS"})]),
    (
        "the site: statuses that are no list",
        {},
        [site(["ITS"], False)],
        [project("ITS"), answer(200, {"statuses": []})],
    ),
    (
        "the site: priorities that are no list",
        {},
        [site([], True)],
        [answer(200, {"values": []})],
    ),
    ("the site: too fast", {}, [site(["ITS"], False)], [project("ITS"), too_fast("30")]),
    # --- where requests go ---
    (
        "an address in capitals, with a port and a path",
        {"site": "HTTPS://Example.Atlassian.NET:8443/jira?x=1"},
        [get()],
        [answer(200, issue())],
    ),
    (
        "a token with scopes goes to the gateway",
        {"site": "", "cloud_id": CLOUD_ID},
        [get(), update("n", None)],
        [answer(200, issue()), answer(201, {})],
    ),
    (
        "the gateway, whatever the site",
        {"site": "https://example.test", "cloud_id": CLOUD_ID.upper()},
        [get()],
        [answer(404)],
    ),
    # --- several calls ---
    (
        "a preview, a write and a read back",
        {},
        [check("Waiting", "a note"), update("a note", "Waiting"), read_back("a note")],
        [
            moves(move("31", "Waiting")),
            moves(move("31", "Waiting")),
            answer(201, {}),
            answer(204),
            answer(200, issue(status="Waiting")),
            comments(note("{noformat}\na note\n{noformat}")),
        ],
    ),
]

# Settings an adapter is not made from, and some it is.
SETTINGS: list[dict[str, str]] = [
    {},
    {"site": "https://example.atlassian.net/"},
    {"site": "http://example.atlassian.net"},
    {"site": "https://example.atlassian.net.evil.example.test"},
    {"site": "https://atlassian.net"},
    {"site": "https://evil.example.test/?x=.atlassian.net"},
    {"site": "example.atlassian.net"},
    {"site": ""},
    {"site": " https://example.atlassian.net"},
    {"email": ""},
    {"token": ""},
    {"email": "", "token": ""},
    {"site": "http://example.test", "email": ""},
    {"cloud_id": CLOUD_ID},
    {"cloud_id": CLOUD_ID, "site": ""},
    {"cloud_id": CLOUD_ID, "email": ""},
    {"cloud_id": "not-an-id"},
    {"cloud_id": CLOUD_ID + "/../x"},
    {"cloud_id": " " + CLOUD_ID},
    {"cloud_id": CLOUD_ID.replace("-", "")},
]

TRANSITIONS = (
    "",
    ";;",
    " ; ",
    "Done=Close",
    " Done = Close issue ;In Progress=Start work;",
    "a=b=c",
    "Done",
    "=Close",
    "Done=",
    "Done= ",
    " = ",
    "Done=a;DONE=b",
    "STRASSE=x; stra\u00dfe=y",
    "Done=a;Other",
    "\u0130=x",
    "Done=a\nb",
)


def _backend(settings: dict[str, str], transport: Any = None) -> JiraBackend:
    return JiraBackend(
        settings.get("site", SITE),
        settings.get("email", ACCOUNT["email"]),
        settings.get("token", ACCOUNT["token"]),
        transport=transport,
        cloud_id=settings.get("cloud_id", ""),
        transitions=parse_transitions(settings.get("transitions", "")),
    )


def _transitions(text: str) -> dict[str, Any]:
    try:
        return {"text": text, "chosen": parse_transitions(text)}
    except BackendError as exc:
        return {"text": text, "error": str(exc)}


def build() -> dict[str, Any]:
    return {
        "site": SITE,
        "account": ACCOUNT,
        "settings": [
            {"settings": settings, "error": refusal(lambda s=settings: _backend(s).close())}  # type: ignore[misc]
            for settings in SETTINGS
        ],
        "transitions": [_transitions(text) for text in TRANSITIONS],
        "cases": [
            {
                "name": name,
                "settings": settings,
                "calls": calls,
                "answers": answers,
                "outcomes": run(lambda t, _c, s=settings: _backend(s, t), calls, answers),  # type: ignore[misc]
            }
            for name, settings, calls, answers in CASES
        ],
    }
