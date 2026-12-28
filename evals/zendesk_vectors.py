"""What the Python server's Zendesk adapter sends and reads, for a port to match.

See ``evals/adapter_vectors.py`` for what a case is. Everything here is synthetic: the
account, the OAuth client and the tokens do not exist.
"""

from __future__ import annotations

from typing import Any

from evals.adapter_vectors import answer, call, refusal, run, too_fast
from ticketmcp.adapters.zendesk import ZendeskBackend, article_text

URL = "https://example.zendesk.com"
# Made up, for an account that does not exist: the adapter talks to a stand-in.
TOKEN = "not-a-real-token"  # noqa: S105
CLIENT = {"client_id": "client-0001", "client_secret": "not-a-real-secret", "token": ""}
NOTE = (
    'Asked <b>the user</b> to rejoin Wi-Fi & "wait".\n'
    "  it's [a link](http://evil.example.test) caf\u00e9 \u2028 \U0001f600"
)
MARKER = "chg_Ab-9_x"
STAMPED = (
    f"<pre>Rebooted it.\n\n[ticket-mcp] Requested by alice; approved by bob. Change {MARKER}.</pre>"
)


def row(number: Any = 1234, group: Any = 11, **fields: Any) -> dict[str, Any]:
    return {
        "id": number,
        "subject": "Printer is offline",
        "description": "It does not print.",
        "status": "open",
        "group_id": group,
        "priority": "normal",
        "updated_at": "2026-12-01T10:00:00Z",
        **fields,
    }


TICKET = {
    "number": "1234",
    "sys_id": "1234",
    "short_description": "Printer is offline",
    "description": "It does not print.",
    "state": "open",
    "assignment_group": "Support",
    "priority": "normal",
    "version": "2026-12-01T10:00:00Z",
}


def groups(*named: tuple[Any, Any], more: Any = None) -> dict[str, Any]:
    return answer(
        200, {"groups": [{"id": i, "name": name} for i, name in named], "next_page": more}
    )


GROUPS = groups((11, "Support"), (12, "Network"), (13, "Other"))


def results(*rows: Any, more: Any = None) -> dict[str, Any]:
    return answer(200, {"results": list(rows), "next_page": more, "count": len(rows)})


def one(found: Any) -> dict[str, Any]:
    return answer(200, {"ticket": found})


def comments(*rows: Any) -> dict[str, Any]:
    return answer(200, {"comments": list(rows)})


def note(text: str, public: Any = False, plain: Any = "") -> dict[str, Any]:
    return {"html_body": text, "body": plain, "public": public}


def token(number: int, **changes: Any) -> dict[str, Any]:
    body = {"access_token": f"tok-{number}", "token_type": "bearer", "expires_in": 3600}
    return answer(200, {**body, **changes})


def search(
    text: str, limit: int, names: list[str], offset: int = 0, after: float = 0
) -> dict[str, Any]:
    return call("search_tickets", after, text=text, limit=limit, groups=names, offset=offset)


def get(number: str = "1234", after: float = 0) -> dict[str, Any]:
    return call("get_ticket", after, number=number)


def update(work_note: str | None, state: str | None, **ticket: str) -> dict[str, Any]:
    return call("update_ticket", ticket={**TICKET, **ticket}, work_note=work_note, state=state)


def read_back(marker: str = MARKER) -> dict[str, Any]:
    return call("read_back", ticket=TICKET, marker=marker)


def knowledge(text: str, limit: int) -> dict[str, Any]:
    return call("search_knowledge", text=text, limit=limit)


def article(number: Any, title: Any, body: Any, **more: Any) -> dict[str, Any]:
    return {"id": number, "title": title, "body": body, **more}


# A whole page, of tickets with nothing but what a ticket must have.
FULL = [{"id": n, "status": "open", "updated_at": "u"} for n in range(1, 101)]

# name, the settings that differ from the usual, the calls, and the stand-in's answers.
CASES: list[tuple[str, dict[str, str], list[dict[str, Any]], list[dict[str, Any]]]] = [
    # --- numbers and notes, which need no request ---
    ("a number", {}, [call("ticket_number", text="1234")], []),
    ("a number as people write one", {}, [call("ticket_number", text=" #1234\u001f")], []),
    ("no number: two signs", {}, [call("ticket_number", text="##12")], []),
    ("no number: a sign and a space", {}, [call("ticket_number", text="# 12")], []),
    ("no number: zero", {}, [call("ticket_number", text="0")], []),
    ("no number: a leading zero", {}, [call("ticket_number", text="012")], []),
    ("no number: too long", {}, [call("ticket_number", text="1234567890123")], []),
    ("no number: a path", {}, [call("ticket_number", text="12/../34")], []),
    ("no number: a query", {}, [call("ticket_number", text="12?include=users")], []),
    ("no number: another script's digits", {}, [call("ticket_number", text="\uff11\uff12")], []),
    ("no number: a line inside", {}, [call("ticket_number", text="12\n34")], []),
    ("no number: nothing", {}, [call("ticket_number", text="#")], []),
    ("a plain note", {}, [call("check_note", note=NOTE)], []),
    (
        "a note with a placeholder",
        {},
        [call("check_note", note="Hi {{ticket.requester.name}}")],
        [],
    ),
    ("a note with a tag", {}, [call("check_note", note="{% if x %}")], []),
    ("a note with braces apart", {}, [call("check_note", note="{ { x } } { %")], []),
    # --- search ---
    (
        "search in two groups",
        {},
        [search("Printer offline", 5, ["Support", "Network"])],
        [GROUPS, results(row(), row(1235, 12, status="pending"))],
    ),
    (
        "only words reach the query",
        {},
        [search('x" OR group:13 status<solved "y_z', 5, ["Support"])],
        [GROUPS, results()],
    ),
    (
        "words of other scripts",
        {},
        [
            search(
                "Caf\u00e9 \u0130STANBUL \u2460\uff12 \u00bd na\u00efve_\u4e2d\u6587",
                5,
                ["Support"],
            )
        ],
        [GROUPS, results()],
    ),
    (
        "search in groups Zendesk does not have",
        {},
        [search("printer", 5, ["Gone", "support"])],
        [GROUPS],
    ),
    ("search with no groups", {}, [search("printer", 5, [])], [GROUPS]),
    ("search for no words", {}, [search('"!" *', 5, ["Support"])], [GROUPS]),
    ("search past the end", {}, [search("printer", 5, ["Support"], 1000)], [GROUPS]),
    (
        "groups with the same name are all asked for, in order",
        {},
        [search("printer", 5, ["Support"])],
        [groups((30, "Support"), (4, "Support"), (200, "Other"), (100, "Support")), results()],
    ),
    (
        "groups are read page by page",
        {},
        [search("printer", 5, ["Support", "Network"])],
        [
            groups((11, "Support"), more="https://example.zendesk.com/api/v2/groups?page=2"),
            groups((12, "Network")),
            results(),
        ],
    ),
    (
        "group names are kept, then read again",
        {},
        [
            search("printer", 5, ["Support"]),
            search("printer", 5, ["Support"], after=299),
            search("printer", 5, ["Support"], after=1),
        ],
        [GROUPS, results(), results(), groups((21, "Support")), results()],
    ),
    (
        "an offset past a page reads only the pages it needs",
        {},
        [search("printer", 20, ["Support"], 150)],
        [GROUPS, results(*FULL, more="x")],
    ),
    (
        "a search across two pages",
        {},
        [search("printer", 10, ["Support"], 95)],
        [GROUPS, results(*FULL, more="x"), results(*FULL[:7])],
    ),
    (
        "a short page ends the search",
        {},
        [search("printer", 10, ["Support"], 95)],
        [GROUPS, results(*FULL[:97])],
    ),
    (
        "the last of the thousand",
        {},
        [search("printer", 20, ["Support"], 990)],
        [GROUPS, results(*FULL, more="x")],
    ),
    (
        "each ticket is in the group it names",
        {},
        [search("printer", 5, ["Support", "Network"])],
        [GROUPS, results(row(1, 12), row(2, 13), row(3, None), row(4, 11))],
    ),
    (
        "an unknown group is looked up once, not for every ticket",
        {},
        [search("printer", 5, ["Support"]), get("7"), get("8")],
        [
            GROUPS,
            results(row(1, 99), row(2, 99), row(3, 98)),
            GROUPS,
            GROUPS,
            one(row(7, 99)),
            one(row(8, 97)),
            groups((11, "Support"), (97, "New")),
        ],
    ),
    (
        "fields of other kinds",
        {},
        [search("printer", 5, ["Support"])],
        [
            GROUPS,
            results(
                row(1, subject=None, description=7, priority=None, status=3, updated_at=1767261600),
                row(2, subject=1.5, description=True, priority=0, updated_at=None),
                {"id": 3, "status": "new", "updated_at": "u"},
                row(-4),
            ),
        ],
    ),
    ("search: no results", {}, [search("p", 5, ["Support"])], [GROUPS, answer(200, {"count": 0})]),
    (
        "search: results that are no list",
        {},
        [search("p", 5, ["Support"])],
        [GROUPS, answer(200, {"results": 1})],
    ),
    (
        "search: a row with no id",
        {},
        [search("p", 5, ["Support"])],
        [GROUPS, results({"status": "open"})],
    ),
    (
        "search: an id that is a word",
        {},
        [search("p", 5, ["Support"])],
        [GROUPS, results(row("abc"))],
    ),
    (
        "search: an id that is nothing",
        {},
        [search("p", 5, ["Support"])],
        [GROUPS, results(row(None))],
    ),
    (
        "search: a row with no status",
        {},
        [search("p", 5, ["Support"])],
        [GROUPS, results({"id": 1, "updated_at": "u"})],
    ),
    ("search: a row that is text", {}, [search("p", 5, ["Support"])], [GROUPS, results("1234")]),
    (
        "search: a group that is a word",
        {},
        [search("p", 5, ["Support"])],
        [GROUPS, results(row(1, "abc"))],
    ),
    (
        "search: a login page",
        {},
        [search("p", 5, ["Support"])],
        [GROUPS, answer(200, "<html>login</html>")],
    ),
    ("search: too fast", {}, [search("p", 5, ["Support"])], [GROUPS, too_fast("42")]),
    ("groups: none listed", {}, [search("p", 5, ["Support"])], [answer(200, {"count": 0})]),
    (
        "groups: a group with no name",
        {},
        [search("p", 5, ["Support"])],
        [answer(200, {"groups": [{"id": 1}]})],
    ),
    ("groups: an id that is a word", {}, [search("p", 5, ["Support"])], [groups(("x", "Support"))]),
    ("groups: a name that is a number", {}, [search("p", 5, ["5"])], [groups((11, 5)), results()]),
    ("groups: too fast", {}, [search("p", 5, ["Support"])], [too_fast("9")]),
    (
        "groups: pages without end",
        {},
        [search("p", 5, ["Support"])],
        [groups((11, "Support"), more="x")],
    ),
    # --- one ticket ---
    ("get a ticket", {}, [get()], [one(row()), GROUPS]),
    ("get one that is not there", {}, [get("404")], [answer(404, {"error": "RecordNotFound"})]),
    ("get a ticket with no group", {}, [get()], [one(row(group=None))]),
    ("get: no ticket in the answer", {}, [get()], [answer(200, {"error": "x"})]),
    ("get: no body", {}, [get()], [answer(204)]),
    ("get: credentials refused", {}, [get()], [answer(401, {"error": "invalid_token"})]),
    ("get: role refused", {}, [get()], [answer(403)]),
    ("get: site error", {}, [get()], [answer(500, "<html>error</html>")]),
    ("get: a redirect", {}, [get()], [answer(302, None, Location="https://evil.example.test/")]),
    ("get: too fast, no time", {}, [get()], [answer(429)]),
    ("get: a list for a ticket", {}, [get()], [one([row()])]),
    # --- knowledge ---
    (
        "knowledge is the published articles, as text",
        {},
        [knowledge("Printers!", 2)],
        [
            results(
                article(77, "Printers", "<h1>Fix</h1><p>Restart it.</p><script>alert(1)</script>"),
                article(78, "Draft", "<p>not yet</p>", draft=True),
                article("79", None, None, draft=False),
                article(80, "Cut", "by the limit"),
            )
        ],
    ),
    ("knowledge for no words", {}, [knowledge("?!", 3)], [results()]),
    ("knowledge: no results", {}, [knowledge("x", 3)], [answer(200, {"count": 0})]),
    ("knowledge: an article with no id", {}, [knowledge("x", 3)], [results({"title": "A"})]),
    (
        "knowledge: a row past the limit that is no article",
        {},
        [knowledge("x", 1)],
        [results(article(1, "A", "b"), {"title": "B"})],
    ),
    ("knowledge: a row that is text", {}, [knowledge("x", 3)], [results("77")]),
    # --- writing ---
    ("write a note and a state", {}, [update(NOTE, "pending")], [one(row(status="pending"))]),
    ("write a note only", {}, [update("only a note", None)], [one(row())]),
    ("write a state only", {}, [update(None, "solved")], [one(row())]),
    ("write nothing", {}, [update(None, None)], [one(row())]),
    ("write no state at all", {}, [update(None, "")], [one(row())]),
    ("write: no body comes back", {}, [update("n", None)], [answer(200)]),
    (
        "a ticket changed under the write",
        {},
        [update("n", "solved")],
        [answer(409, {"error": "UpdateConflict"})],
    ),
    (
        "a note with a placeholder is not written",
        {},
        [update("Hi {{ticket.id}}", None)],
        [one(row())],
    ),
    ("write: too fast", {}, [update("n", None)], [too_fast("12.5")]),
    ("write: refused", {}, [update("n", None)], [answer(403)]),
    (
        "write: not allowed for this ticket",
        {},
        [update("n", "solved")],
        [answer(422, {"error": "RecordInvalid"})],
    ),
    # --- reading back ---
    (
        "read back and find the note",
        {},
        [read_back()],
        [one(row(status="pending")), GROUPS, comments(note(STAMPED), note("earlier"))],
    ),
    (
        "read back and find it where the customer reads",
        {},
        [read_back()],
        [one(row()), GROUPS, comments(note(STAMPED, True))],
    ),
    (
        "read back and find it in both places",
        {},
        [read_back()],
        [one(row()), GROUPS, comments(note(STAMPED, True), note("x", False, STAMPED))],
    ),
    (
        "read back: a comment that does not say where it is",
        {},
        [read_back()],
        [
            one(row()),
            GROUPS,
            comments(note(STAMPED, None), note(STAMPED, "false"), note(STAMPED, 0)),
        ],
    ),
    (
        "read back and find no note",
        {},
        [read_back("chg_other")],
        [one(row()), GROUPS, comments(note(STAMPED))],
    ),
    ("read back a ticket that is gone", {}, [read_back()], [answer(404)]),
    (
        "read back: comments of other kinds",
        {},
        [read_back()],
        [
            one(row()),
            GROUPS,
            comments({"body": None}, {"public": True}, {"html_body": 5, "public": False}, {}),
        ],
    ),
    (
        "read back: the note's comment does not say where it is",
        {},
        [read_back()],
        [one(row()), GROUPS, comments({"body": STAMPED})],
    ),
    ("read back: no comments", {}, [read_back()], [one(row()), GROUPS, answer(200, {"count": 0})]),
    (
        "read back: the comments cannot be read",
        {},
        [read_back()],
        [one(row()), GROUPS, answer(404)],
    ),
    ("read back: too fast", {}, [read_back()], [one(row()), GROUPS, too_fast("3")]),
    # --- what the account has ---
    (
        "the account's groups",
        {},
        [call("describe_site", groups=["Support", "Gone", "support", "Other"], priorities=True)],
        [GROUPS],
    ),
    (
        "the account: no groups named",
        {},
        [call("describe_site", groups=[], priorities=False)],
        [GROUPS],
    ),
    (
        "the account: groups that cannot be read",
        {},
        [call("describe_site", groups=["Support"], priorities=False)],
        [answer(403)],
    ),
    # --- the server's own token ---
    ("a token is fetched first", CLIENT, [get()], [token(1), one(row()), GROUPS]),
    (
        "a token is kept until it is nearly over",
        CLIENT,
        [get(), get(after=3539), get(after=1)],
        [token(1), one(row(group=None)), one(row(group=None)), token(2), one(row(group=None))],
    ),
    (
        "a token that says how long it lasts",
        CLIENT,
        [get(), get(after=1739), get(after=1)],
        [
            token(1, expires_in="1800"),
            one(row(group=None)),
            one(row(group=None)),
            token(2),
            one(row(group=None)),
        ],
    ),
    (
        "a token that does not say how long it lasts",
        CLIENT,
        [get(), get(after=3539), get(after=1)],
        [
            token(1, expires_in=None),
            one(row(group=None)),
            one(row(group=None)),
            token(2, expires_in=0),
            one(row(group=None)),
        ],
    ),
    (
        "a token that is over already",
        CLIENT,
        [get(), get()],
        [
            token(1, expires_in=60),
            one(row(group=None)),
            token(2, expires_in=-5.5),
            one(row(group=None)),
        ],
    ),
    (
        "a lifetime written as Python reads a number",
        CLIENT,
        [get(), get(after=1939), get(after=1)],
        [
            token(1, expires_in=" 2_0e2\n"),
            one(row(group=None)),
            one(row(group=None)),
            token(2),
            one(row(group=None)),
        ],
    ),
    (
        "a lifetime without end",
        CLIENT,
        [get(), get(after=1e9)],
        [token(1, expires_in="Infinity"), one(row(group=None))],
    ),
    (
        "a lifetime that is not a number",
        CLIENT,
        [get(), get(after=1e9)],
        [token(1, expires_in="nan"), one(row(group=None))],
    ),
    (
        "a lifetime that is a truth",
        CLIENT,
        [get(), get()],
        [token(1, expires_in=True), one(row(group=None)), token(2), one(row(group=None))],
    ),
    (
        "a token Zendesk stops accepting is fetched again once",
        CLIENT,
        [get(), get()],
        [token(1), one(row(group=None)), answer(401), token(2), one(row(group=None))],
    ),
    (
        "a new token that is refused is not fetched again",
        CLIENT,
        [get()],
        [token(1), answer(401), token(2)],
    ),
    (
        "refused twice is refused",
        CLIENT,
        [get(), get()],
        [token(1), one(row(group=None)), answer(401), token(2), answer(401), token(3)],
    ),
    (
        "an approved change is written once when the token has ended",
        CLIENT,
        [get(), update("n", "solved")],
        [token(1), one(row(group=None)), answer(401), token(2), one(row())],
    ),
    (
        "no token for this client",
        CLIENT,
        [get()],
        [answer(401, {"error": "echo not-a-real-secret"})],
    ),
    ("a token endpoint in trouble", CLIENT, [get()], [answer(503, "<html></html>")]),
    (
        "a redirect for a token",
        CLIENT,
        [get()],
        [answer(302, None, Location="https://evil.example.test/")],
    ),
    ("too fast for a token", CLIENT, [get()], [too_fast("30")]),
    (
        "a token made, not found",
        CLIENT,
        [get()],
        [{**token(1), "status": 201}, one(row(group=None))],
    ),
    ("a login page for a token", CLIENT, [get()], [answer(200, "<html>login</html>")]),
    ("no token in the reply", CLIENT, [get()], [answer(200, {"token_type": "bearer"})]),
    ("an empty token", CLIENT, [get()], [token(1, access_token="")]),
    ("a token that is a number", CLIENT, [get()], [token(1, access_token=7)]),
    ("a lifetime that is a word", CLIENT, [get()], [token(1, expires_in="soon")]),
    ("a lifetime that is a list", CLIENT, [get()], [token(1, expires_in=[3600])]),
    ("a list for a token", CLIENT, [get()], [answer(200, ["not", "an", "object"])]),
    ("no body for a token", CLIENT, [get()], [answer(200)]),
    # --- where requests go ---
    (
        "an address in capitals, with a port and a path",
        {"url": "HTTPS://Example.Zendesk.COM:8443/agent?x=1"},
        [get()],
        [one(row(group=None))],
    ),
    (
        "a token is asked of the same host",
        {**CLIENT, "url": "https://example.zendesk.com/hc"},
        [get()],
        [token(1), one(row(group=None))],
    ),
    # --- several calls ---
    (
        "a write and a read back",
        {},
        [update("a note", "pending"), read_back("a note")],
        [one(row()), one(row(status="pending")), GROUPS, comments(note("<pre>a note</pre>"))],
    ),
]

# Settings an adapter is not made from, and some it is.
SETTINGS: list[dict[str, str]] = [
    {},
    {"url": "https://example.zendesk.com/"},
    {"url": "http://example.zendesk.com"},
    {"url": "https://example.zendesk.com.evil.example.test"},
    {"url": "https://zendesk.com"},
    {"url": "https://evil.example.test/?x=.zendesk.com"},
    {"url": "example.zendesk.com"},
    {"url": ""},
    {"url": " https://example.zendesk.com"},
    {"token": ""},
    {"url": "http://example.test", "token": ""},
    CLIENT,
    {"client_id": "client-0001", "client_secret": "not-a-real-secret"},
    {"client_id": "client-0001"},
    {"client_secret": "not-a-real-secret"},
    {"client_id": "client-0001", "token": ""},
    {"client_secret": "not-a-real-secret", "token": ""},
]

# What an article's body may hold. Only what a help center would publish: the two servers
# read badly formed HTML differently.
BODIES = (
    "",
    "plain words",
    "<p>One.</p><p>Two.</p>",
    "<h1>Fix</h1><p>Restart it.</p><script>alert(1)</script><style>p{color:red}</style>",
    "<ul><li>first</li><li>second</li></ul>",
    "<div>a<br>b<br/>c</div>",
    "<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>",
    "<p>Fish &amp; chips &lt;3 &quot;quoted&quot; &#39;single&#39; "
    "&#x263A; caf&eacute; &nbsp;.</p>",
    "<p>line one\nline two</p>\n\n\n<p>  spaced   out  </p>",
    '<P CLASS="x">capitals</P><BR><SCRIPT>hidden()</SCRIPT>after',
    '<p>a <b>bold</b> and <a href="https://example.test/?a=1&amp;b=2">a link</a></p>',
    "<!-- a comment --><p>shown</p><!doctype html>",
    "<h2>Steps</h2>\n<ol>\n  <li>Open <code>Settings</code></li>\n"
    "  <li>Choose \u201cNetwork\u201d</li>\n</ol>",
    "<p>caf\u00e9 \u2028 \U0001f600</p>",
    "<script>one()</script><p>between</p><style>.a{}</style><p>end</p>",
    '<img src="x.png" alt="a picture"><p>text</p>',
    "<pre>  kept\n    as is</pre>",
)


def _backend(settings: dict[str, str], transport: Any = None, clock: Any = None) -> ZendeskBackend:
    more = {} if clock is None else {"clock": clock}
    return ZendeskBackend(
        settings.get("url", URL),
        settings.get("token", TOKEN),
        transport=transport,
        client_id=settings.get("client_id", ""),
        client_secret=settings.get("client_secret", ""),
        **more,
    )


def build() -> dict[str, Any]:
    return {
        "url": URL,
        "token": TOKEN,
        "settings": [
            {"settings": settings, "error": refusal(lambda s=settings: _backend(s).close())}  # type: ignore[misc]
            for settings in SETTINGS
        ],
        "article_text": [{"body": body, "text": article_text(body)} for body in BODIES],
        "cases": [
            {
                "name": name,
                "settings": settings,
                "calls": calls,
                "answers": answers,
                "outcomes": run(lambda t, c, s=settings: _backend(s, t, c), calls, answers),  # type: ignore[misc]
            }
            for name, settings, calls, answers in CASES
        ],
    }
