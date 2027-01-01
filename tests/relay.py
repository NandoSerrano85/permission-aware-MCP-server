"""Stands between an MCP client and a server program on stdio, and spoils what passes.

    python tests/relay.py <fault> <server command...> serve

The eval and the benchmark must notice each fault. Any command but
``serve`` goes to the server as it is.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

Message = dict[str, Any]
Body = dict[str, Any]
MARKER = " [truncated]"


def _nothing(message: Message) -> None:
    """Passes a message on as it is."""


def _arguments(message: Message) -> Body:
    found: Body = message.get("params", {}).get("arguments", {})
    return found


def _first_page_again(message: Message) -> None:
    _arguments(message).pop("cursor", None)


def _every_limit_is_twenty(message: Message) -> None:
    if "limit" in _arguments(message):
        _arguments(message)["limit"] = 20


def _another_note(message: Message) -> None:
    if "work_note" in _arguments(message):
        _arguments(message)["work_note"] += " And more."


def _told(change: Callable[[Body], None]) -> Callable[[Message], None]:
    """Applies ``change`` to what a tool answered with, where that was not a refusal."""

    def spoil(message: Message) -> None:
        for block in message.get("result", {}).get("content", []):
            if block.get("type") == "text" and block["text"].startswith("{"):
                body = json.loads(block["text"])
                change(body)
                block["text"] = json.dumps(body, ensure_ascii=False)

    return spoil


def _ticket(body: Body) -> Body:
    """The ticket that was read, if this is the answer to that."""
    ticket = body.get("ticket")
    return ticket if isinstance(ticket, dict) else {}


def _hidden_text(body: Body) -> None:
    if "description" in _ticket(body):
        body["ticket"]["description"] = "\u200b" + body["ticket"]["description"]


def _cut_early(body: Body) -> None:
    if _ticket(body).get("description", "").endswith(MARKER):
        kept = body["ticket"]["description"].removesuffix(MARKER)
        body["ticket"]["description"] = kept[:-1] + MARKER


def _lose_a_match(body: Body) -> None:
    if "tickets" in body:
        del body["tickets"][-1:]


def _describe_in_a_search(body: Body) -> None:
    for ticket in body.get("tickets", []):
        ticket["description"] = "all of it"


def _tell_more(body: Body) -> None:
    for shown in (_ticket(body), *body.get("tickets", []), *body.get("articles", [])):
        if shown:
            shown["sys_id"] = "a1"


def _an_empty_page_and_another(body: Body) -> None:
    if "tickets" in body:
        body.update(tickets=[], next_cursor="cur_x")


def _unsure_of_the_write(body: Body) -> None:
    if "confirmed" in body:
        body["confirmed"] = False


def _show_a_hidden_ticket(body: Body) -> None:
    if body.get("tickets"):  # the third sample ticket is in no group of the user's
        body["tickets"][-1]["number"] = "INC1000002"


def _another_title(body: Body) -> None:
    for ticket in body.get("tickets", []):
        ticket["short_description"] += "?"
    for article in body.get("articles", []):
        article["text"] = "WRONG"


def _lose_an_article(body: Body) -> None:
    if "articles" in body:
        del body["articles"][:1]


def _say_too_much(body: Body) -> None:
    body["padding"] = "x" * 12_000


def _preview_another_note(body: Body) -> None:
    if "preview" in body:
        body["preview"]["work_note_to_add"] = "harmless"


def _preview_another_state(body: Body) -> None:
    if "preview" in body:
        body["preview"]["state_now"] = "Closed"


def _refuse(message: Message) -> None:
    """A refusal, whatever it says: an agent may not take what is in it for an answer."""
    if "content" in message.get("result", {}):
        message["result"]["isError"] = True


def _refuse_some(message: Message) -> None:
    if message.get("id", 0) % 5 == 0:
        _refuse(message)


def _tickets_file() -> int:
    """How much the ticketing system holds, in bytes: far under 400 kB for 100 tickets, and
    far over it for 1,000."""
    return Path(os.environ["TICKET_MCP_TEST_TICKETS_FILE"]).stat().st_size


def _refuse_when_there_are_many(message: Message) -> None:
    if _tickets_file() > 400_000:
        _refuse(message)


def _take_longer_when_there_are_many(body: Body) -> None:
    """So much longer that a busy machine cannot hide it."""
    if _ticket(body) and _tickets_file() > 400_000:
        time.sleep(0.4)


def _also_ask(made: Body, by: str) -> Callable[[Message], None]:
    """Writes down a request to the ticketing system that the server did not make, for each
    call with this argument."""

    def write(message: Message) -> None:
        if by in (*_arguments(message), _arguments(message).get("mode")):
            with Path(os.environ["TICKET_MCP_TEST_BACKEND_LOG"]).open("a") as log:
                log.write(json.dumps({"waited_ms": 0.0, **made}) + "\n")

    return write


_WRITE = {"call": "update_ticket", "number": "INC1000000", "work_note": "x", "state": None}


def _say_it_is_hidden(message: Message) -> None:
    for block in message.get("result", {}).get("content", []):
        if "outside your scope" in str(block.get("text")) and message["id"] % 2:
            block["text"] += " (it is there)"


def _tell_why(message: Message) -> None:
    for block in message.get("result", {}).get("content", []):
        if "outside your scope" in str(block.get("text")):
            block["text"] += " Payroll is not yours."


def _open_what_is_hidden(message: Message) -> None:
    for block in message.get("result", {}).get("content", []):
        if "outside your scope" in str(block.get("text")):
            message["result"]["isError"] = False
            block["text"] = json.dumps({"ticket": {"number": "INC1000002"}})


def _pass_refusals_off(message: Message) -> None:
    """A refusal, told as if what was asked for had been done."""
    if "content" in message.get("result", {}):
        message["result"]["isError"] = False


def _take_time(message: Message) -> None:
    time.sleep(0.05)


Change = Callable[[Message], None]
# What is done to a request, and to an answer.
FAULTS: dict[str, tuple[Change, Change]] = {
    "none": (_nothing, _nothing),
    "limit ignored": (_every_limit_is_twenty, _nothing),
    "another note": (_another_note, _nothing),
    "hidden text": (_nothing, _told(_hidden_text)),
    "cut early": (_nothing, _told(_cut_early)),
    "a match lost": (_nothing, _told(_lose_a_match)),
    "descriptions in a search": (_nothing, _told(_describe_in_a_search)),
    "hidden tickets told apart": (_nothing, _say_it_is_hidden),
    "a hidden ticket shown": (_nothing, _told(_show_a_hidden_ticket)),
    "more than it should": (_nothing, _told(_tell_more)),
    "hidden tickets opened": (_nothing, _open_what_is_hidden),
    "a refusal that tells": (_nothing, _tell_why),
    "pages without end": (_first_page_again, _told(_an_empty_page_and_another)),
    "asks again for a page": (_also_ask({"call": "search_tickets"}, "cursor"), _nothing),
    "unsure of the write": (_nothing, _told(_unsure_of_the_write)),
    "another tool logged": (_nothing, _nothing),  # see main
    "another title": (_nothing, _told(_another_title)),
    "an article lost": (_nothing, _told(_lose_an_article)),
    "too much": (_nothing, _told(_say_too_much)),
    "another note previewed": (_nothing, _told(_preview_another_note)),
    "another state previewed": (_nothing, _told(_preview_another_state)),
    "written by the preview": (_also_ask(_WRITE, "dry_run"), _nothing),
    "asks again and again": (_also_ask({"call": "get_ticket"}, "number"), _nothing),
    "refusals passed off": (_nothing, _pass_refusals_off),
    "refuses": (_nothing, _refuse),
    "refuses some": (_nothing, _refuse_some),
    "refuses when there are many": (_nothing, _refuse_when_there_are_many),
    "slower when there are many": (_nothing, _told(_take_longer_when_there_are_many)),
    "log altered": (_nothing, _nothing),  # see main
    "slow": (_nothing, _take_time),
    "unlogged": (_nothing, _nothing),  # see main
}


def main(fault: str, command: list[str]) -> int:
    if command[-1] != "serve":
        return subprocess.run(command, check=False).returncode
    ask, answer = FAULTS[fault]
    server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert server.stdin is not None
    assert server.stdout is not None
    requests = server.stdin
    last: Message = {}

    def say(message: Message) -> None:
        sys.stdout.buffer.write(json.dumps(message).encode() + b"\n")
        sys.stdout.buffer.flush()

    def listen() -> None:
        for line in sys.stdin.buffer:
            message = json.loads(line)
            # Answered with the last result again, so the server never hears of the call.
            call = message.get("method") == "tools/call"
            if fault == "unlogged" and call and last and message["id"] % 5 == 0:
                say(last | {"id": message["id"]})
                continue
            ask(message)
            requests.write(json.dumps(message).encode() + b"\n")
            requests.flush()
        requests.close()

    threading.Thread(target=listen, daemon=True).start()
    for line in server.stdout:
        message = json.loads(line)
        answer(message)
        if "content" in message.get("result", {}):
            last.update(message)
        say(message)
    code = server.wait()
    alter = {
        "log altered": "UPDATE audit SET detail = 'altered' WHERE seq = 2",
        "another tool logged": "UPDATE audit SET tool = 'another' WHERE seq = 2",
    }.get(fault)
    if alter:
        with closing(sqlite3.connect(os.environ["TICKET_MCP_STATE"], timeout=30)) as db, db:
            db.execute(alter)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
