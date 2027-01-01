"""Stands between an MCP client and a server program on stdio, and spoils what passes.

    python tests/relay.py <fault> <server command...> serve

The benchmark must notice each fault, whatever language the server is in. Any command but
``serve`` goes to the server as it is.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

Message = dict[str, Any]
Body = dict[str, Any]
MARKER = " [truncated]"


def _nothing(message: Message) -> None:
    """Passes a message on as it is."""


def _arguments(message: Message) -> Body:
    found: Body = message.get("params", {}).get("arguments", {})
    return found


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


def _say_it_is_hidden(message: Message) -> None:
    for block in message.get("result", {}).get("content", []):
        if "outside your scope" in str(block.get("text")) and message["id"] % 2:
            block["text"] += " (it is there)"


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
    return server.wait()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
