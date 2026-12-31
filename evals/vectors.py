"""Golden vectors: what the Python server computes, written down for another to match.

``python -m evals vectors`` rewrites ``evals/vectors.json``; ``--check`` fails if it no
longer matches the code. Python is the reference: a port passes when it computes the
same from the same input. Every value here is synthetic.

Strings are JSON, so they may hold characters that must stay escaped in the file. The
``unicode`` section depends on the interpreter's Unicode tables, whose version it records.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import tempfile
import unicodedata
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from mcp import Client
from mcp.types import TextContent

from evals import (
    export_vectors,
    fit_vectors,
    jira_vectors,
    page_vectors,
    push_vectors,
    servicenow_vectors,
    slack_vectors,
    zendesk_vectors,
)
from ticketmcp.adapters.fake_backend import FakeBackend
from ticketmcp.adapters.http import search_words, site_base
from ticketmcp.adapters.state_sqlite import SqliteState
from ticketmcp.cli import load_policy
from ticketmcp.domain import sanitize
from ticketmcp.domain.approvals import fingerprint, hash_token
from ticketmcp.domain.audit import GENESIS, chain_hash, hash_arguments
from ticketmcp.domain.cursors import handle_key, term_binding
from ticketmcp.domain.models import Change, Ticket
from ticketmcp.domain.risk import RiskRules, approvals_needed, classify
from ticketmcp.ports import BackendError
from ticketmcp.server import build_server
from ticketmcp.service import TicketService

ROOT = Path(__file__).resolve().parent.parent
PATH = ROOT / "evals/vectors.json"

# Text chosen to be encoded differently by a careless JSON writer.
HOSTILE = (
    "plain",
    "",
    'quote " backslash \\ slash /',
    "<b>&amp;</b>",
    "tab\tnewline\nreturn\rbackspace\bformfeed\f",
    "nul\x00 unit\x1f delete\x7f next-line\x85",
    "line\u2028paragraph\u2029",
    "café São Paulo naïve",
    "emoji \U0001f600 math \U0001d54f",
    "bidi\u202eevil zero\u200bwidth bom\ufeff",
    "combining e\u0301",
)


def _audit_chain() -> list[dict[str, Any]]:
    """A chain: each entry's hash is the next one's ``prev_hash``."""
    times = (1000000.0, 1735000000.123456, 0.1, 1e16, 1e-07, 1234567890.5, 2.0**53)
    entries, prev = [], GENESIS
    for seq, text in enumerate(HOSTILE, 1):
        entry: dict[str, Any] = {
            "prev_hash": prev,
            "seq": seq,
            "at": times[seq % len(times)],
            "session": f"session-{seq}",
            "user": text,
            "tool": "get_ticket",
            "args_hash": hash_arguments({"text": text}),
            "outcome": "allowed",
            "detail": text,
        }
        entry["hash"] = prev = chain_hash(*entry.values())
        entries.append(entry)
    return entries


def _arguments() -> list[dict[str, str]]:
    """Arguments as the raw JSON a caller might send, and the hash kept of them.

    Given as text so that the difference between ``1`` and ``1.0`` survives loading.
    """
    raw = [
        "{}",
        '{"number":"INC0010001"}',
        '{"b":1,"a":2,"Z":3,"é":4,"\\ud83d\\ude00":5,"\\uffff":6}',
        '{"one":1,"one_float":1.0,"big":18446744073709551616,"small":-0.0,"exp":1e22}',
        '{"flags":[true,false,null],"nested":{"b":{"d":1,"c":2},"a":[]}}',
    ]
    raw += [json.dumps({"text": text}) for text in HOSTILE]
    return [{"json": text, "hash": hash_arguments(json.loads(text))} for text in raw]


def _fingerprints() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for text in HOSTILE:
        for note, state, approvals in ((text, None, 1), (None, "Resolved", 2), (text, text, 3)):
            fields: dict[str, Any] = {
                "user": "alice",
                "ticket": "INC0010001",
                "version": text or "7",
                "work_note": note,
                "state": state,
                "approvals_needed": approvals,
            }
            digest = fingerprint(
                "alice", "INC0010001", fields["version"], Change(note, state), approvals
            )
            token = f"apv_{len(out)}"
            out.append(
                {
                    **fields,
                    "fingerprint": digest,
                    "token": token,
                    "token_hash": hash_token(token, digest),
                }
            )
    return out


def _cursors() -> list[dict[str, str]]:
    handle = "cur_" + "A1_-" * 6
    return [
        {
            "cursor": handle,
            "term": text,
            "key": handle_key(handle),
            "binding": term_binding(handle, text),
        }
        for text in HOSTILE
    ]


def _sanitized(function: Callable[[Any], Any], inputs: Iterable[Any]) -> list[dict[str, Any]]:
    out = []
    for value in inputs:
        try:
            out.append({"in": value, "out": function(value)})
        except sanitize.InvalidInput as exc:
            out.append({"in": value, "error": str(exc)})
    return out


def _sanitizers() -> dict[str, list[dict[str, Any]]]:
    padded = [
        f"{space}a{space}" for space in (" ", "\x1c", "\x1f", "\x85", "\xa0", "\u3000", "\u200b")
    ]
    text = [
        *HOSTILE,
        *padded,
        "  ",
        "a^b",
        "a\r\nb",
        "a" * 100,
        "a" * 101,
        "\U0001f600" * 100,
        "family \U0001f468\u200d\U0001f469 \u200c",
        "v\ufe0fs\U000e0100",
        "tag\U000e0041",
    ]
    return {
        "search_term": _sanitized(sanitize.search_term, text),
        "ticket_number": _sanitized(
            sanitize.ticket_number,
            [
                "INC0010001",
                " inc0010001 ",
                "I1",
                "INCIDENT0010001",
                "INC0010001x",
                "INC\u0661\u0662\u0663\u0664\u0665",  # Arabic-Indic digits: \d matches them
                "INC\uff11\uff12\uff13\uff14\uff15",  # full-width digits
                "\ufb0100001",  # a ligature that upper() turns into two letters
                "\u00df00001",
                "\u017fc00001",
                "\u0131n00001",
                "INC 00001",
                "INC0010001\n",
            ],
        ),
        "work_note": _sanitized(
            sanitize.work_note, [*text, "a" * 2000, "a" * 2001, "\U0001f600" * 2000]
        ),
        "state_name": _sanitized(
            sanitize.state_name, [*HOSTILE, "a" * 40, "a" * 41, "\xa0", "\u3000"]
        ),
        "cursor": _sanitized(
            sanitize.cursor,
            ["cur_" + "a" * 24, "cur_" + "a" * 23, "cur_" + "a" * 24 + "\n", "cur_" + "é" * 24],
        ),
        "limit": _sanitized(sanitize.limit, [1, 20, 0, 21, -1, True, False, "5", 5.0, None]),
        "visible": _sanitized(sanitize.visible, [*HOSTILE, "\xa0 \u00ad \u3000 \U000e0001 \ue000"]),
        "clean_text": _sanitized(
            sanitize.clean_text, [*text, "a" * 2000, "a" * 2001, "\U0001f600" * 2001, "a\r\n\rb"]
        ),
    }


def _risk() -> dict[str, Any]:
    rules = RiskRules(
        high_risk_states=("Closed", "straße", "ΟΔΟΣ"),
        high_risk_priorities=("1 - Critical", "İ"),
        low_risk_priorities=("4 - Low", "ﬁne"),
        high_risk_approvers=2,
    )
    cases = []
    priorities = ("1 - critical", "4 - LOW", "3 - Moderate", "İ", "i̇", "I", "FINE", "fine", "")
    for priority in priorities:
        for state in (None, "closed", "STRASSE", "STRAẞE", "οδος", "οδοσ", "Resolved"):
            ticket = Ticket("INC0010001", "id", "", "", "New", "Service Desk", priority, "1")
            risk = classify(rules, ticket, Change(None if state else "note", state))
            cases.append(
                {
                    "priority": priority,
                    "state": state,
                    "risk": risk,
                    "approvals": approvals_needed(rules, risk),
                }
            )
    return {
        "rules": {
            "high_risk_states": rules.high_risk_states,
            "high_risk_priorities": rules.high_risk_priorities,
            "low_risk_priorities": rules.low_risk_priorities,
            "high_risk_approvers": rules.high_risk_approvers,
        },
        "cases": cases,
    }


# What a client might send for each tool, fitting its argument types or nearly.
_CALLS: tuple[tuple[str, dict[str, Any]], ...] = (
    *(
        ("search_tickets", {"text": "laptop", "limit": value})
        for value in (5, "5", " 5 ", "5.0", 5.0, 5.5, True, False, "five", "", None, [5])
    ),
    ("search_tickets", {"text": "laptop", "unexpected": 1}),
    ("search_tickets", {"text": "laptop", "cursor": None}),
    ("search_tickets", {"text": "laptop", "cursor": 1}),
    ("search_tickets", {"text": 5}),
    ("search_tickets", {"text": None}),
    ("search_tickets", {}),
    ("get_ticket", {"number": "INC0010001"}),
    ("get_ticket", {"number": 10001}),
    ("get_ticket", {"Number": "INC0010001"}),
    ("search_knowledge", {"text": "vpn", "limit": "2"}),
    ("update_ticket", {"mode": "dry_run", "number": "INC0010001", "work_note": 5}),
    ("update_ticket", {"mode": "DRY_RUN", "number": "INC0010001", "work_note": "x"}),
    ("delete_ticket", {"number": "INC0010001"}),
)


async def _tool_arguments() -> list[dict[str, Any]]:
    """Each call through the real server: whether it was refused, and what was logged."""
    out = []
    with tempfile.TemporaryDirectory() as folder:
        state = SqliteState(Path(folder) / "state.sqlite")
        try:
            service = TicketService(
                FakeBackend.from_file(ROOT / "src/ticketmcp/samples/tickets.json"),
                load_policy(ROOT / "config/scopes.toml"),
                state,
                "alice",
                lambda: 1_000_000.0,
                session="vectors",
            )
            async with Client(build_server(service)) as client:
                for tool, arguments in _CALLS:
                    before = len(state.audit_snapshot()[0])
                    result = await client.call_tool(tool, arguments)
                    entries = state.audit_snapshot()[0][before:]
                    record: dict[str, Any] = {
                        "tool": tool,
                        "arguments": arguments,
                        "refused": result.is_error,
                        "audit": [[e.outcome, e.detail, e.args_hash] for e in entries],
                    }
                    if result.is_error:
                        said = "".join(b.text for b in result.content if isinstance(b, TextContent))
                        said = said.removeprefix(f"Error executing tool {tool}: ")
                        # Where pydantic words a refusal it adds a link, which holds its
                        # version number and so changes with every release.
                        record["message"] = re.sub(
                            r"\n +For further information visit \S+", "", said
                        )
                    out.append(record)
        finally:
            state.close()
    return out


def _ranges(points: Iterable[int]) -> list[list[int]]:
    """Code points as ``[first, last]`` runs."""
    out: list[list[int]] = []
    for point in points:
        if out and out[-1][1] == point - 1:
            out[-1][1] = point
        else:
            out.append([point, point])
    return out


def _unicode() -> dict[str, Any]:
    """What each rule does with every code point, so a port's tables can be compared."""
    every = [chr(point) for point in range(sys.maxunicode + 1)]

    def which(test: Callable[[str], bool]) -> list[list[int]]:
        return _ranges(ord(c) for c in every if test(c))

    def note_refuses(c: str) -> bool:
        try:
            sanitize.work_note(f"a{c}a")
        except sanitize.InvalidInput:
            return True
        return False

    return {
        "version": unicodedata.unidata_version,
        "work_note_refuses": which(note_refuses),
        "clean_text_removes": which(lambda c: c != "\r" and sanitize.clean_text(f"a{c}a") == "aa"),
        "not_printable": which(lambda c: not c.isprintable()),
        "stripped_as_space": which(lambda c: c.strip() == ""),
        "casefold": {
            str(ord(c)): [ord(f) for f in c.casefold()] for c in every if c.casefold() != c
        },
        "lower": {str(ord(c)): [ord(f) for f in c.lower()] for c in every if c.lower() != c},
        "upper": {str(ord(c)): [ord(f) for f in c.upper()] for c in every if c.upper() != c},
        "search_word": which(lambda c: search_words(c) != ""),
    }


# Text whose case depends on what is beside a letter, or that changes length.
WORDS = (
    "",
    "Printer OFFLINE",
    "\u0391\u03a3",
    "\u0391\u03a3 \u0392\u03a3\u0391 \u03a3",
    "\u03a3\u0391\u03a3.",
    "A\u03a3\u0301 \u03a3\u0301B",
    "\u0130STANBUL \u0131\u015f\u0131k",
    "stra\u00dfe \u1e9e \ufb01ts-1 \u017fts-1 \u0149",
    "\u01c5 \u01c4 \u01c6",
    'x" OR group:13 status<solved "y_z',
    "caf\u00e9_\u4e2d\u6587 \u2460\uff12 \u00bd \u0661\u0662 a\u0301b",
    "{NOFORMAT} {\uff2eoformat \u212a",
    "tab\tand\nline\u2028end",
)


def _words() -> list[dict[str, str]]:
    return [
        {"text": t, "lower": t.lower(), "upper": t.upper(), "search_words": search_words(t)}
        for t in WORDS
    ]


# Addresses an operator might set for a site, good and bad. None is a real site.
ADDRESSES = (
    "https://example.atlassian.net",
    "https://example.atlassian.net/",
    "https://example.atlassian.net/jira/servicedesk?x=1#y",
    "https://EXAMPLE.Atlassian.NET",
    "https://example.atlassian.net:443",
    "https://example.atlassian.net:8443/",
    "https://a.b.example.atlassian.net",
    " https://example.atlassian.net",
    "\t\n https://example.atlassian.net",
    "https://example.atlassian.net ",
    "https://example.atlassian.net\n",
    "https://example.atlassian.net\r\n",
    "https://example.atlassian.net\t",
    "https://example.atlassian.net\u00a0",
    "\u00a0https://example.atlassian.net",
    "https://exam\nple.atlassian.net",
    "https://exam ple.atlassian.net",
    "https://example.atlassian.net /x",
    "https:// example.atlassian.net",
    "HTTPS://example.atlassian.net",
    "http://example.atlassian.net",
    "example.atlassian.net",
    "//example.atlassian.net",
    "https:example.atlassian.net",
    "https:///example.atlassian.net",
    "https://.atlassian.net",
    "https://atlassian.net",
    "https://example.atlassian.net.",
    "https://example.atlassian.net.evil.example.test",
    "https://evil.example.test/example.atlassian.net",
    "https://evil.example.test?x=.atlassian.net",
    "https://evil.example.test#.atlassian.net",
    "https://example.atlassian.net@evil.example.test",
    "https://evil.example.test@example.atlassian.net",
    "https://evil.example.test\\@example.atlassian.net",
    "https://evil.example.test\\.atlassian.net",
    "https://example.atlassian.net\\@evil.example.test",
    "https://evil.example.test%2f.atlassian.net",
    "https://evil.example.test%00.atlassian.net",
    "https://evil.example.test\x00.atlassian.net",
    "https://[::1].atlassian.net",
    "https://[::1]",
    "https://exampleatlassian.net",
    "https://example.atlassian.net\uff0eevil.example.test",
    "https://\u0435xample.atlassian.net",
    "https://example.atlassian\u3002net",
    "ftp://example.atlassian.net",
    "",
    " ",
)


def _site_bases() -> list[dict[str, Any]]:
    """What ``site_base`` makes of each address, or None where it refuses."""
    out: list[dict[str, Any]] = []
    for address in ADDRESSES:
        base: str | None
        try:
            base = site_base(address, (".atlassian.net",), "refused")
        except (BackendError, ValueError):
            base = None
        out.append({"address": address, "base": base})
    return out


def build() -> dict[str, Any]:
    return {
        "about": "Synthetic golden vectors written by evals/vectors.py. Do not edit by hand.",
        "audit_chain": _audit_chain(),
        "arguments_hash": _arguments(),
        "change_fingerprint": _fingerprints(),
        "cursor_hashes": _cursors(),
        "sanitize": _sanitizers(),
        "risk": _risk(),
        "tool_arguments": asyncio.run(_tool_arguments()),
        "servicenow": servicenow_vectors.build(),
        "jira": jira_vectors.build(),
        "zendesk": zendesk_vectors.build(),
        **fit_vectors.build(),
        "words": _words(),
        "site_base": _site_bases(),
        "approval_page": page_vectors.build(),
        "slack": slack_vectors.build(),
        "push": push_vectors.build(),
        "audit_export": export_vectors.build(),
        "unicode": _unicode(),
    }


def render(vectors: dict[str, Any]) -> str:
    """One line per vector, so that a change to one shows as one changed line."""

    def line(value: Any) -> str:
        return json.dumps(value, separators=(",", ":"))

    def block(value: Any, depth: int) -> str:
        pad = " " * depth
        if isinstance(value, list) and value and isinstance(value[0], dict):
            return "[\n" + ",\n".join(f"{pad} {line(item)}" for item in value) + f"\n{pad}]"
        if isinstance(value, dict) and depth < 2:
            inner = ",\n".join(f"{pad} {line(k)}: {block(v, depth + 1)}" for k, v in value.items())
            return f"{{\n{inner}\n{pad}}}"
        return line(value)

    return block(vectors, 0) + "\n"


def differences(current: dict[str, Any], written: dict[str, Any]) -> list[str]:
    """The sections that no longer match. ``unicode`` is compared only between
    interpreters with the same Unicode tables."""
    current = json.loads(json.dumps(current))
    out = [name for name in current if name != "unicode" and current[name] != written.get(name)]
    out += [name for name in written if name not in current]
    if "unicode" not in written:
        return [*out, "unicode"]
    tables = written["unicode"]
    if tables.get("version") == current["unicode"]["version"] and tables != current["unicode"]:
        out.append("unicode")
    return out
