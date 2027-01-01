"""Pending changes and the audit log in one SQLite file.

SQLite is used because two processes write here: the MCP server and the operator's
``ticket-mcp approve`` command. Its transactions make "append the next audit entry" and
"use this approval exactly once" atomic across both.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ticketmcp.domain.audit import GENESIS, chain_hash
from ticketmcp.domain.models import (
    AuditEntry,
    AuditHead,
    Change,
    PendingChange,
    Review,
    SearchCursor,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS pending (
    change_id TEXT PRIMARY KEY, user TEXT NOT NULL, ticket_number TEXT NOT NULL,
    ticket_sys_id TEXT NOT NULL, ticket_version TEXT NOT NULL, work_note TEXT, state TEXT,
    fingerprint TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
    token_hash TEXT, token_expires_at REAL, approved_by TEXT, used_at REAL, outcome TEXT,
    risk TEXT, approvals_needed INTEGER
);
CREATE TABLE IF NOT EXISTS approvals (
    change_id TEXT NOT NULL, approver TEXT NOT NULL, at REAL NOT NULL,
    PRIMARY KEY (change_id, approver)
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY, at REAL NOT NULL, session TEXT NOT NULL, user TEXT NOT NULL,
    tool TEXT NOT NULL, args_hash TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_head (
    id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cursors (
    key TEXT PRIMARY KEY, user TEXT NOT NULL, binding TEXT NOT NULL,
    position INTEGER NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_windows (
    key TEXT NOT NULL, window_start REAL NOT NULL, calls INTEGER NOT NULL,
    PRIMARY KEY (key, window_start)
);
CREATE INDEX IF NOT EXISTS rate_windows_start ON rate_windows (window_start);
CREATE TABLE IF NOT EXISTS holds (key TEXT PRIMARY KEY, until REAL NOT NULL);
CREATE INDEX IF NOT EXISTS audit_at ON audit (at);
CREATE TABLE IF NOT EXISTS reviews (
    change_id TEXT NOT NULL, operator TEXT NOT NULL, channel TEXT NOT NULL,
    risk TEXT NOT NULL, words INTEGER NOT NULL, seen_at REAL NOT NULL,
    shown_at REAL, decided_at REAL,
    PRIMARY KEY (change_id, operator)
);
CREATE INDEX IF NOT EXISTS reviews_seen_at ON reviews (seen_at);
"""
# Version 0: no recorded head. Version 1: the head. Version 2: a commit's outcome.
# Version 3: a change's risk and how many approvals it needs.
_VERSION = 3
_BUSY_TIMEOUT = 10.0  # seconds to wait for another process
_PENDING_COLUMNS = (
    "change_id, user, ticket_number, ticket_sys_id, ticket_version, work_note, state, "
    "fingerprint, created_at, expires_at, token_hash, token_expires_at, approved_by, "
    "used_at, outcome, risk, approvals_needed"
)


class SqliteState:
    """The state store. Every statement binds its values; none is built from input."""

    def __init__(self, path: Path) -> None:
        # The file holds work notes awaiting approval and the audit log. A new one is
        # created readable by its owner only. An existing one keeps its permissions, so a
        # deployment that shares it between two accounts can widen them on purpose.
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # O_EXCL, so that an existing file is never opened here. Closing any descriptor of a
        # file drops every lock the process holds on it, which would include the locks of
        # this process's other connections: another process would then take itself for the
        # only user, and could discard what it had just written, audit entries included.
        with contextlib.suppress(FileExistsError):
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
        # isolation_level=None: transactions are opened explicitly with BEGIN IMMEDIATE.
        self._db = sqlite3.connect(
            path, timeout=_BUSY_TIMEOUT, isolation_level=None, check_same_thread=False
        )
        # Write-ahead logging: one sync per commit instead of several, and readers in other
        # processes no longer wait for a writer. synchronous=FULL keeps every commit
        # durable. The -wal and -shm files take the database file's permissions. WAL
        # needs a local disk; on a network filesystem, use PostgreSQL state instead.
        self._use_wal()
        self._db.execute("PRAGMA synchronous = FULL")
        self._db.executescript(_SCHEMA)
        if self._version() < _VERSION:
            self._upgrade()

    def _use_wal(self) -> None:
        """Turn on write-ahead logging, which the file then keeps.

        On a new file SQLite reads and then writes to do that, and it does not wait to turn
        a read into a write: when two processes start on a new file at once, one is told
        "database is locked" straight away, whatever the busy timeout. So the wait is done
        here.
        """
        deadline = time.monotonic() + _BUSY_TIMEOUT
        while True:
            try:
                self._db.execute("PRAGMA journal_mode = WAL")
                return
            except sqlite3.OperationalError as exc:
                busy = exc.sqlite_errorcode & 0xFF == sqlite3.SQLITE_BUSY
                if not busy or time.monotonic() > deadline:
                    raise
            time.sleep(0.01)

    def _version(self) -> int:
        return int(self._db.execute("PRAGMA user_version").fetchone()[0])

    def _upgrade(self) -> None:
        """Bring a new or older file to the current version, once, in one transaction."""
        with self._transaction():
            version = self._version()  # another process may have got here first
            if version < 1:
                # The head is recorded once per file: after that, a missing head is a
                # sign of tampering and is never quietly recreated.
                last = self._db.execute(
                    "SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                self._db.execute("INSERT INTO audit_head VALUES (1, ?, ?)", last or (0, GENESIS))
            if version < 2:
                columns = {row[1] for row in self._db.execute("PRAGMA table_info(pending)")}
                if "outcome" not in columns:
                    self._db.execute("ALTER TABLE pending ADD COLUMN outcome TEXT")
            if version < 3:
                columns = {row[1] for row in self._db.execute("PRAGMA table_info(pending)")}
                if "risk" not in columns:
                    self._db.execute("ALTER TABLE pending ADD COLUMN risk TEXT")
                    self._db.execute("ALTER TABLE pending ADD COLUMN approvals_needed INTEGER")
            self._db.execute(f"PRAGMA user_version = {_VERSION}")

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> SqliteState:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def get_mode(self) -> str:
        row = self._db.execute("SELECT value FROM settings WHERE key = 'mode'").fetchone()
        return str(row[0]) if row else "normal"

    def add_pending(self, pending: PendingChange) -> None:
        self._db.execute(
            "INSERT INTO pending (change_id, user, ticket_number, ticket_sys_id, "
            "ticket_version, work_note, state, fingerprint, created_at, expires_at, risk, "
            "approvals_needed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                pending.change_id,
                pending.user,
                pending.ticket_number,
                pending.ticket_sys_id,
                pending.ticket_version,
                pending.change.work_note,
                pending.change.state,
                pending.fingerprint,
                pending.created_at,
                pending.expires_at,
                pending.risk,
                pending.approvals_needed,
            ),
        )

    def get_pending(self, change_id: str) -> PendingChange | None:
        row = self._db.execute(
            f"SELECT {_PENDING_COLUMNS} FROM pending WHERE change_id = ?",  # noqa: S608
            (change_id,),
        ).fetchone()
        if row is None:
            return None
        return _pending(row)

    def purge_pending(self, expired_before: float) -> int:
        """Delete pending changes that expired before the given time."""
        with self._transaction():
            self._db.execute(
                "DELETE FROM approvals WHERE change_id IN "
                "(SELECT change_id FROM pending WHERE expires_at < ?)",
                (expired_before,),
            )
            cursor = self._db.execute("DELETE FROM pending WHERE expires_at < ?", (expired_before,))
        return cursor.rowcount

    def add_approval(self, change_id: str, approver: str, at: float) -> tuple[bool, list[str]]:
        with self._transaction():
            added = self._db.execute(
                "INSERT INTO approvals VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                (change_id, approver, at),
            ).rowcount
            rows = self._db.execute(
                "SELECT approver FROM approvals WHERE change_id = ? ORDER BY at, approver",
                (change_id,),
            ).fetchall()
        return added == 1, [str(row[0]) for row in rows]

    def approvals(self, change_id: str) -> list[str]:
        rows = self._db.execute(
            "SELECT approver FROM approvals WHERE change_id = ? ORDER BY at, approver",
            (change_id,),
        ).fetchall()
        return [str(row[0]) for row in rows]

    def note_shown(
        self, change_id: str, operator: str, channel: str, risk: str, words: int, at: float
    ) -> None:
        self._db.execute(
            "INSERT INTO reviews VALUES (?, ?, ?, ?, ?, ?, ?, NULL) ON CONFLICT DO NOTHING",
            (change_id, operator, channel, risk, words, at, at),
        )

    def note_decided(
        self, change_id: str, operator: str, channel: str, risk: str, words: int, at: float
    ) -> None:
        self._db.execute(
            "INSERT INTO reviews VALUES (?, ?, ?, ?, ?, ?, NULL, ?) "
            "ON CONFLICT (change_id, operator) DO UPDATE SET decided_at = excluded.decided_at, "
            "channel = excluded.channel WHERE reviews.decided_at IS NULL",
            (change_id, operator, channel, risk, words, at, at),
        )

    def reviews(self, since: float, operator: str | None = None) -> list[Review]:
        rows = self._db.execute(
            "SELECT change_id, operator, channel, risk, words, seen_at, shown_at, decided_at "
            "FROM reviews WHERE seen_at >= ? AND (? IS NULL OR operator = ?) "
            "ORDER BY seen_at, change_id, operator",
            (since, operator, operator),
        ).fetchall()
        return [Review(*row) for row in rows]

    def purge_reviews(self, before: float) -> int:
        cursor = self._db.execute("DELETE FROM reviews WHERE seen_at < ?", (before,))
        return cursor.rowcount

    def get_setting(self, key: str) -> str | None:
        row = self._db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row else None

    def set_setting(self, key: str, value: str) -> str | None:
        with self._transaction():
            return self._set(key, value)

    def _set(self, key: str, value: str) -> str | None:
        before = self.get_setting(key)
        self._db.execute(
            "INSERT INTO settings VALUES (?, ?) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        return before

    def switch(
        self,
        key: str,
        value: str,
        at: float,
        operator: str,
        tool: str,
        args_hash: str,
        detail: Callable[[str | None], str],
    ) -> str | None:
        with self._transaction():
            before = self._set(key, value)
            self._append(at, "operator", operator, tool, args_hash, "changed", detail(before))
        return before

    def add_cursor(self, cursor: SearchCursor) -> None:
        self._db.execute(
            "INSERT INTO cursors VALUES (?, ?, ?, ?, ?, ?)",
            (
                cursor.key,
                cursor.user,
                cursor.binding,
                cursor.position,
                cursor.created_at,
                cursor.expires_at,
            ),
        )

    def get_cursor(self, key: str) -> SearchCursor | None:
        row = self._db.execute("SELECT * FROM cursors WHERE key = ?", (key,)).fetchone()
        return SearchCursor(*row) if row else None

    def purge_cursors(self, expired_before: float) -> int:
        """Delete cursors that expired before the given time."""
        cursor = self._db.execute("DELETE FROM cursors WHERE expires_at < ?", (expired_before,))
        return cursor.rowcount

    def approve(
        self, change_id: str, token_hash: str, token_expires_at: float, approved_by: str
    ) -> bool:
        """Attach an approval. False if the change is unknown, used or already approved."""
        cursor = self._db.execute(
            "UPDATE pending SET token_hash = ?, token_expires_at = ?, approved_by = ? "
            "WHERE change_id = ? AND used_at IS NULL AND token_hash IS NULL",
            (token_hash, token_expires_at, approved_by, change_id),
        )
        return cursor.rowcount == 1

    def mark_used(self, change_id: str, at: float) -> bool:
        """Claim the change for one commit. The WHERE clause makes this single-use."""
        cursor = self._db.execute(
            "UPDATE pending SET used_at = ? WHERE change_id = ? AND used_at IS NULL",
            (at, change_id),
        )
        return cursor.rowcount == 1

    def record_outcome(self, change_id: str, outcome: str) -> bool:
        """Keep a claimed change's outcome. The WHERE clause makes it set-once."""
        cursor = self._db.execute(
            "UPDATE pending SET outcome = ? "
            "WHERE change_id = ? AND used_at IS NOT NULL AND outcome IS NULL",
            (outcome, change_id),
        )
        return cursor.rowcount == 1

    def count_calls(
        self, keys: Sequence[tuple[str, int]], window_start: float, forget_before: float
    ) -> list[int]:
        """Count one call. The write lock makes the counts exact across processes, and one
        transaction for every key keeps it to one commit per call."""
        counts: list[int] = []
        with self._transaction():
            for key, limit in keys:
                self._db.execute(
                    "INSERT INTO rate_windows VALUES (?, ?, 1) "
                    "ON CONFLICT (key, window_start) DO UPDATE SET calls = calls + 1",
                    (key, window_start),
                )
                row = self._db.execute(
                    "SELECT calls FROM rate_windows WHERE key = ? AND window_start = ?",
                    (key, window_start),
                ).fetchone()
                counts.append(int(row[0]))
                if counts[-1] > limit:
                    break
            if 1 in counts:
                self._db.execute(
                    "DELETE FROM rate_windows WHERE window_start < ?", (forget_before,)
                )
        return counts

    def hold(self, key: str, until: float) -> None:
        self._db.execute(
            "INSERT INTO holds VALUES (?, ?) "
            "ON CONFLICT (key) DO UPDATE SET until = max(until, excluded.until)",
            (key, until),
        )

    def held_until(self, key: str) -> float | None:
        row = self._db.execute("SELECT until FROM holds WHERE key = ?", (key,)).fetchone()
        return float(row[0]) if row else None

    def open_changes(self, now: float) -> list[PendingChange]:
        rows = self._db.execute(
            f"SELECT {_PENDING_COLUMNS} FROM pending "  # noqa: S608
            "WHERE used_at IS NULL AND expires_at > ? ORDER BY created_at",
            (now,),
        ).fetchall()
        return [_pending(row) for row in rows]

    def audit_counts(self, since: float, bucket_seconds: int) -> list[tuple[float, str, str, int]]:
        rows = self._db.execute(
            "SELECT ? + CAST((at - ?) / ? AS INTEGER) * ? AS bucket, tool, outcome, count(*) "
            "FROM audit WHERE at >= ? "
            "GROUP BY bucket, tool, outcome ORDER BY bucket, tool, outcome",
            (since, since, bucket_seconds, bucket_seconds, since),
        ).fetchall()
        return [(float(b), str(t), str(o), int(c)) for b, t, o, c in rows]

    def call_counts(self, window_start: float) -> dict[str, int]:
        rows = self._db.execute(
            "SELECT key, calls FROM rate_windows WHERE window_start = ?", (window_start,)
        ).fetchall()
        return {str(key): int(calls) for key, calls in rows}

    def append_audit(
        self,
        at: float,
        session: str,
        user: str,
        tool: str,
        args_hash: str,
        outcome: str,
        detail: str,
    ) -> AuditEntry:
        """Append one entry, chained to the recorded head, inside a write transaction.

        Chaining to the head and not to the last line means that appending after the
        newest lines were deleted leaves a visible gap instead of covering it.
        """
        with self._transaction():
            return self._append(at, session, user, tool, args_hash, outcome, detail)

    def _append(
        self,
        at: float,
        session: str,
        user: str,
        tool: str,
        args_hash: str,
        outcome: str,
        detail: str,
    ) -> AuditEntry:
        """Append one entry. Call it inside a transaction."""
        head = self._head()
        if head is None:
            raise sqlite3.IntegrityError("the audit log's head is missing")
        seq, prev_hash = head.seq + 1, head.entry_hash
        entry_hash = chain_hash(prev_hash, seq, at, session, user, tool, args_hash, outcome, detail)
        self._db.execute(
            "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (seq, at, session, user, tool, args_hash, outcome, detail, prev_hash, entry_hash),
        )
        self._db.execute("UPDATE audit_head SET seq = ?, entry_hash = ?", (seq, entry_hash))
        return AuditEntry(
            seq, at, session, user, tool, args_hash, outcome, detail, prev_hash, entry_hash
        )

    def audit_entries(self, session: str | None = None) -> list[AuditEntry]:
        if session is None:
            rows = self._db.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM audit WHERE session = ? ORDER BY seq", (session,)
            ).fetchall()
        return [AuditEntry(*row) for row in rows]

    def _head(self) -> AuditHead | None:
        row = self._db.execute("SELECT seq, entry_hash FROM audit_head").fetchone()
        return AuditHead(*row) if row else None

    def audit_snapshot(self) -> tuple[list[AuditEntry], AuditHead | None]:
        with self._transaction():
            return self.audit_entries(), self._head()


def _pending(row: Any) -> PendingChange:
    return PendingChange(
        change_id=row[0],
        user=row[1],
        ticket_number=row[2],
        ticket_sys_id=row[3],
        ticket_version=row[4],
        change=Change(work_note=row[5], state=row[6]),
        fingerprint=row[7],
        created_at=row[8],
        expires_at=row[9],
        token_hash=row[10],
        token_expires_at=row[11],
        approved_by=row[12],
        used_at=row[13],
        outcome=row[14],
        risk=row[15] or "normal",
        approvals_needed=row[16] or 1,
    )


class PerThreadState:
    """One ``SqliteState`` per thread, all on the same file.

    The MCP SDK runs each tool call in a worker thread, so calls from different users
    can run at once. One SQLite connection cannot hold two transactions at a time, so
    each thread gets its own; the file's locks keep the audit chain whole between them.
    Every ``StateStore`` method is passed to the calling thread's connection.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._local = threading.local()
        self._lock = threading.Lock()
        self._opened: list[SqliteState] = []
        self._current()  # create the file and its schema now, not on the first call

    def _current(self) -> SqliteState:
        state: SqliteState | None = getattr(self._local, "state", None)
        if state is None:
            state = SqliteState(self._path)
            self._local.state = state
            with self._lock:
                self._opened.append(state)
        return state

    def __getattr__(self, name: str) -> Any:
        return getattr(self._current(), name)

    def close(self) -> None:
        with self._lock:
            for state in self._opened:
                state.close()
            self._opened.clear()

    def __enter__(self) -> PerThreadState:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
