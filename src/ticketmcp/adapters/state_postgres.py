"""Pending changes, search cursors, the mode switch and the audit log in PostgreSQL.

For remote mode with more than one process or replica: they all share one store, so an
approval made through any of them is seen by all, a change is committed at most once,
and the audit log is one hash chain.

- A commit claims its change with one conditional ``UPDATE``; of any number of
  concurrent claims, exactly one changes a row.
- Every audit append locks the single head row (``SELECT ... FOR UPDATE``) for the
  length of its transaction, so appends from every replica are applied one at a time
  and each is chained to the one before. A row lock does what an advisory lock would,
  and is released with the transaction even if the process dies.
- Triggers in the schema refuse any change to an audit entry and any move of the head
  other than one entry forward, whoever asks. The server's role has no UPDATE or DELETE
  grant on the log either (see ``postgres/roles.sql``).
- Every row belongs to a tenant. A store serves one, named in each of its transactions,
  and row-level security keeps the others' rows from it. A single-tenant server is the
  ``default`` tenant.

The schema is created by ``ticket-mcp state migrate`` as its owner; the server connects
as a role that cannot change it, and refuses to start on a schema it does not know.

The connection URL holds a credential. It comes from the environment only, and is never
logged or put in an error message.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from importlib import resources
from typing import Any

from ticketmcp.domain.models import (
    AuditEntry,
    AuditHead,
    Change,
    PendingChange,
    Review,
    SearchCursor,
)
from ticketmcp.domain.tenants import DEFAULT_TENANT, check_tenant_name

SCHEMA_VERSION = 7
# Applied in order; each is safe to apply again.
_MIGRATIONS = (
    "001_initial.sql",
    "002_commit_outcome.sql",
    "003_rate_limits.sql",
    "004_approval_levels.sql",
    "005_audit_by_time.sql",
    "006_reviews.sql",
    "007_tenants.sql",
)
_SCHEMA_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}")
# Local to the transaction, so it cannot outlive it, even behind a transaction pooler.
_SET_TENANT = "SELECT set_config('ticketmcp.tenant', %s, true)"
# Names the tenant, and says whether that is enough to keep it apart: row-level security
# holds this role back, or there is only the default tenant. A role above it counts every
# tenant's head.
_FENCE = (
    "SELECT set_config('ticketmcp.tenant', %s, true), row_security_active('audit_head') "
    "OR (%s AND (SELECT count(*) FROM audit_head) <= 1)"
)


class StateUnavailableError(RuntimeError):
    """The database cannot be used: unreachable, not migrated, or a newer version."""


class AuditIntegrityError(RuntimeError):
    """The audit log's head is missing or was refused by the database."""


def _psycopg() -> Any:
    try:
        import psycopg
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise StateUnavailableError(
            "PostgreSQL state needs the postgres extra: pip install 'ticketmcp[postgres]'"
        ) from exc
    return psycopg


def check_schema_name(schema: str) -> str:
    if not _SCHEMA_NAME.fullmatch(schema):
        raise StateUnavailableError(
            "the schema name must be lower-case letters, digits and underscores"
        )
    return schema


def _script(name: str, **names: str) -> str:
    text = resources.files("ticketmcp.adapters.postgres").joinpath(name).read_text("utf-8")
    for key, value in names.items():
        # Names are checked by check_schema_name or quoted by the caller; SQL text
        # never takes a value from a request.
        text = text.replace("{" + key + "}", value)
    return text


def _describe(exc: BaseException) -> str:
    """A database error, without the connection string or its password."""
    state = getattr(exc, "sqlstate", None)
    return type(exc).__name__ + (f" ({state})" if state else "")


def migrate(url: str, schema: str = "public", grant_to: str | None = None) -> int:
    """Create or update the schema, as its owner, and optionally grant the server role
    what it needs. Returns the schema version. Safe to run more than once."""
    psycopg = _psycopg()
    from psycopg import sql

    check_schema_name(schema)
    try:
        with psycopg.connect(url, autocommit=False) as conn:
            quoted = sql.Identifier(schema).as_string(conn)
            conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(schema)))
            # Two migrations at once would race on CREATE TABLE IF NOT EXISTS.
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('ticketmcp-migrate'))")
            conn.execute(_SET_TENANT, (DEFAULT_TENANT,))
            for name in _MIGRATIONS:
                conn.execute(_script(name, schema=quoted))
            if grant_to:
                role = sql.Identifier(grant_to).as_string(conn)
                conn.execute(_script("roles.sql", schema=quoted, role=role))
            conn.commit()
    except psycopg.Error as exc:
        raise StateUnavailableError(f"migration failed: {_describe(exc)}") from None
    return SCHEMA_VERSION


def add_tenant(url: str, tenant: str, schema: str = "public") -> bool:
    """Set up a tenant in a migrated schema, as its owner: the head of its audit log.
    False if it was already set up. Never touches an existing tenant."""
    psycopg = _psycopg()
    from psycopg import sql

    check_schema_name(schema)
    check_tenant_name(tenant)
    try:
        with psycopg.connect(url, autocommit=False) as conn:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            conn.execute(_SET_TENANT, (tenant,))
            added = conn.execute(
                "INSERT INTO audit_head (id, seq, entry_hash, tenant) "
                "VALUES (1, 0, repeat('0', 64), %s) ON CONFLICT (tenant) DO NOTHING",
                (tenant,),
            ).rowcount
            conn.commit()
    except psycopg.Error as exc:
        raise StateUnavailableError(f"cannot add the tenant: {_describe(exc)}") from None
    return bool(added == 1)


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


class PostgresState:
    """The state store on PostgreSQL. Thread-safe: each call takes a pooled connection."""

    def __init__(
        self,
        url: str,
        schema: str = "public",
        *,
        tenant: str = DEFAULT_TENANT,
        min_connections: int = 1,
        max_connections: int = 10,
        timeout_seconds: float = 10.0,
    ) -> None:
        psycopg = _psycopg()
        from psycopg import sql
        from psycopg_pool import ConnectionPool

        self._errors = psycopg.Error
        self._schema = check_schema_name(schema)
        self._tenant = check_tenant_name(tenant)
        search_path = sql.SQL("SET search_path TO {}").format(sql.Identifier(schema))

        def configure(conn: Any) -> None:
            conn.execute(search_path)
            conn.execute("SET statement_timeout = '15s'")

        try:
            self._pool = ConnectionPool(
                url,
                min_size=min_connections,
                max_size=max_connections,
                kwargs={"autocommit": True},
                configure=configure,
                timeout=timeout_seconds,
                open=True,
            )
            self._pool.wait(timeout=timeout_seconds)
        except Exception as exc:
            raise StateUnavailableError(f"cannot connect to PostgreSQL: {_describe(exc)}") from None
        try:
            version = self._version()
        except Exception:
            self._pool.close()
            raise
        if version != SCHEMA_VERSION:
            self._pool.close()
            raise StateUnavailableError(
                f"schema '{schema}' is at version {version}; this server needs "
                f"{SCHEMA_VERSION}. Run `ticket-mcp state migrate` as the schema's owner"
            )
        try:
            self._check_tenant()
        except Exception:
            self._pool.close()
            raise

    def _check_tenant(self) -> None:
        """Refuse a tenant that was never set up, and a role ``_fence`` refuses."""
        try:
            with self._transaction() as conn:
                heads = conn.execute("SELECT count(*) FROM audit_head").fetchone()[0]
        except self._errors as exc:
            raise StateUnavailableError(f"cannot read the schema: {_describe(exc)}") from None
        if self._tenant != DEFAULT_TENANT and heads == 0:
            raise StateUnavailableError(
                f"tenant '{self._tenant}' is not set up in this database; run "
                f"`ticket-mcp state add-tenant {self._tenant}` as the schema's owner"
            )

    def _version(self) -> int:
        try:
            with self._pool.connection() as conn:
                exists = conn.execute(
                    "SELECT to_regclass(current_schema() || '.schema_version')"
                ).fetchone()[0]
                if exists is None:
                    return 0
                row = conn.execute("SELECT max(version) FROM schema_version").fetchone()
                return int(row[0] or 0)
        except self._errors as exc:
            raise StateUnavailableError(f"cannot read the schema: {_describe(exc)}") from None

    @contextmanager
    def _transaction(self) -> Iterator[Any]:
        """A transaction that sees this store's tenant and no other. Every read and write
        of tenant data goes through here."""
        with self._pool.connection() as conn, conn.transaction():
            self._fence(conn)
            yield conn

    def _fence(self, conn: Any) -> None:
        """Hold the transaction to this store's tenant, or refuse to go on.

        Checked every time, not only at startup: a tenant may be added, or the role
        changed, while the server runs.
        """
        row = conn.execute(_FENCE, (self._tenant, self._tenant == DEFAULT_TENANT)).fetchone()
        if not row[1]:
            raise StateUnavailableError(
                "this database role bypasses row-level security, which is what keeps one "
                "tenant's data from another; connect as a role without SUPERUSER or BYPASSRLS"
            )

    def close(self) -> None:
        self._pool.close()

    def __enter__(self) -> PostgresState:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- mode ---------------------------------------------------------------------

    def get_mode(self) -> str:
        with self._transaction() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = 'mode'").fetchone()
        return str(row[0]) if row else "normal"

    # --- pending changes ------------------------------------------------------------

    def add_pending(self, pending: PendingChange) -> None:
        with self._transaction() as conn:
            conn.execute(
                'INSERT INTO pending (change_id, "user", ticket_number, ticket_sys_id, '
                "ticket_version, work_note, state, fingerprint, created_at, expires_at, risk, "
                "approvals_needed) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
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
        with self._transaction() as conn:
            row = conn.execute(
                'SELECT change_id, "user", ticket_number, ticket_sys_id, ticket_version, '
                "work_note, state, fingerprint, created_at, expires_at, token_hash, "
                "token_expires_at, approved_by, used_at, outcome, risk, approvals_needed "
                "FROM pending WHERE change_id = %s",
                (change_id,),
            ).fetchone()
        if row is None:
            return None
        return _pending(row)

    def purge_pending(self, expired_before: float) -> int:
        with self._transaction() as conn:
            return int(
                conn.execute(
                    "DELETE FROM pending WHERE expires_at < %s", (expired_before,)
                ).rowcount
            )

    def approve(
        self, change_id: str, token_hash: str, token_expires_at: float, approved_by: str
    ) -> bool:
        """Attach an approval. False if the change is unknown, used or already approved."""
        with self._transaction() as conn:
            cursor = conn.execute(
                "UPDATE pending SET token_hash = %s, token_expires_at = %s, approved_by = %s "
                "WHERE change_id = %s AND used_at IS NULL AND token_hash IS NULL",
                (token_hash, token_expires_at, approved_by, change_id),
            )
            return bool(cursor.rowcount == 1)

    def mark_used(self, change_id: str, at: float) -> bool:
        """Claim the change for one commit. Of concurrent claims, exactly one succeeds."""
        with self._transaction() as conn:
            cursor = conn.execute(
                "UPDATE pending SET used_at = %s WHERE change_id = %s AND used_at IS NULL",
                (at, change_id),
            )
            return bool(cursor.rowcount == 1)

    def record_outcome(self, change_id: str, outcome: str) -> bool:
        """Keep a claimed change's outcome. Set once, by the commit that claimed it."""
        with self._transaction() as conn:
            cursor = conn.execute(
                "UPDATE pending SET outcome = %s "
                "WHERE change_id = %s AND used_at IS NOT NULL AND outcome IS NULL",
                (outcome, change_id),
            )
            return bool(cursor.rowcount == 1)

    def add_approval(self, change_id: str, approver: str, at: float) -> tuple[bool, list[str]]:
        with self._transaction() as conn:
            # One approval of a change at a time: two at once would each count only
            # their own, and a change that needs both would never be approved.
            conn.execute("SELECT 1 FROM pending WHERE change_id = %s FOR UPDATE", (change_id,))
            added = conn.execute(
                "INSERT INTO approvals VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                (change_id, approver, at),
            ).rowcount
            rows = conn.execute(
                "SELECT approver FROM approvals WHERE change_id = %s ORDER BY at, approver",
                (change_id,),
            ).fetchall()
        return added == 1, [str(row[0]) for row in rows]

    def approvals(self, change_id: str) -> list[str]:
        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT approver FROM approvals WHERE change_id = %s ORDER BY at, approver",
                (change_id,),
            ).fetchall()
        return [str(row[0]) for row in rows]

    def note_shown(
        self, change_id: str, operator: str, channel: str, risk: str, words: int, at: float
    ) -> None:
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO reviews VALUES (%s, %s, %s, %s, %s, %s, %s, NULL) "
                "ON CONFLICT DO NOTHING",
                (change_id, operator, channel, risk, words, at, at),
            )

    def note_decided(
        self, change_id: str, operator: str, channel: str, risk: str, words: int, at: float
    ) -> None:
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO reviews VALUES (%s, %s, %s, %s, %s, %s, NULL, %s) "
                "ON CONFLICT (tenant, change_id, operator) DO UPDATE SET "
                "decided_at = excluded.decided_at, channel = excluded.channel "
                "WHERE reviews.decided_at IS NULL",
                (change_id, operator, channel, risk, words, at, at),
            )

    def reviews(self, since: float, operator: str | None = None) -> list[Review]:
        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT change_id, operator, channel, risk, words, seen_at, shown_at, "
                "decided_at FROM reviews WHERE seen_at >= %s "
                "AND (%s::text IS NULL OR operator = %s) "
                "ORDER BY seen_at, change_id, operator",
                (since, operator, operator),
            ).fetchall()
        return [Review(*row) for row in rows]

    def purge_reviews(self, before: float) -> int:
        with self._transaction() as conn:
            return int(conn.execute("DELETE FROM reviews WHERE seen_at < %s", (before,)).rowcount)

    def get_setting(self, key: str) -> str | None:
        with self._transaction() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = %s", (key,)).fetchone()
        return str(row[0]) if row else None

    def set_setting(self, key: str, value: str) -> str | None:
        with self._transaction() as conn:
            return self._set(conn, key, value)

    @staticmethod
    def _set(conn: Any, key: str, value: str) -> str | None:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = %s FOR UPDATE", (key,)
        ).fetchone()
        conn.execute(
            "INSERT INTO settings VALUES (%s, %s) "
            "ON CONFLICT (tenant, key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        return str(row[0]) if row else None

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
        with self._logging("the switch was not made") as (conn, head):
            before = self._set(conn, key, value)
            self._append(
                conn, head, at, "operator", operator, tool, args_hash, "changed", detail(before)
            )
        return before

    # --- rate limits --------------------------------------------------------------------

    def count_calls(
        self, keys: Sequence[tuple[str, int]], window_start: float, forget_before: float
    ) -> list[int]:
        """Count one call. Each upsert is atomic: concurrent calls never lose a count."""
        counts: list[int] = []
        with self._transaction() as conn:
            for key, limit in keys:
                row = conn.execute(
                    "INSERT INTO rate_windows VALUES (%s, %s, 1) "
                    "ON CONFLICT (tenant, key, window_start) DO UPDATE "
                    "SET calls = rate_windows.calls + 1 RETURNING calls",
                    (key, window_start),
                ).fetchone()
                counts.append(int(row[0]))
                if counts[-1] > limit:
                    break
            if 1 in counts:
                conn.execute("DELETE FROM rate_windows WHERE window_start < %s", (forget_before,))
        return counts

    def hold(self, key: str, until: float) -> None:
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO holds VALUES (%s, %s) ON CONFLICT (tenant, key) DO UPDATE "
                "SET until = greatest(holds.until, excluded.until)",
                (key, until),
            )

    def held_until(self, key: str) -> float | None:
        with self._transaction() as conn:
            row = conn.execute("SELECT until FROM holds WHERE key = %s", (key,)).fetchone()
        return float(row[0]) if row else None

    def call_counts(self, window_start: float) -> dict[str, int]:
        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT key, calls FROM rate_windows WHERE window_start = %s", (window_start,)
            ).fetchall()
        return {str(key): int(calls) for key, calls in rows}

    # --- the operators' view -----------------------------------------------------------

    def open_changes(self, now: float) -> list[PendingChange]:
        with self._transaction() as conn:
            rows = conn.execute(
                'SELECT change_id, "user", ticket_number, ticket_sys_id, ticket_version, '
                "work_note, state, fingerprint, created_at, expires_at, token_hash, "
                "token_expires_at, approved_by, used_at, outcome, risk, approvals_needed "
                "FROM pending WHERE used_at IS NULL AND expires_at > %s ORDER BY created_at",
                (now,),
            ).fetchall()
        return [_pending(row) for row in rows]

    def audit_counts(self, since: float, bucket_seconds: int) -> list[tuple[float, str, str, int]]:
        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT %s + floor((at - %s) / %s) * %s AS bucket, tool, outcome, count(*) "
                "FROM audit WHERE at >= %s "
                "GROUP BY bucket, tool, outcome ORDER BY bucket, tool, outcome",
                (since, since, bucket_seconds, bucket_seconds, since),
            ).fetchall()
        return [(float(b), str(t), str(o), int(c)) for b, t, o, c in rows]

    # --- search cursors ---------------------------------------------------------------

    def add_cursor(self, cursor: SearchCursor) -> None:
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO cursors VALUES (%s, %s, %s, %s, %s, %s)",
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
        with self._transaction() as conn:
            row = conn.execute(
                'SELECT key, "user", binding, position, created_at, expires_at '
                "FROM cursors WHERE key = %s",
                (key,),
            ).fetchone()
        return SearchCursor(*row) if row else None

    def purge_cursors(self, expired_before: float) -> int:
        with self._transaction() as conn:
            return int(
                conn.execute(
                    "DELETE FROM cursors WHERE expires_at < %s", (expired_before,)
                ).rowcount
            )

    # --- audit log --------------------------------------------------------------------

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
        """Append one entry, chained to the head, with the head row locked meanwhile."""
        with self._logging() as (conn, head):
            return self._append(conn, head, at, session, user, tool, args_hash, outcome, detail)

    @contextmanager
    def _logging(
        self, refused: str = "the audit entry was refused"
    ) -> Iterator[tuple[Any, tuple[int, str]]]:
        """A transaction that appends to the audit log, and the log's head, locked."""
        try:
            with self._transaction() as conn:
                head = conn.execute(
                    "SELECT seq, entry_hash FROM audit_head WHERE tenant = %s FOR UPDATE",
                    (self._tenant,),
                ).fetchone()
                if head is None:
                    raise AuditIntegrityError("the audit log's head is missing")
                yield conn, (int(head[0]), str(head[1]))
        except self._errors as exc:
            raise AuditIntegrityError(f"{refused}: {_describe(exc)}") from None

    def _append(
        self,
        conn: Any,
        head: tuple[int, str],
        at: float,
        session: str,
        user: str,
        tool: str,
        args_hash: str,
        outcome: str,
        detail: str,
    ) -> AuditEntry:
        from ticketmcp.domain.audit import chain_hash

        seq, prev_hash = head[0] + 1, head[1]
        entry_hash = chain_hash(prev_hash, seq, at, session, user, tool, args_hash, outcome, detail)
        entry = (seq, at, session, user, tool, args_hash, outcome, detail, prev_hash, entry_hash)
        conn.execute("INSERT INTO audit VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)", entry)
        conn.execute(
            "UPDATE audit_head SET seq = %s, entry_hash = %s WHERE tenant = %s",
            (seq, entry_hash, self._tenant),
        )
        return AuditEntry(*entry)

    _AUDIT_COLUMNS = (
        'seq, at, session, "user", tool, args_hash, outcome, detail, prev_hash, entry_hash'
    )

    def audit_entries(self, session: str | None = None) -> list[AuditEntry]:
        with self._transaction() as conn:
            return self._entries(conn, session)

    def _entries(self, conn: Any, session: str | None = None) -> list[AuditEntry]:
        if session is None:
            rows = conn.execute(f"SELECT {self._AUDIT_COLUMNS} FROM audit ORDER BY seq")  # noqa: S608
        else:
            rows = conn.execute(
                f"SELECT {self._AUDIT_COLUMNS} FROM audit WHERE session = %s ORDER BY seq",  # noqa: S608
                (session,),
            )
        return [AuditEntry(*row) for row in rows.fetchall()]

    def audit_snapshot(self) -> tuple[Sequence[AuditEntry], AuditHead | None]:
        """Every entry and the head, from one consistent snapshot."""
        with self._pool.connection() as conn:
            conn.autocommit = False
            try:
                conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                self._fence(conn)
                entries = self._entries(conn)
                row = conn.execute(
                    "SELECT seq, entry_hash FROM audit_head WHERE tenant = %s", (self._tenant,)
                ).fetchone()
            finally:
                conn.rollback()  # also after a refusal: autocommit cannot change inside one
                conn.autocommit = True
        return entries, (AuditHead(int(row[0]), str(row[1])) if row else None)
