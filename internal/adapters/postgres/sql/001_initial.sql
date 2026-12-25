-- ticketmcp state, version 1, for PostgreSQL 14 or newer.
--
-- Applied by `ticket-mcp state migrate`, connected as the schema's owner. The server
-- itself connects as a separate role with only the grants in roles.sql, so it cannot
-- change this schema, and cannot rewrite or delete an audit entry.
--
-- {schema} is replaced with the target schema's quoted name.

CREATE TABLE IF NOT EXISTS {schema}.schema_version (
    version integer PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS {schema}.pending (
    change_id text PRIMARY KEY,
    "user" text NOT NULL,
    ticket_number text NOT NULL,
    ticket_sys_id text NOT NULL,
    ticket_version text NOT NULL,
    work_note text,
    state text,
    fingerprint text NOT NULL,
    created_at double precision NOT NULL,
    expires_at double precision NOT NULL,
    token_hash text,
    token_expires_at double precision,
    approved_by text,
    used_at double precision
);
CREATE INDEX IF NOT EXISTS pending_expires_at ON {schema}.pending (expires_at);

CREATE TABLE IF NOT EXISTS {schema}.cursors (
    key text PRIMARY KEY,
    "user" text NOT NULL,
    binding text NOT NULL,
    position integer NOT NULL,
    created_at double precision NOT NULL,
    expires_at double precision NOT NULL
);
CREATE INDEX IF NOT EXISTS cursors_expires_at ON {schema}.cursors (expires_at);

CREATE TABLE IF NOT EXISTS {schema}.settings (
    key text PRIMARY KEY,
    value text NOT NULL
);

CREATE TABLE IF NOT EXISTS {schema}.audit (
    seq bigint PRIMARY KEY,
    at double precision NOT NULL,
    session text NOT NULL,
    "user" text NOT NULL,
    tool text NOT NULL,
    args_hash text NOT NULL,
    outcome text NOT NULL,
    detail text NOT NULL,
    prev_hash text NOT NULL,
    entry_hash text NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_session ON {schema}.audit (session, seq);

-- One row: the newest entry's seq and hash. Every append locks this row, so appends from
-- any number of processes and replicas are applied one at a time, in order.
CREATE TABLE IF NOT EXISTS {schema}.audit_head (
    id integer PRIMARY KEY CHECK (id = 1),
    seq bigint NOT NULL,
    entry_hash text NOT NULL
);
-- No conflict target: version 7 moves the key to the tenant.
INSERT INTO {schema}.audit_head VALUES (1, 0, repeat('0', 64)) ON CONFLICT DO NOTHING;

-- Audit entries are never changed or removed, by anyone, while this trigger exists. The
-- server's role has no UPDATE or DELETE grant either; the trigger also stops the owner,
-- who would have to drop it first, which is itself a visible schema change.
CREATE OR REPLACE FUNCTION {schema}.audit_is_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the audit log is append-only';
END;
$$;
DROP TRIGGER IF EXISTS audit_append_only ON {schema}.audit;
CREATE TRIGGER audit_append_only
    BEFORE UPDATE OR DELETE ON {schema}.audit
    FOR EACH ROW EXECUTE FUNCTION {schema}.audit_is_append_only();
DROP TRIGGER IF EXISTS audit_no_truncate ON {schema}.audit;
CREATE TRIGGER audit_no_truncate
    BEFORE TRUNCATE ON {schema}.audit
    FOR EACH STATEMENT EXECUTE FUNCTION {schema}.audit_is_append_only();

-- The head only moves forward one entry at a time, onto an entry that exists with that
-- hash. The server's role may update the head; it cannot rewind it to hide entries.
CREATE OR REPLACE FUNCTION {schema}.audit_head_moves_forward() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.seq <> OLD.seq + 1 OR NOT EXISTS (
        SELECT 1 FROM {schema}.audit WHERE seq = NEW.seq AND entry_hash = NEW.entry_hash
    ) THEN
        RAISE EXCEPTION 'the audit head only moves to the next entry';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS audit_head_forward ON {schema}.audit_head;
CREATE TRIGGER audit_head_forward
    BEFORE UPDATE ON {schema}.audit_head
    FOR EACH ROW EXECUTE FUNCTION {schema}.audit_head_moves_forward();
DROP TRIGGER IF EXISTS audit_head_kept ON {schema}.audit_head;
CREATE TRIGGER audit_head_kept
    BEFORE DELETE OR TRUNCATE ON {schema}.audit_head
    FOR EACH STATEMENT EXECUTE FUNCTION {schema}.audit_is_append_only();

INSERT INTO {schema}.schema_version (version) VALUES (1) ON CONFLICT (version) DO NOTHING;
