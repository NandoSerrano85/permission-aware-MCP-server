-- ticketmcp state, version 6: how long each operator looked at a change before approving.
--
-- Applied by `ticket-mcp state migrate` after 005. Run it with `--grant-to <role>` again,
-- so the server role is granted the new table (see roles.sql).

-- One row per operator and change: when the server first showed them the change, and when
-- they approved it. Kept apart from pending changes, which are deleted soon after they
-- expire, so a week of reviews can be read back. No row holds the change's text.
CREATE TABLE IF NOT EXISTS {schema}.reviews (
    change_id text NOT NULL,
    operator text NOT NULL,
    channel text NOT NULL,
    risk text NOT NULL,
    words integer NOT NULL,
    seen_at double precision NOT NULL,
    shown_at double precision,
    decided_at double precision,
    PRIMARY KEY (change_id, operator)
);
CREATE INDEX IF NOT EXISTS reviews_seen_at ON {schema}.reviews (seen_at);

INSERT INTO {schema}.schema_version (version) VALUES (6) ON CONFLICT (version) DO NOTHING;
