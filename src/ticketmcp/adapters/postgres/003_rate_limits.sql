-- ticketmcp state, version 3: call counts and holds, shared by every server process.
--
-- Applied by `ticket-mcp state migrate` after 002. Run it with `--grant-to <role>` again,
-- so the server role is granted the two new tables (see roles.sql).

-- One row per key and one-minute window: how many calls were made in it.
CREATE TABLE IF NOT EXISTS {schema}.rate_windows (
    key text NOT NULL,
    window_start double precision NOT NULL,
    calls integer NOT NULL,
    PRIMARY KEY (key, window_start)
);
CREATE INDEX IF NOT EXISTS rate_windows_start ON {schema}.rate_windows (window_start);

-- Until when the ticketing system asked for no calls on an account (its Retry-After).
CREATE TABLE IF NOT EXISTS {schema}.holds (
    key text PRIMARY KEY,
    until double precision NOT NULL
);

INSERT INTO {schema}.schema_version (version) VALUES (3) ON CONFLICT (version) DO NOTHING;
