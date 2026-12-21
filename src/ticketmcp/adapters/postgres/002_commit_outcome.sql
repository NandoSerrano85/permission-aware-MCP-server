-- ticketmcp state, version 2: what a commit returned, kept so a repeat gets the same.
--
-- Applied by `ticket-mcp state migrate` after 001_initial.sql. The server role's grants
-- on `pending` already cover the new column.

ALTER TABLE {schema}.pending ADD COLUMN IF NOT EXISTS outcome text;

INSERT INTO {schema}.schema_version (version) VALUES (2) ON CONFLICT (version) DO NOTHING;
