-- ticketmcp state, version 4: a change's risk, and each operator who approved it.
--
-- Applied by `ticket-mcp state migrate` after 003. Run it with `--grant-to <role>` again,
-- so the server role is granted the new table (see roles.sql).

ALTER TABLE {schema}.pending ADD COLUMN IF NOT EXISTS risk text;
ALTER TABLE {schema}.pending ADD COLUMN IF NOT EXISTS approvals_needed integer;

-- One row per operator who approved a change. A high-risk change needs several
-- different ones; the primary key keeps one operator from counting twice.
CREATE TABLE IF NOT EXISTS {schema}.approvals (
    change_id text NOT NULL REFERENCES {schema}.pending (change_id) ON DELETE CASCADE,
    approver text NOT NULL,
    at double precision NOT NULL,
    PRIMARY KEY (change_id, approver)
);

INSERT INTO {schema}.schema_version (version) VALUES (4) ON CONFLICT (version) DO NOTHING;
