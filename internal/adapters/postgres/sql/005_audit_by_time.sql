-- ticketmcp state, version 5: the audit log indexed by time, for the operators' dashboard.
--
-- Applied by `ticket-mcp state migrate` after 004. It adds an index and no table, so no
-- new grant is needed.

CREATE INDEX IF NOT EXISTS audit_at ON {schema}.audit (at);

INSERT INTO {schema}.schema_version (version) VALUES (5) ON CONFLICT (version) DO NOTHING;
