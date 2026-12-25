-- The grants for the role the server connects as. Applied by
-- `ticket-mcp state migrate --grant-to <role>`, as the schema's owner. The role itself,
-- and its password, are created by whoever runs the database; neither is in this file.
--
-- {schema} is the schema's quoted name, {role} the server role's.
--
-- The server can:
--   - read and write pending changes and their approvals, search cursors, settings, call
--     counts, holds and reviews;
--   - add audit entries and read them, but never change or delete one;
--   - move the audit head forward, which every append does under a row lock.
-- It cannot create, alter or drop anything.

GRANT USAGE ON SCHEMA {schema} TO {role};
GRANT SELECT ON {schema}.schema_version TO {role};
GRANT SELECT, INSERT, UPDATE, DELETE ON {schema}.pending, {schema}.cursors, {schema}.settings,
    {schema}.rate_windows, {schema}.holds, {schema}.approvals, {schema}.reviews TO {role};
GRANT SELECT, INSERT ON {schema}.audit TO {role};
GRANT SELECT, UPDATE ON {schema}.audit_head TO {role};
REVOKE UPDATE, DELETE, TRUNCATE ON {schema}.audit FROM {role};
