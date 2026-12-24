-- ticketmcp state, version 7: every row belongs to a tenant, and row-level security keeps
-- each tenant's rows to itself.
--
-- Applied by `ticket-mcp state migrate` after 006, with ticketmcp.tenant set to
-- 'default'. Rows written before this version become the 'default' tenant's. Add others
-- with `ticket-mcp state add-tenant`.
--
-- The server sets ticketmcp.tenant in each transaction, to the one tenant it serves
-- with that connection. The policies below compare every row with it, so a query that
-- forgets to filter still returns only that tenant's rows, and with no tenant set, none.
-- FORCE makes them apply to the tables' owner too. A superuser or a role with BYPASSRLS
-- is above them, and the server refuses to serve a tenant with one.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {schema}.schema_version WHERE version >= 7) THEN
        RETURN;
    END IF;

    -- Existing rows are filled in by the column's first default, not by an UPDATE, which
    -- the audit log's trigger would refuse. New rows take the transaction's tenant, and
    -- with none set they are refused as null.
    ALTER TABLE {schema}.pending ADD COLUMN tenant text NOT NULL DEFAULT 'default';
    ALTER TABLE {schema}.approvals ADD COLUMN tenant text NOT NULL DEFAULT 'default';
    ALTER TABLE {schema}.cursors ADD COLUMN tenant text NOT NULL DEFAULT 'default';
    ALTER TABLE {schema}.settings ADD COLUMN tenant text NOT NULL DEFAULT 'default';
    ALTER TABLE {schema}.audit ADD COLUMN tenant text NOT NULL DEFAULT 'default';
    ALTER TABLE {schema}.audit_head ADD COLUMN tenant text NOT NULL DEFAULT 'default';
    ALTER TABLE {schema}.rate_windows ADD COLUMN tenant text NOT NULL DEFAULT 'default';
    ALTER TABLE {schema}.holds ADD COLUMN tenant text NOT NULL DEFAULT 'default';
    ALTER TABLE {schema}.reviews ADD COLUMN tenant text NOT NULL DEFAULT 'default';

    ALTER TABLE {schema}.pending
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);
    ALTER TABLE {schema}.approvals
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);
    ALTER TABLE {schema}.cursors
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);
    ALTER TABLE {schema}.settings
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);
    ALTER TABLE {schema}.audit
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);
    ALTER TABLE {schema}.audit_head
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);
    ALTER TABLE {schema}.rate_windows
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);
    ALTER TABLE {schema}.holds
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);
    ALTER TABLE {schema}.reviews
        ALTER COLUMN tenant SET DEFAULT current_setting('ticketmcp.tenant', true);

    -- Keys start with the tenant: two tenants may use the same user name or setting, and
    -- a key without it would let one tenant's row refuse another's.
    ALTER TABLE {schema}.approvals DROP CONSTRAINT approvals_change_id_fkey;
    ALTER TABLE {schema}.approvals DROP CONSTRAINT approvals_pkey;
    ALTER TABLE {schema}.pending DROP CONSTRAINT pending_pkey;
    ALTER TABLE {schema}.pending ADD PRIMARY KEY (tenant, change_id);
    ALTER TABLE {schema}.approvals ADD PRIMARY KEY (tenant, change_id, approver);
    ALTER TABLE {schema}.approvals ADD FOREIGN KEY (tenant, change_id)
        REFERENCES {schema}.pending (tenant, change_id) ON DELETE CASCADE;
    ALTER TABLE {schema}.cursors DROP CONSTRAINT cursors_pkey;
    ALTER TABLE {schema}.cursors ADD PRIMARY KEY (tenant, key);
    ALTER TABLE {schema}.settings DROP CONSTRAINT settings_pkey;
    ALTER TABLE {schema}.settings ADD PRIMARY KEY (tenant, key);
    -- Each tenant has its own hash chain: entries from 1, and one head.
    ALTER TABLE {schema}.audit DROP CONSTRAINT audit_pkey;
    ALTER TABLE {schema}.audit ADD PRIMARY KEY (tenant, seq);
    ALTER TABLE {schema}.audit_head DROP CONSTRAINT audit_head_pkey;
    ALTER TABLE {schema}.audit_head ADD PRIMARY KEY (tenant);
    ALTER TABLE {schema}.rate_windows DROP CONSTRAINT rate_windows_pkey;
    ALTER TABLE {schema}.rate_windows ADD PRIMARY KEY (tenant, key, window_start);
    ALTER TABLE {schema}.holds DROP CONSTRAINT holds_pkey;
    ALTER TABLE {schema}.holds ADD PRIMARY KEY (tenant, key);
    ALTER TABLE {schema}.reviews DROP CONSTRAINT reviews_pkey;
    ALTER TABLE {schema}.reviews ADD PRIMARY KEY (tenant, change_id, operator);
END;
$$;

CREATE OR REPLACE FUNCTION {schema}.audit_head_moves_forward() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant <> OLD.tenant OR NEW.seq <> OLD.seq + 1 OR NOT EXISTS (
        SELECT 1 FROM {schema}.audit
        WHERE tenant = NEW.tenant AND seq = NEW.seq AND entry_hash = NEW.entry_hash
    ) THEN
        RAISE EXCEPTION 'the audit head only moves to the next entry';
    END IF;
    RETURN NEW;
END;
$$;

DO $$
DECLARE
    name text;
BEGIN
    FOREACH name IN ARRAY ARRAY[
        'pending', 'approvals', 'cursors', 'settings', 'audit', 'audit_head',
        'rate_windows', 'holds', 'reviews'
    ] LOOP
        EXECUTE format('ALTER TABLE {schema}.%I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE {schema}.%I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('DROP POLICY IF EXISTS tenant_only ON {schema}.%I', name);
        EXECUTE format(
            'CREATE POLICY tenant_only ON {schema}.%I '
            'USING (tenant = current_setting(''ticketmcp.tenant'', true)) '
            'WITH CHECK (tenant = current_setting(''ticketmcp.tenant'', true))',
            name
        );
    END LOOP;
END;
$$;

INSERT INTO {schema}.schema_version (version) VALUES (7) ON CONFLICT (version) DO NOTHING;
