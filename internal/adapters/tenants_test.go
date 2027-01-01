package adapters_test

// Tenants: one database, several customers, and nothing of one visible to another. The
// cases of tests/test_tenancy.py that are about the store. All data here is synthetic.

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/postgres"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// tenants is a schema with two tenants, and the URL an ordinary role connects with.
func tenants(t *testing.T) (schema, url string) {
	t.Helper()
	schema = newSchema(t)
	url = newRole(t, schema)
	for _, name := range []string{"acme", "globex"} {
		yes(t)(postgres.AddTenant(pgURL(), name, schema))
	}
	return schema, url
}

func tenantStore(t *testing.T, url, schema, tenant string) *postgres.State {
	t.Helper()
	state, err := postgres.OpenTenant(url, schema, tenant, 5, postgres.Wait)
	must(t, err)
	t.Cleanup(func() { _ = state.Close() })
	return state
}

// fill keeps one of everything a tenant has, under keys another tenant may use too.
func fill(t *testing.T, s store) {
	t.Helper()
	must(t, s.AddPending(pending("chg_1", 2_000)))
	must(t, s.AddCursor(domain.SearchCursor{Key: "k", User: "alice", Binding: "b", Position: 1, CreatedAt: 1, ExpiresAt: 2_000}))
	_, err := s.SetSetting("mode", "paused")
	must(t, err)
	_, err = s.SetSetting("auto_approve", "on")
	must(t, err)
	_, _, err = s.AddApproval("chg_1", printed, "carol", 3)
	must(t, err)
	must(t, s.NoteShown("chg_1", "carol", "terminal", "normal", 20, 3))
	counts(t, s, 0, 0, []int{1}, ports.RateKey{Key: "user:alice", Limit: 5})
	must(t, s.Hold("account:shared", 5))
	appended(t, s, "mine")
}

func TestNothingOneTenantKeepsIsSeenOrChangedByAnother(t *testing.T) {
	schema, url := tenants(t)
	acme, globex := tenantStore(t, url, schema, "acme"), tenantStore(t, url, schema, "globex")
	fill(t, acme)

	same(t, found(t, globex, "chg_1") == nil, true)
	no(t)(globex.Approve("chg_1", printed, "hash", 100, "mallory"))
	no(t)(globex.MarkUsed("chg_1", 4))
	no(t)(globex.CloseWith("chg_1", "{}", 4))
	no(t)(globex.RecordOutcome("chg_1", "{}"))
	added, _, err := globex.AddApproval("chg_1", printed, "mallory", 4)
	same(t, added && err == nil, false)
	open, err := globex.OpenChanges(0)
	must(t, err)
	same(t, len(open), 0)
	cursor, err := globex.Cursor("k")
	must(t, err)
	same(t, cursor == nil, true)
	mode, err := globex.Mode()
	must(t, err)
	same(t, mode, "normal")
	_, set, err := globex.Setting("auto_approve")
	must(t, err)
	same(t, set, false)
	approvers(t, globex, "chg_1")
	if kept, err := globex.Reviews(0, ""); err != nil || len(kept) != 0 {
		t.Errorf("globex has reviews: %v, %v", kept, err)
	}
	calls, err := globex.CallCounts(0)
	must(t, err)
	same(t, len(calls), 0)
	_, held, err := globex.HeldUntil("account:shared")
	must(t, err)
	same(t, held, false)
	same(t, len(intact(t, globex)), 0)
	counted, err := globex.AuditCounts(0, 60)
	must(t, err)
	same(t, len(counted), 0)
	must(t, globex.PurgePending(10_000))
	must(t, globex.PurgeCursors(10_000))
	must(t, globex.PurgeReviews(10_000))

	// The same ids, users and settings are globex's own to use.
	fill(t, globex)
	yes(t)(globex.Approve("chg_1", printed, "hash", 100, "dana"))

	mine := found(t, acme, "chg_1")
	if mine == nil || mine.ApprovedBy != nil || mine.UsedAt != nil {
		t.Fatalf("acme's change is now %+v", mine)
	}
	approvers(t, acme, "chg_1", "carol")
	calls, err = acme.CallCounts(0)
	must(t, err)
	same(t, calls, map[string]int{"user:alice": 1})
	if cursor, err = acme.Cursor("k"); err != nil || cursor == nil {
		t.Errorf("acme's cursor is gone: %v", err)
	}
	if kept, err := acme.Reviews(0, ""); err != nil || len(kept) != 1 {
		t.Errorf("acme's reviews are %v: %v", kept, err)
	}
	// Each tenant's audit log is a chain of its own, from entry 1.
	for _, state := range []store{acme, globex} {
		entries := intact(t, state)
		if len(entries) != 1 || entries[0].Seq != 1 || entries[0].Detail != "mine" {
			t.Errorf("the log holds %+v", entries)
		}
	}
}

func TestRowLevelSecurityHoldsForAQueryThatForgetsTheTenant(t *testing.T) {
	schema, url := tenants(t)
	fill(t, tenantStore(t, url, schema, "acme"))
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	_, err = conn.Exec(ctx, "SET search_path TO "+schema)
	must(t, err)
	count := func(table string) (rows int) {
		must(t, conn.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&rows))
		return rows
	}
	// No tenant named: nothing is visible, and nothing can be added.
	for _, table := range []string{"pending", "audit", "audit_head", "settings", "reviews", "holds"} {
		same(t, count(table), 0)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO settings (key, value) VALUES ('mode', 'normal')"); err == nil {
		t.Error("a row of no tenant was added")
	}
	_, err = conn.Exec(ctx, "SELECT set_config('ticketmcp.tenant', 'globex', false)")
	must(t, err)
	same(t, count("pending"), 0)
	for _, statement := range []string{"UPDATE pending SET state = 'Closed'", "DELETE FROM pending"} {
		tag, err := conn.Exec(ctx, statement)
		must(t, err)
		same(t, tag.RowsAffected(), int64(0))
	}
	refusedWith(t, url, schema, "42501",
		"SELECT set_config('ticketmcp.tenant', 'globex', false); "+
			"INSERT INTO settings (key, value, tenant) VALUES ('mode', 'normal', 'acme')")
}

func TestEveryTableOfTenantDataHasForcedRowLevelSecurity(t *testing.T) {
	schema, _ := tenants(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, pgURL())
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, "SELECT c.relname, c.relrowsecurity AND c.relforcerowsecurity AND EXISTS ("+
		"SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant') AND "+
		"EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid) "+
		"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relkind = 'r'", schema)
	must(t, err)
	var unguarded []string
	tables, name, fenced := 0, "", false
	_, err = pgx.ForEachRow(rows, []any{&name, &fenced}, func() error {
		if tables++; !fenced {
			unguarded = append(unguarded, name)
		}
		return nil
	})
	must(t, err)
	// A new table must either be fenced, or be added here with a reason.
	if !slices.Equal(unguarded, []string{"schema_version"}) { // which holds no tenant's data
		t.Errorf("not fenced: %v", unguarded)
	}
	same(t, tables, 10)
}

func TestARoleAboveRowLevelSecurityCannotServeTenants(t *testing.T) {
	schema := newSchema(t)
	const said = "bypasses row-level security"
	// Not even one that is alone so far, since it was made to have others beside it.
	_, err := postgres.OpenTenant(pgURL(), schema, "acme", 5, postgres.Wait)
	unavailable(t, err, said)
	yes(t)(postgres.AddTenant(pgURL(), "acme", schema))
	_, err = postgres.OpenTenant(pgURL(), schema, "acme", 5, postgres.Wait)
	unavailable(t, err, said)
	// Nor the default tenant, once there are others in the same database.
	_, err = postgres.Open(pgURL(), schema, postgres.Wait)
	unavailable(t, err, said)
}

func TestATenantThatWasNeverAddedIsRefused(t *testing.T) {
	schema, url := tenants(t)
	_, err := postgres.OpenTenant(url, schema, "initech", 5, postgres.Wait)
	unavailable(t, err, "tenant 'initech' is not set up in this database; run `ticket-mcp state add-tenant initech`")
	_, err = postgres.OpenTenant(url, schema, "Acme'; --", 5, postgres.Wait)
	unavailable(t, err, "a tenant name is up to")
	_, err = postgres.AddTenant(pgURL(), "Acme'; --", schema)
	unavailable(t, err, "a tenant name is up to")

	yes(t)(postgres.AddTenant(pgURL(), "initech", schema))
	initech := tenantStore(t, url, schema, "initech")
	appended(t, initech, "first")
	no(t)(postgres.AddTenant(pgURL(), "initech", schema)) // adding twice changes nothing
	appended(t, initech, "second")
	same(t, len(intact(t, initech)), 2)

	// The server's own role cannot add one: it may not write a log's head.
	_, err = postgres.AddTenant(url, "umbrella", schema)
	unavailable(t, err, "cannot add the tenant: SQLSTATE 42501")
	_, err = postgres.AddTenant(pgURL(), "umbrella", hexName("t_"))
	unavailable(t, err, "cannot add the tenant: SQLSTATE 42P01") // it was never migrated
}

// One busy tenant holds no more connections than its own.
func TestATenantHoldsOnlyItsOwnConnections(t *testing.T) {
	schema, url := tenants(t)
	name := hexName("busy_")
	state := tenantStore(t, url+"&application_name="+name, schema, "acme")
	together(40, func(int) {
		if _, err := state.Mode(); err != nil {
			t.Error(err)
		}
	})
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, pgURL())
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	var held int
	must(t, conn.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1", name).Scan(&held))
	if held < 2 || held > 5 {
		t.Errorf("it holds %d connections", held)
	}
}
