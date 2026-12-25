package adapters_test

// What only PostgreSQL can promise: the database itself refuses to rewrite the log, holds
// the server's role to its grants and keeps tenants apart.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/postgres"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

func TestTheScriptsMatchThePythonServers(t *testing.T) {
	names, err := filepath.Glob("../../src/ticketmcp/adapters/postgres/*.sql")
	must(t, err)
	copies, err := filepath.Glob("postgres/sql/*.sql")
	must(t, err)
	if len(names) == 0 || len(names) != len(copies) {
		t.Fatalf("%d scripts, %d copies", len(names), len(copies))
	}
	for _, name := range names {
		original, err := os.ReadFile(name)
		must(t, err)
		embedded, err := os.ReadFile("postgres/sql/" + filepath.Base(name))
		must(t, err)
		if !bytes.Equal(original, embedded) {
			t.Errorf("internal/adapters/postgres/sql/%s differs from the Python server's", filepath.Base(name))
		}
	}
}

// refusedWith requires the database to refuse each statement with one SQLSTATE.
func refusedWith(t *testing.T, url, schema, code string, statements ...string) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	_, err = conn.Exec(ctx, "SET search_path TO "+schema)
	must(t, err)
	for _, statement := range statements {
		_, err := conn.Exec(ctx, statement)
		var said *pgconn.PgError
		if !errors.As(err, &said) || said.Code != code {
			t.Errorf("%s: want SQLSTATE %s, got %v", statement, code, err)
		}
	}
}

func appended(t *testing.T, state store, detail string) {
	t.Helper()
	_, err := state.AppendAudit(1, "s", "alice", "get_ticket", "h", "allowed", detail)
	must(t, err)
}

func TestNoOneCanChangeDeleteOrTruncateAnAuditEntry(t *testing.T) {
	schema := newSchema(t)
	state := opened(t, "postgres", schema)
	appended(t, state, "d")
	// The owner, a superuser here.
	refusedWith(t, pgURL, schema, "P0001",
		"UPDATE audit SET detail = 'edited'", "DELETE FROM audit", "TRUNCATE audit",
		"UPDATE audit_head SET seq = 0", "DELETE FROM audit_head")
	same(t, intact(t, state)[0].Detail, "d")
}

// newRole is a role with only the server's grants, and the URL that connects as it.
func newRole(t *testing.T, schema string) string {
	t.Helper()
	role := hexName("r_")
	owner(t, "CREATE ROLE "+role+" NOLOGIN")
	t.Cleanup(func() { owner(t, "DROP OWNED BY "+role, "DROP ROLE "+role) })
	_, err := postgres.Migrate(pgURL, schema, role)
	must(t, err)
	separator := "?"
	if strings.Contains(pgURL, "?") {
		separator = "&"
	}
	return pgURL + separator + "options=-c%20role%3D" + role
}

func TestTheServerRoleHasOnlyItsGrants(t *testing.T) {
	schema := newSchema(t)
	url := newRole(t, schema)
	state, err := postgres.Open(url, schema)
	must(t, err)
	defer func() { _ = state.Close() }()
	appended(t, state, "d")
	must(t, state.AddPending(pending("chg_1", 2_000)))
	yes(t)(state.MarkUsed("chg_1", 2))
	yes(t)(state.RecordOutcome("chg_1", `{"result":{}}`))
	counts(t, state, 0, 0, []int{1}, ports.RateKey{Key: "user:alice", Limit: 5})
	must(t, state.Hold("account:shared", 5))
	_, _, err = state.AddApproval("chg_1", "bob", 3)
	must(t, err)
	approvers(t, state, "chg_1", "bob")
	_, err = state.SetSetting("auto_approve", "on")
	must(t, err)
	must(t, state.NoteShown("chg_1", "bob", "terminal", "normal", 20, 3))
	must(t, state.NoteDecided("chg_1", "bob", "terminal", "normal", 20, 4))
	must(t, state.PurgeReviews(10))
	must(t, state.PurgePending(9_000))
	must(t, state.PurgeCursors(10))
	_, err = state.SetMode("paused")
	must(t, err)
	refusedWith(t, url, schema, "42501",
		"UPDATE audit SET detail = 'x'", "DELETE FROM audit", "CREATE TABLE sneaky (x int)",
		"INSERT INTO audit_head VALUES (1, 0, 'x', 'default')", "DELETE FROM audit_head")
	refusedWith(t, url, schema, "42501", "DROP TRIGGER audit_append_only ON audit")
}

// addTenant gives a second tenant a log of its own, as `state add-tenant` does.
const addTenant = "; SELECT set_config('ticketmcp.tenant', 'acme', false); " +
	"INSERT INTO audit_head (id, seq, entry_hash) VALUES (1, 0, repeat('0', 64)); " +
	"INSERT INTO settings VALUES ('mode', 'paused'); " +
	`INSERT INTO pending (change_id, "user", ticket_number, ticket_sys_id, ticket_version, fingerprint, created_at, expires_at) ` +
	"VALUES ('chg_acme', 'alice', 'INC1', 's', '1', 'f', 1, 9000)"

func TestAnotherTenantsRowsAreNeitherSeenNorTouched(t *testing.T) {
	schema := newSchema(t)
	owner(t, "SET search_path TO "+schema+addTenant)
	state, err := postgres.Open(newRole(t, schema), schema)
	must(t, err)
	defer func() { _ = state.Close() }()
	mode, err := state.Mode()
	must(t, err)
	same(t, mode, "normal")
	same(t, found(t, state, "chg_acme") == nil, true)
	no(t)(state.MarkUsed("chg_acme", 1))
	no(t)(state.Approve("chg_acme", "h", 9_000, "bob"))
	must(t, state.PurgePending(99_000))
	appended(t, state, "ours")
	same(t, len(intact(t, state)), 1)

	conn, err := pgx.Connect(context.Background(), pgURL)
	must(t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	var kept, seq int
	must(t, conn.QueryRow(context.Background(), "SELECT (SELECT count(*) FROM "+schema+".pending), (SELECT seq FROM "+
		schema+".audit_head WHERE tenant = 'acme')").Scan(&kept, &seq))
	same(t, []int{kept, seq}, []int{1, 0})
}

func TestARoleAboveRowLevelSecurityIsRefusedBesideAnotherTenant(t *testing.T) {
	schema := newSchema(t)
	state, err := postgres.Open(pgURL, schema) // a superuser, but there is no one to keep apart
	must(t, err)
	must(t, state.Close())
	owner(t, "SET search_path TO "+schema+addTenant)
	_, err = postgres.Open(pgURL, schema)
	unavailable(t, err, "bypasses row-level security")
}

func unavailable(t *testing.T, err error, part string) {
	t.Helper()
	var said postgres.UnavailableError
	if !errors.As(err, &said) || !strings.Contains(err.Error(), part) {
		t.Fatalf("want a refusal that says %q, got %v", part, err)
	}
}

func TestAnOldOrMissingSchemaIsRefusedUntilMigratedAndKeepsItsRows(t *testing.T) {
	needsPostgres(t)
	schema := hexName("t_")
	_, err := postgres.Open(pgURL, schema)
	unavailable(t, err, "is at version 0; this server needs 7. Run `ticket-mcp state migrate`")
	first, err := os.ReadFile("postgres/sql/001_initial.sql")
	must(t, err)
	t.Cleanup(func() { owner(t, "DROP SCHEMA IF EXISTS "+schema+" CASCADE") })
	owner(t, "CREATE SCHEMA "+schema, strings.ReplaceAll(string(first), "{schema}", schema),
		"INSERT INTO "+schema+`.pending (change_id, "user", ticket_number, ticket_sys_id, ticket_version, `+
			"fingerprint, created_at, expires_at) VALUES ('chg_old', 'alice', 'INC1', 's', '1', 'f', 1, 2)")
	_, err = postgres.Open(pgURL, schema)
	unavailable(t, err, "version 1; this server needs 7")
	for range 2 { // migrating again changes nothing
		version, err := postgres.Migrate(pgURL, schema, "")
		must(t, err)
		same(t, version, 7)
	}
	state := opened(t, "postgres", schema)
	old := found(t, state, "chg_old")
	same(t, []any{old.Outcome == nil, old.Risk, old.ApprovalsNeeded}, []any{true, "normal", 1})
	owner(t, "INSERT INTO "+schema+".schema_version (version) VALUES (8)")
	_, err = postgres.Open(pgURL, schema)
	unavailable(t, err, "version 8; this server needs 7")
}

func TestAMissingHeadStopsAppends(t *testing.T) {
	schema := newSchema(t)
	state := opened(t, "postgres", schema)
	owner(t, "ALTER TABLE "+schema+".audit_head DISABLE TRIGGER USER", "DELETE FROM "+schema+".audit_head")
	_, err := state.AppendAudit(1, "s", "alice", "get_ticket", "h", "allowed", "d")
	var integrity postgres.AuditIntegrityError
	if !errors.As(err, &integrity) || !strings.Contains(err.Error(), "head is missing") {
		t.Fatal(err)
	}
	entries, head, err := state.AuditSnapshot()
	must(t, err)
	same(t, []any{len(entries), head == nil}, []any{0, true})
}

func TestTheStoreWorksAgainAfterItsConnectionsAreCut(t *testing.T) {
	schema := newSchema(t)
	state := opened(t, "postgres", schema)
	appended(t, state, "before")
	owner(t, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE '%audit_head%' "+
		"AND pid <> pg_backend_pid() AND datname = current_database() AND state = 'idle'")
	var err error
	for range 3 { // the call that finds a cut connection may fail, and says so
		if _, err = state.AppendAudit(2, "s", "alice", "get_ticket", "h", "allowed", "after"); err == nil {
			break
		}
	}
	must(t, err)
	same(t, len(intact(t, state)), 2)
}

func TestNoErrorShowsTheConnectionURL(t *testing.T) {
	const secret = "s3cret-pw"
	for name, url := range map[string]string{
		"unreachable":  "postgresql://ticketmcp:" + secret + "@127.0.0.1:1/nothing?connect_timeout=1",
		"bad port":     "postgresql://ticketmcp:" + secret + "@127.0.0.1:port/nothing",
		"bad escape":   "postgresql://ticketmcp:" + secret + "%zz@127.0.0.1/nothing",
		"stray slash":  "postgresql://ticketmcp:a/" + secret + "@127.0.0.1:x/nothing",
		"not a url":    "password=" + secret + " host",
		"bad ssl mode": "postgresql://ticketmcp:" + secret + "@127.0.0.1/nothing?sslmode=maybe",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := postgres.Open(url, "public")
			unavailable(t, err, "cannot connect to PostgreSQL: ")
			_, other := postgres.Migrate(url, "public", "")
			unavailable(t, other, "migration failed: ")
			for _, err := range []error{err, other} {
				for ; err != nil; err = errors.Unwrap(err) {
					if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "ticketmcp:") {
						t.Fatal("the URL shows in:", err)
					}
				}
			}
		})
	}
}

func TestAFailureNeverQuotesARow(t *testing.T) {
	state := opened(t, "postgres", newSchema(t))
	change := pending("chg_1", 2_000)
	must(t, state.AddPending(change))
	err := state.AddPending(change) // PostgreSQL's own message quotes the key
	if err == nil || err.Error() != "PostgreSQL state failed: SQLSTATE 23505" {
		t.Fatal(err)
	}
}

func TestABadSchemaNameIsRefused(t *testing.T) {
	for _, name := range []string{`public"; DROP TABLE audit; --`, "Public", "", "a b", "1a", "public\n", strings.Repeat("a", 64)} {
		_, err := postgres.Open("postgresql://x@127.0.0.1:1/y", name)
		unavailable(t, err, "schema name")
		_, err = postgres.Migrate("postgresql://x@127.0.0.1:1/y", name, "")
		unavailable(t, err, "schema name")
	}
}
