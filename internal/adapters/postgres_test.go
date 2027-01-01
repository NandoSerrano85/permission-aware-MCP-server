package adapters_test

// What only PostgreSQL can promise: the database itself refuses to rewrite the log, holds
// the server's role to its grants and keeps tenants apart.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/postgres"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// A database that has run a script does not run it again, so an edit would make new databases
// differ from old ones. These were all released, by the Python server too. To change the
// schema, add a script, and here its checksum. roles.sql is left out: it says what the server's
// role may do now, runs again with each migration, and TestTheServerRoleHasOnlyItsGrants tries it.
func TestAMigrationIsNeverEdited(t *testing.T) {
	released := map[string]string{
		"001_initial.sql":         "8617166471ac5dd13792c00956d03901022b97eaebc6a6c4b7cc42ba3e2f6933",
		"002_commit_outcome.sql":  "93e792eba70d7e1edb539c346b8e423f615809b028f90c35c960a5cefdaf219f",
		"003_rate_limits.sql":     "505a7a5d796185894b77bbe8b0fa932f8b4457af5e3c1b51892660b6a2e173fb",
		"004_approval_levels.sql": "61ad42f8925fab0eee95575529d39ae3cbbde4cdffdd66e200fab64408f09464",
		"005_audit_by_time.sql":   "036dd3a5179dcf8a1b0087154f2fd040c8eaffb24681b52291055f0ffea217ac",
		"006_reviews.sql":         "a62cb61384db60c0a6eb796a4fe06ba18e39a0a424e5691c39e4c319a5e6bdb6",
		"007_tenants.sql":         "8b78a29c239fa9cb19adbf64cfbbfcd738b6ad86e40547eec89bd3b77579d7d9",
	}
	scripts, err := filepath.Glob("postgres/sql/0*.sql")
	must(t, err)
	if len(scripts) != len(released) || len(scripts) != postgres.SchemaVersion {
		t.Errorf("%d scripts, %d checksums, schema version %d", len(scripts), len(released), postgres.SchemaVersion)
	}
	for _, script := range scripts {
		text, err := os.ReadFile(script)
		must(t, err)
		if name := filepath.Base(script); fmt.Sprintf("%x", sha256.Sum256(text)) != released[name] {
			t.Errorf("%s was edited, or has no checksum here", name)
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
	refusedWith(t, pgURL(), schema, "P0001",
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
	_, err := postgres.Migrate(pgURL(), schema, role)
	must(t, err)
	separator := "?"
	if strings.Contains(pgURL(), "?") {
		separator = "&"
	}
	return pgURL() + separator + "options=-c%20role%3D" + role
}

func TestTheServerRoleHasOnlyItsGrants(t *testing.T) {
	schema := newSchema(t)
	url := newRole(t, schema)
	state, err := postgres.Open(url, schema, postgres.Wait)
	must(t, err)
	defer func() { _ = state.Close() }()
	appended(t, state, "d")
	must(t, state.AddPending(pending("chg_1", 2_000)))
	yes(t)(state.MarkUsed("chg_1", 2))
	yes(t)(state.RecordOutcome("chg_1", `{"result":{}}`))
	counts(t, state, 0, 0, []int{1}, ports.RateKey{Key: "user:alice", Limit: 5})
	must(t, state.Hold("account:shared", 5))
	_, _, err = state.AddApproval("chg_1", printed, "bob", 3)
	must(t, err)
	approvers(t, state, "chg_1", "bob")
	_, err = state.SetSetting("auto_approve", "on")
	must(t, err)
	must(t, state.NoteShown("chg_1", "bob", "terminal", "normal", 20, 3))
	must(t, state.NoteDecided("chg_1", "bob", "terminal", "normal", 20, 4))
	must(t, state.PurgeReviews(10))
	must(t, state.PurgePending(9_000))
	must(t, state.PurgeCursors(10))
	_, err = state.SetSetting("mode", "paused")
	must(t, err)
	refusedWith(t, url, schema, "42501",
		"UPDATE audit SET detail = 'x'", "DELETE FROM audit", "CREATE TABLE sneaky (x int)",
		"INSERT INTO audit_head VALUES (1, 0, 'x', 'default')", "DELETE FROM audit_head")
	refusedWith(t, url, schema, "42501", "DROP TRIGGER audit_append_only ON audit")
}

// addTenant gives a second tenant a log of its own, as `state add-tenant` does, and rows.
const addTenant = "; SELECT set_config('ticketmcp.tenant', 'acme', false); " +
	"INSERT INTO audit_head (id, seq, entry_hash) VALUES (1, 0, repeat('0', 64)); " +
	"INSERT INTO settings VALUES ('mode', 'paused'); " +
	`INSERT INTO pending (change_id, "user", ticket_number, ticket_sys_id, ticket_version, fingerprint, created_at, expires_at) ` +
	"VALUES ('chg_acme', 'alice', 'INC1', 's', '1', 'f', 1, 9000)"

func TestAnotherTenantsRowsAreNeitherSeenNorTouched(t *testing.T) {
	schema := newSchema(t)
	owner(t, "SET search_path TO "+schema+addTenant)
	state, err := postgres.Open(newRole(t, schema), schema, postgres.Wait)
	must(t, err)
	defer func() { _ = state.Close() }()
	mode, err := state.Mode()
	must(t, err)
	same(t, mode, "normal")
	same(t, found(t, state, "chg_acme") == nil, true)
	no(t)(state.MarkUsed("chg_acme", 1))
	no(t)(state.Approve("chg_acme", printed, "h", 9_000, "bob"))
	must(t, state.PurgePending(99_000))
	appended(t, state, "ours")
	same(t, len(intact(t, state)), 1)

	conn, err := pgx.Connect(context.Background(), pgURL())
	must(t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	var kept, seq int
	must(t, conn.QueryRow(context.Background(), "SELECT (SELECT count(*) FROM "+schema+".pending), (SELECT seq FROM "+
		schema+".audit_head WHERE tenant = 'acme')").Scan(&kept, &seq))
	same(t, []int{kept, seq}, []int{1, 0})
}

func TestARoleAboveRowLevelSecurityIsRefusedBesideAnotherTenant(t *testing.T) {
	schema := newSchema(t)
	state, err := postgres.Open(pgURL(), schema, postgres.Wait) // a superuser, but there is no one to keep apart
	must(t, err)
	must(t, state.Close())
	owner(t, "SET search_path TO "+schema+addTenant)
	_, err = postgres.Open(pgURL(), schema, postgres.Wait)
	unavailable(t, err, "bypasses row-level security")
}

// The check at startup is not enough: `state add-tenant` can run beside the server.
func TestATenantAddedWhileTheServerRunsIsKeptApart(t *testing.T) {
	schema := newSchema(t)
	above, held := opened(t, "postgres", schema), roleStore(t, schema)
	appended(t, above, "alone")
	owner(t, "SET search_path TO "+schema+addTenant)
	const said = "bypasses row-level security"
	_, err := above.Pending("chg_acme")
	unavailable(t, err, said)
	_, err = above.MarkUsed("chg_acme", 1)
	unavailable(t, err, said)
	_, err = above.AppendAudit(2, "s", "alice", "get_ticket", "h", "allowed", "d")
	unavailable(t, err, said)
	_, _, err = above.AuditSnapshot()
	unavailable(t, err, said)
	// A role that row-level security holds back goes on, and still sees only its own.
	same(t, found(t, held, "chg_acme") == nil, true)
	no(t)(held.MarkUsed("chg_acme", 1))
	appended(t, held, "after")
	same(t, len(intact(t, held)), 2)
}

func roleStore(t *testing.T, schema string) store {
	t.Helper()
	state, err := postgres.Open(newRole(t, schema), schema, postgres.Wait)
	must(t, err)
	t.Cleanup(func() { _ = state.Close() })
	return state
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
	_, err := postgres.Open(pgURL(), schema, postgres.Wait)
	unavailable(t, err, "is at version 0; this server needs 7. Run `ticket-mcp state migrate`")
	first, err := os.ReadFile("postgres/sql/001_initial.sql")
	must(t, err)
	t.Cleanup(func() { owner(t, "DROP SCHEMA IF EXISTS "+schema+" CASCADE") })
	owner(t, "CREATE SCHEMA "+schema, strings.ReplaceAll(string(first), "{schema}", schema),
		"INSERT INTO "+schema+`.pending (change_id, "user", ticket_number, ticket_sys_id, ticket_version, `+
			"fingerprint, created_at, expires_at) VALUES ('chg_old', 'alice', 'INC1', 's', '1', 'f', 1, 2)")
	_, err = postgres.Open(pgURL(), schema, postgres.Wait)
	unavailable(t, err, "version 1; this server needs 7")
	for range 2 { // migrating again changes nothing
		version, err := postgres.Migrate(pgURL(), schema, "")
		must(t, err)
		same(t, version, 7)
	}
	state := opened(t, "postgres", schema)
	old := found(t, state, "chg_old")
	same(t, []any{old.Outcome == nil, old.Risk, old.ApprovalsNeeded}, []any{true, "normal", 1})
	owner(t, "INSERT INTO "+schema+".schema_version (version) VALUES (8)")
	_, err = postgres.Open(pgURL(), schema, postgres.Wait)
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

const secret = "s3cret-pw"

// brief is a wait for the tests in which no database will come.
const brief = 300 * time.Millisecond

// listen serves TCP on this machine until the test ends or stop is called, and returns a
// connection URL for it that holds a secret. An address may be used again after stop.
func listen(t *testing.T, address string, serve func(net.Conn)) (url, at string, stop func()) {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	must(t, err)
	var lock sync.Mutex
	var open []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			lock.Lock()
			open = append(open, conn)
			lock.Unlock()
			go serve(conn)
		}
	}()
	stop = func() {
		_ = listener.Close()
		lock.Lock()
		defer lock.Unlock()
		for _, conn := range open {
			_ = conn.Close()
		}
	}
	t.Cleanup(stop)
	at = listener.Addr().String()
	real, err := pgx.ParseConfig(pgURL())
	must(t, err)
	return "postgresql://" + real.User + ":" + secret + "@" + at + "/" + real.Database + "?sslmode=disable", at, stop
}

// relay passes a connection on to the test database.
func relay(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	config, err := pgx.ParseConfig(pgURL())
	if err != nil {
		return
	}
	network, address := pgconn.NetworkAddress(config.Host, config.Port)
	database, err := net.Dial(network, address)
	if err != nil {
		return
	}
	defer func() { _ = database.Close() }()
	go func() { _, _ = io.Copy(database, conn) }()
	_, _ = io.Copy(conn, database)
}

func TestADatabaseThatComesBackIsWaitedFor(t *testing.T) {
	schema := newSchema(t)
	url, at, stop := listen(t, "127.0.0.1:0", relay)
	stop()
	type result struct {
		state *postgres.State
		err   error
	}
	// At startup, with nothing there yet.
	started := make(chan result, 1)
	go func() {
		state, err := postgres.Open(url, schema, postgres.Wait)
		started <- result{state, err}
	}()
	time.Sleep(brief)
	_, _, stop = listen(t, at, relay)
	first := <-started
	must(t, first.err)
	defer func() { _ = first.state.Close() }()
	appended(t, first.state, "before")

	// And in the middle of a run, as in a failover.
	stop()
	done := make(chan error, 1)
	go func() {
		var err error
		for range 2 { // the call that finds its connection cut fails, and says so
			if _, err = first.state.AppendAudit(2, "s", "alice", "get_ticket", "h", "allowed", "after"); err == nil {
				break
			}
		}
		done <- err
	}()
	time.Sleep(brief)
	listen(t, at, relay)
	must(t, <-done)
	same(t, len(intact(t, first.state)), 2)
}

// refuse answers every login as a database would that quotes the password.
func refuse(code string, asked *atomic.Int32) func(net.Conn) {
	return func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		server := pgproto3.NewBackend(conn, conn)
		if _, err := server.ReceiveStartupMessage(); err != nil {
			return
		}
		asked.Add(1)
		server.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: code, Message: "no: " + secret, Detail: secret})
		_ = server.Flush()
	}
}

func hides(t *testing.T, err error) {
	t.Helper()
	for ; err != nil; err = errors.Unwrap(err) {
		if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), secret) {
			t.Fatalf("the password shows in %#v", err)
		}
	}
}

func TestFailuresWhileConnectingHideThePassword(t *testing.T) {
	needsPostgres(t)
	silent := func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) }
	for _, c := range []struct {
		name, option, say string
		serve             func(*atomic.Int32) func(net.Conn)
		again             bool
	}{
		{"silence", "&connect_timeout=1", "timed out", func(*atomic.Int32) func(net.Conn) { return silent }, false},
		{"wrong password", "", "SQLSTATE 28P01", func(n *atomic.Int32) func(net.Conn) { return refuse("28P01", n) }, false},
		{"starting up", "", "SQLSTATE 57P03", func(n *atomic.Int32) func(net.Conn) { return refuse("57P03", n) }, true},
		{"a misspelt option", "&aplication_name=x", "SQLSTATE 42704: the connection URL has an option PostgreSQL does not know",
			func(n *atomic.Int32) func(net.Conn) { return refuse("42704", n) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var asked atomic.Int32
			url, _, _ := listen(t, "127.0.0.1:0", c.serve(&asked))
			_, err := postgres.Open(url+c.option, "public", 3*brief)
			unavailable(t, err, "cannot connect to PostgreSQL: "+c.say)
			hides(t, err)
			// The pool opens a connection of its own beside the call's, so up to two each time.
			if tries := asked.Load(); c.again != (tries > 2) {
				t.Errorf("asked %d times", tries)
			}
			_, err = postgres.Migrate(url+c.option, "public", "")
			unavailable(t, err, "migration failed: "+c.say)
			hides(t, err)
		})
	}
}

func TestFailuresOfARunningPoolHideThePassword(t *testing.T) {
	schema := newSchema(t)
	url, _, stop := listen(t, "127.0.0.1:0", relay)
	state, err := postgres.Open(url, schema, brief)
	must(t, err)
	defer func() { _ = state.Close() }()
	stop()
	for range 3 {
		_, err := state.Mode()
		if err == nil || !strings.HasPrefix(err.Error(), "PostgreSQL state failed: ") {
			t.Fatal(err)
		}
		hides(t, err)
		_, err = state.AppendAudit(1, "s", "alice", "get_ticket", "h", "allowed", "d")
		if err == nil || !strings.HasPrefix(err.Error(), "the audit entry was refused: ") {
			t.Fatal(err)
		}
		hides(t, err)
	}
}

func TestAnOptionOnlyLibpqHasIsNamedWithWhatToDo(t *testing.T) {
	const base = "postgresql://ticketmcp:" + secret + "@127.0.0.1:1/nothing?sslmode=require"
	for option, say := range map[string]string{
		"&keepalives=1&keepalives_idle=" + secret: "keepalives (remove it: connections are kept alive without it), keepalives_idle (remove",
		"&fallback_application_name=" + secret:    "fallback_application_name (use application_name)",
		"&sslcrl=" + secret:                       "sslcrl (this server has no equivalent",
	} {
		_, err := postgres.Open(base+option, "public", brief)
		unavailable(t, err, "cannot connect to PostgreSQL: the connection URL has options this server does not take: "+say)
		hides(t, err)
		_, err = postgres.Migrate(base+option, "public", "")
		unavailable(t, err, say)
		hides(t, err)
	}
}

func TestNoErrorShowsTheConnectionURL(t *testing.T) {
	for name, url := range map[string]string{
		"unreachable":  "postgresql://ticketmcp:" + secret + "@127.0.0.1:1/nothing?connect_timeout=1",
		"bad port":     "postgresql://ticketmcp:" + secret + "@127.0.0.1:port/nothing",
		"bad escape":   "postgresql://ticketmcp:" + secret + "%zz@127.0.0.1/nothing",
		"stray slash":  "postgresql://ticketmcp:a/" + secret + "@127.0.0.1:x/nothing",
		"not a url":    "password=" + secret + " host",
		"bad ssl mode": "postgresql://ticketmcp:" + secret + "@127.0.0.1/nothing?sslmode=maybe",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := postgres.Open(url, "public", brief)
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
		_, err := postgres.Open("postgresql://x@127.0.0.1:1/y", name, brief)
		unavailable(t, err, "schema name")
		_, err = postgres.Migrate("postgresql://x@127.0.0.1:1/y", name, "")
		unavailable(t, err, "schema name")
	}
}

// The database refuses the entry after the setting is set: both go.
func TestASwitchWhoseEntryTheDatabaseRefusesIsNotMade(t *testing.T) {
	state := opened(t, "postgres", newSchema(t))
	_, err := state.Switch("auto_approve", "on", switched(1, "da\xffna", "on"))
	var integrity postgres.AuditIntegrityError
	if !errors.As(err, &integrity) || !strings.Contains(err.Error(), "the switch was not made: SQLSTATE 22021") {
		t.Fatal(err)
	}
	_, set, err := state.Setting("auto_approve")
	must(t, err)
	same(t, set, false)
	same(t, len(intact(t, state)), 0)
}

// Nor is one that the database does not store, and it is not said to be the log's fault.
func TestASwitchThatTheDatabaseDoesNotStoreIsSaidToBeThat(t *testing.T) {
	schema := newSchema(t)
	state := opened(t, "postgres", schema)
	owner(t, "ALTER TABLE "+schema+".settings ADD CHECK (value <> 'on')")
	if _, err := state.Switch("auto_approve", "on", switched(1, "dana", "on")); err == nil || err.Error() != "the switch was not made: SQLSTATE 23514" {
		t.Error(err)
	}
	same(t, len(intact(t, state)), 0)
}
