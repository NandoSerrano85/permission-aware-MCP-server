// Package postgres keeps pending changes, search cursors, the mode switch and the audit log
// in PostgreSQL, in the schema of the Python server before it, whose databases it carries on.
//
// It is for more than one server process: they all share one store, so an approval made
// through any of them is seen by all, a change is committed at most once, and the audit
// log is one hash chain.
//
//   - A commit claims its change with one conditional UPDATE; of any number of concurrent
//     claims, exactly one changes a row.
//   - Every audit append locks the single head row (SELECT ... FOR UPDATE) for the length of
//     its transaction, so appends from every process are applied one at a time and each is
//     chained to the one before. The lock goes with the transaction, even if the process dies.
//   - Triggers in the schema refuse any change to an audit entry and any move of the head
//     other than one entry forward, whoever asks. The server's role has no UPDATE or DELETE
//     grant on the log either (sql/roles.sql).
//   - Every row belongs to a tenant, named in each transaction, and row-level security keeps
//     the others' rows from it. A store serves one tenant. A server for one is "default".
//
// The connection URL holds a credential. It comes from the environment only, and is never
// logged or put in an error: the driver's own errors can quote it, so none leaves here.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// Wait is how long a call waits for a connection: for one to be free, or for a database
// that is restarting or failing over to come back.
const Wait = 10 * time.Second

const (
	retryEvery = 250 * time.Millisecond
	// Connections is the most that the store of a server for one tenant holds at once.
	Connections = 10
	// Local to the transaction, so it cannot outlive it.
	setTenant = "SELECT set_config('ticketmcp.tenant', $1, true)"
	// Names the tenant, and says whether that is enough to keep it apart: row-level security
	// holds this role back, or there is only the default tenant. A role above it counts every
	// tenant's head.
	fence = "SELECT set_config('ticketmcp.tenant', $1, true) = $1 AND " +
		"(row_security_active('audit_head') OR ($2 AND (SELECT count(*) FROM audit_head) <= 1))"
	bypasses = UnavailableError("this database role bypasses row-level security, which is what keeps one " +
		"tenant's data from another; connect as a role without SUPERUSER or BYPASSRLS")
)

// UnavailableError means the database cannot be used: unreachable, not migrated, or newer.
type UnavailableError string

func (e UnavailableError) Error() string { return string(e) }

// AuditIntegrityError means the audit log's head is missing or was refused by the database.
type AuditIntegrityError string

func (e AuditIntegrityError) Error() string { return string(e) }

// describe is a database error without its text, which can hold the connection string, its
// password or a row's values.
func describe(err error) string {
	var said *pgconn.PgError
	var badURL *pgconn.ParseConfigError
	var unconnected *pgconn.ConnectError
	var options optionError
	switch {
	case errors.As(err, &options):
		return options.Error()
	case errors.As(err, &said) && said.Code == "42704" && errors.As(err, &unconnected):
		return "SQLSTATE 42704: the connection URL has an option PostgreSQL does not know"
	case errors.As(err, &said):
		return "SQLSTATE " + said.Code
	case errors.As(err, &badURL):
		return "the connection URL is not valid"
	case errors.Is(err, context.DeadlineExceeded) || pgconn.Timeout(err):
		return "timed out"
	case errors.As(err, &unconnected):
		return "no connection"
	}
	for inner := err; inner != nil; inner = errors.Unwrap(err) {
		err = inner
	}
	return fmt.Sprintf("%T", err)
}

// failed is any other failure of a statement, described.
func failed(err error) error {
	var integrity AuditIntegrityError
	var unavailable UnavailableError
	if err == nil || errors.As(err, &integrity) || errors.As(err, &unavailable) {
		return err
	}
	return errors.New("PostgreSQL state failed: " + describe(err))
}

var schemaName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func checkSchemaName(schema string) error {
	if !schemaName.MatchString(schema) {
		return UnavailableError("the schema name must be lower-case letters, digits and underscores")
	}
	return nil
}

// State is the state store. Every call takes a connection of its own from a pool.
type State struct {
	pool   *pgxpool.Pool
	tenant string
	wait   time.Duration
}

var _ ports.StateStore = (*State)(nil)

// Open opens the store of a server for one tenant: see OpenTenant.
func Open(url, schema string, wait time.Duration) (*State, error) {
	return OpenTenant(url, schema, domain.DefaultTenant, Connections, wait)
}

// OpenTenant connects, and refuses a schema this server does not know, a tenant that was
// never set up in it, or a role that row-level security does not hold back. connections is
// the most it holds at once, so that no busy tenant takes another's. wait is how long a
// call waits for one: Wait, but in a test.
func OpenTenant(url, schema, tenant string, connections int32, wait time.Duration) (*State, error) {
	if err := checkSchemaName(schema); err != nil {
		return nil, err
	}
	if err := domain.CheckTenantName(tenant); err != nil {
		return nil, UnavailableError(err.Error())
	}
	config, err := configure(url)
	if err != nil {
		return nil, UnavailableError("cannot connect to PostgreSQL: " + describe(err))
	}
	config.MinConns, config.MaxConns = 1, connections
	path := pgx.Identifier{schema}.Sanitize()
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET search_path TO "+path+"; SET statement_timeout = '15s'")
		return err
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		return nil, UnavailableError("cannot connect to PostgreSQL: " + describe(err))
	}
	state := &State{pool: pool, tenant: tenant, wait: wait}
	if err := state.check(schema); err != nil {
		pool.Close()
		return nil, err
	}
	return state, nil
}

// check refuses to start on a schema at another version, for a tenant it does not have, or
// where row-level security would not keep the other tenants' rows from this server.
func (s *State) check(schema string) error {
	conn, err := s.acquire()
	if err != nil {
		return UnavailableError("cannot connect to PostgreSQL: " + describe(err))
	}
	version, err := schemaVersion(conn)
	conn.Release()
	if err != nil {
		return UnavailableError("cannot read the schema: " + describe(err))
	}
	if version != SchemaVersion {
		return UnavailableError(fmt.Sprintf("schema '%s' is at version %d; this server needs %d. "+
			"Run `ticket-mcp state migrate` as the schema's owner", schema, version, SchemaVersion))
	}
	var heads int
	err = s.within(pgx.TxOptions{}, func(t tx) error { return t.row("SELECT count(*) FROM audit_head").Scan(&heads) })
	if err != nil && !errors.Is(err, bypasses) {
		return UnavailableError("cannot read the schema: " + describe(err))
	}
	if err == nil && heads == 0 && s.tenant != domain.DefaultTenant {
		return UnavailableError(fmt.Sprintf("tenant '%[1]s' is not set up in this database; run "+
			"`ticket-mcp state add-tenant %[1]s` as the schema's owner", s.tenant))
	}
	return err
}

// acquire takes a connection from the pool. While the database is away it tries again,
// until the wait is over: nothing has been sent yet, so there is nothing to repeat. A
// database that answers with a refusal, such as a wrong password, is not asked again.
func (s *State) acquire() (*pgxpool.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.wait)
	defer cancel()
	var last error
	for {
		conn, err := s.pool.Acquire(ctx)
		if err == nil {
			return conn, nil
		}
		if last == nil || ctx.Err() == nil {
			last = err // once the wait is over, the reason before it says more
		}
		if !passing(err) {
			return nil, last
		}
		select {
		case <-ctx.Done():
			return nil, last
		case <-time.After(retryEvery):
		}
	}
}

// passing says whether a failure to connect may be over soon.
func passing(err error) bool {
	var said *pgconn.PgError
	if !errors.As(err, &said) {
		return true
	}
	// Starting up, shutting down, or out of connections.
	return slices.Contains([]string{"57P03", "57P01", "57P02", "53300"}, said.Code)
}

func schemaVersion(conn *pgxpool.Conn) (int, error) {
	ctx := context.Background()
	var exists bool
	err := conn.QueryRow(ctx, "SELECT to_regclass(current_schema() || '.schema_version') IS NOT NULL").Scan(&exists)
	if err != nil || !exists {
		return 0, err
	}
	var version int
	err = conn.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM schema_version").Scan(&version)
	return version, err
}

// Close closes every connection, once the calls using them are done.
func (s *State) Close() error {
	s.pool.Close()
	return nil
}

// tx is one transaction. Its statements run to their end whatever became of the client: a
// commit must not be cut off from its audit entry. The server's statement timeout, set on
// every connection, is what bounds them.
type tx struct{ pgx.Tx }

func (t tx) exec(query string, args ...any) (changed int64, err error) {
	tag, err := t.Exec(context.Background(), query, args...)
	return tag.RowsAffected(), err
}

func (t tx) row(query string, args ...any) pgx.Row {
	return t.QueryRow(context.Background(), query, args...)
}

// within runs work in one transaction that sees this store's tenant's rows and no other's.
// Every read and write of a tenant's data goes through here. The fence is checked every
// time, not only at startup: a tenant may be added, or the role changed, meanwhile.
func (s *State) within(options pgx.TxOptions, work func(tx) error) error {
	conn, err := s.acquire()
	if err != nil {
		return err
	}
	defer conn.Release()
	return pgx.BeginTxFunc(context.Background(), conn, options, func(begun pgx.Tx) error {
		t := tx{begun}
		var apart bool
		if err := t.row(fence, s.tenant, s.tenant == domain.DefaultTenant).Scan(&apart); err != nil {
			return err
		}
		if !apart {
			return bypasses
		}
		return work(t)
	})
}

func (s *State) transaction(work func(tx) error) error {
	return failed(s.within(pgx.TxOptions{}, work))
}

// exec runs one statement and returns how many rows it changed.
func (s *State) exec(query string, args ...any) (changed int64, err error) {
	err = s.transaction(func(t tx) error {
		changed, err = t.exec(query, args...)
		return err
	})
	return changed, err
}

// one reads at most one row, and says whether there was one.
func (s *State) one(query string, args []any, into ...any) (found bool, err error) {
	err = s.transaction(func(t tx) error {
		err := t.row(query, args...).Scan(into...)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return found, err
}

// list reads every row of a query.
func list[T any](t tx, read pgx.RowToFunc[T], query string, args ...any) ([]T, error) {
	rows, err := t.Query(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, read)
}

func listed[T any](s *State, read pgx.RowToFunc[T], query string, args ...any) (all []T, err error) {
	err = s.transaction(func(t tx) error {
		all, err = list(t, read, query, args...)
		return err
	})
	return all, err
}

// --- mode and settings --------------------------------------------------------------

// Mode is the operating mode an operator set, or "normal".
func (s *State) Mode() (string, error) {
	value, found, err := s.Setting("mode")
	if err != nil || !found {
		return "normal", err
	}
	return value, nil
}

// Setting returns a setting and whether it is set.
func (s *State) Setting(key string) (value string, found bool, err error) {
	found, err = s.one("SELECT value FROM settings WHERE key = $1", []any{key}, &value)
	return value, found, err
}

// SetSetting sets a setting and returns the value it replaced, or "".
func (s *State) SetSetting(key, value string) (before string, err error) {
	err = s.transaction(func(t tx) error {
		before, err = set(t, key, value)
		return err
	})
	return before, err
}

func set(t tx, key, value string) (before string, err error) {
	err = t.row("SELECT value FROM settings WHERE key = $1 FOR UPDATE", key).Scan(&before)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	_, err = t.exec("INSERT INTO settings VALUES ($1, $2) "+
		"ON CONFLICT (tenant, key) DO UPDATE SET value = excluded.value", key, value)
	return before, err
}

// Switch sets a setting and logs it, in one transaction. The head is locked first, so that
// of two switches at once the second finds what the first one set.
func (s *State) Switch(key, value string, logged func(before string) domain.AuditEntry) (before string, err error) {
	err = s.logging("the switch was not made", func(t tx) error {
		head, err := s.lockHead(t)
		if err != nil {
			return err
		}
		if before, err = set(t, key, value); err != nil {
			return err
		}
		_, err = s.appendAudit(t, head, logged(before))
		return err
	})
	return before, err
}

// --- pending changes ----------------------------------------------------------------

// AddPending stores a previewed change.
func (s *State) AddPending(p domain.PendingChange) error {
	_, err := s.exec(`INSERT INTO pending (change_id, "user", ticket_number, ticket_sys_id, ticket_version, `+
		"work_note, state, fingerprint, created_at, expires_at, risk, approvals_needed) "+
		"VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
		p.ChangeID, p.User, p.TicketNumber, p.TicketSysID, p.TicketVersion, p.Change.WorkNote, p.Change.State,
		p.Fingerprint, p.CreatedAt, p.ExpiresAt, p.Risk, p.ApprovalsNeeded)
	return err
}

const selectPending = `SELECT change_id, "user", ticket_number, ticket_sys_id, ticket_version, work_note, state, ` +
	"fingerprint, created_at, expires_at, token_hash, token_expires_at, approved_by, used_at, outcome, " +
	"coalesce(nullif(risk, ''), 'normal'), coalesce(nullif(approvals_needed, 0), 1) FROM pending "

func readPending(row pgx.CollectableRow) (p domain.PendingChange, err error) {
	err = row.Scan(&p.ChangeID, &p.User, &p.TicketNumber, &p.TicketSysID, &p.TicketVersion,
		&p.Change.WorkNote, &p.Change.State, &p.Fingerprint, &p.CreatedAt, &p.ExpiresAt,
		&p.TokenHash, &p.TokenExpiresAt, &p.ApprovedBy, &p.UsedAt, &p.Outcome, &p.Risk, &p.ApprovalsNeeded)
	return p, err
}

// Pending returns the change with this id, or nil.
func (s *State) Pending(changeID string) (*domain.PendingChange, error) {
	found, err := listed(s, readPending, selectPending+"WHERE change_id = $1", changeID)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// OpenChanges are those neither committed nor expired, oldest first.
func (s *State) OpenChanges(now float64) ([]domain.PendingChange, error) {
	return listed(s, readPending, selectPending+"WHERE used_at IS NULL AND expires_at > $1 ORDER BY created_at", now)
}

// PurgePending deletes changes that expired before the given time, with their approvals.
func (s *State) PurgePending(expiredBefore float64) error {
	_, err := s.exec("DELETE FROM pending WHERE expires_at < $1", expiredBefore)
	return err
}

// Approve attaches an approval. False if the change is unknown, used or already approved,
// or is not stored with this fingerprint.
func (s *State) Approve(changeID, fingerprint, tokenHash string, tokenExpiresAt float64, approvedBy string) (bool, error) {
	changed, err := s.exec("UPDATE pending SET token_hash = $1, token_expires_at = $2, approved_by = $3 "+
		"WHERE change_id = $4 AND fingerprint = $5 AND used_at IS NULL AND token_hash IS NULL",
		tokenHash, tokenExpiresAt, approvedBy, changeID, fingerprint)
	return err == nil && changed == 1, err
}

// GiveBack undoes the Approve that left this hash, unless the change was used since.
func (s *State) GiveBack(changeID, tokenHash string) (bool, error) {
	changed, err := s.exec("UPDATE pending SET token_hash = NULL, token_expires_at = NULL, approved_by = NULL "+
		"WHERE change_id = $1 AND token_hash = $2 AND used_at IS NULL AND outcome IS NULL", changeID, tokenHash)
	return err == nil && changed == 1, err
}

// MarkUsed claims the change for one commit. Of concurrent claims, exactly one succeeds.
func (s *State) MarkUsed(changeID string, at float64) (bool, error) {
	changed, err := s.exec("UPDATE pending SET used_at = $1 WHERE change_id = $2 AND used_at IS NULL", at, changeID)
	return err == nil && changed == 1, err
}

// CloseWith claims the change and keeps its outcome, in one step.
func (s *State) CloseWith(changeID, outcome string, at float64) (bool, error) {
	changed, err := s.exec("UPDATE pending SET used_at = $1, outcome = $2 "+
		"WHERE change_id = $3 AND used_at IS NULL", at, outcome, changeID)
	return err == nil && changed == 1, err
}

// RecordOutcome keeps a claimed change's outcome, once.
func (s *State) RecordOutcome(changeID, outcome string) (bool, error) {
	changed, err := s.exec("UPDATE pending SET outcome = $1 "+
		"WHERE change_id = $2 AND used_at IS NOT NULL AND outcome IS NULL", outcome, changeID)
	return err == nil && changed == 1, err
}

const approversQuery = "SELECT approver FROM approvals WHERE change_id = $1 ORDER BY at, approver"

// AddApproval records one approval of the change stored with this fingerprint, and returns
// every approver so far.
func (s *State) AddApproval(changeID, fingerprint, approver string, at float64) (added bool, approvers []string, err error) {
	err = s.transaction(func(t tx) error {
		// One approval of a change at a time: two at once would each count only their own,
		// and a change that needs both would never be approved. The row is held until the
		// approval is in, so the change cannot become another one in between.
		asShown, err := t.exec("SELECT 1 FROM pending WHERE change_id = $1 AND fingerprint = $2 FOR UPDATE",
			changeID, fingerprint)
		if err != nil {
			return err
		}
		if asShown == 1 {
			changed, err := t.exec("INSERT INTO approvals VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", changeID, approver, at)
			if err != nil {
				return err
			}
			added = changed == 1
		}
		approvers, err = list(t, pgx.RowTo[string], approversQuery, changeID)
		return err
	})
	if err != nil {
		return false, nil, err
	}
	return added, approvers, nil
}

// Approvals lists who has approved the change, oldest first.
func (s *State) Approvals(changeID string) ([]string, error) {
	return listed(s, pgx.RowTo[string], approversQuery, changeID)
}

// --- reviews ------------------------------------------------------------------------

// NoteShown records the first time an operator was shown a change.
func (s *State) NoteShown(changeID, operator, channel, risk string, words int, at float64) error {
	_, err := s.exec("INSERT INTO reviews VALUES ($1, $2, $3, $4, $5, $6, $6, NULL) ON CONFLICT DO NOTHING",
		changeID, operator, channel, risk, words, at)
	return err
}

// NoteDecided records an operator's approval, never moving an earlier one.
func (s *State) NoteDecided(changeID, operator, channel, risk string, words int, at float64) error {
	_, err := s.exec("INSERT INTO reviews VALUES ($1, $2, $3, $4, $5, $6, NULL, $6) "+
		"ON CONFLICT (tenant, change_id, operator) DO UPDATE SET decided_at = excluded.decided_at, "+
		"channel = excluded.channel WHERE reviews.decided_at IS NULL",
		changeID, operator, channel, risk, words, at)
	return err
}

// Reviews are those begun at or after since, oldest first.
func (s *State) Reviews(since float64, operator string) ([]domain.Review, error) {
	return listed(s, pgx.RowToStructByPos[domain.Review],
		"SELECT change_id, operator, channel, risk, words, seen_at, shown_at, decided_at FROM reviews "+
			"WHERE seen_at >= $1 AND ($2::text = '' OR operator = $2) ORDER BY seen_at, change_id, operator",
		since, operator)
}

// PurgeReviews deletes reviews begun before the given time.
func (s *State) PurgeReviews(before float64) error {
	_, err := s.exec("DELETE FROM reviews WHERE seen_at < $1", before)
	return err
}

// --- search cursors -----------------------------------------------------------------

// AddCursor stores a search cursor.
func (s *State) AddCursor(c domain.SearchCursor) error {
	_, err := s.exec("INSERT INTO cursors VALUES ($1, $2, $3, $4, $5, $6)",
		c.Key, c.User, c.Binding, c.Position, c.CreatedAt, c.ExpiresAt)
	return err
}

// Cursor returns the cursor stored under key, or nil.
func (s *State) Cursor(key string) (*domain.SearchCursor, error) {
	var c domain.SearchCursor
	found, err := s.one(`SELECT key, "user", binding, position, created_at, expires_at FROM cursors WHERE key = $1`,
		[]any{key}, &c.Key, &c.User, &c.Binding, &c.Position, &c.CreatedAt, &c.ExpiresAt)
	if err != nil || !found {
		return nil, err
	}
	return &c, nil
}

// PurgeCursors deletes cursors that expired before the given time.
func (s *State) PurgeCursors(expiredBefore float64) error {
	_, err := s.exec("DELETE FROM cursors WHERE expires_at < $1", expiredBefore)
	return err
}

// --- rate limits --------------------------------------------------------------------

// CountCalls counts one call. Each upsert is atomic: concurrent calls never lose a count.
func (s *State) CountCalls(keys []ports.RateKey, windowStart, forgetBefore float64) (counts []int, err error) {
	err = s.transaction(func(t tx) error {
		fresh := false
		for _, key := range keys {
			var calls int
			if err := t.row("INSERT INTO rate_windows VALUES ($1, $2, 1) "+
				"ON CONFLICT (tenant, key, window_start) DO UPDATE SET calls = rate_windows.calls + 1 "+
				"RETURNING calls", key.Key, windowStart).Scan(&calls); err != nil {
				return err
			}
			counts = append(counts, calls)
			fresh = fresh || calls == 1
			if calls > key.Limit {
				break
			}
		}
		if fresh {
			_, err := t.exec("DELETE FROM rate_windows WHERE window_start < $1", forgetBefore)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

// CallCounts is what has been counted under each key in one window.
func (s *State) CallCounts(windowStart float64) (map[string]int, error) {
	type counted struct {
		Key   string
		Calls int
	}
	rows, err := listed(s, pgx.RowToStructByPos[counted],
		"SELECT key, calls FROM rate_windows WHERE window_start = $1", windowStart)
	counts := make(map[string]int, len(rows))
	for _, row := range rows {
		counts[row.Key] = row.Calls
	}
	return counts, err
}

// Hold keeps key held until the later of until and any time it is already held to.
func (s *State) Hold(key string, until float64) error {
	_, err := s.exec("INSERT INTO holds VALUES ($1, $2) ON CONFLICT (tenant, key) DO UPDATE "+
		"SET until = greatest(holds.until, excluded.until)", key, until)
	return err
}

// HeldUntil says when the hold on key ends, if it was ever held.
func (s *State) HeldUntil(key string) (until float64, held bool, err error) {
	held, err = s.one("SELECT until FROM holds WHERE key = $1", []any{key}, &until)
	return until, held, err
}

// --- audit log ----------------------------------------------------------------------

const (
	headQuery   = "SELECT seq, entry_hash FROM audit_head WHERE tenant = $1"
	selectAudit = `SELECT seq, at, session, "user", tool, args_hash, outcome, detail, prev_hash, entry_hash FROM audit `
)

// AppendAudit appends one entry, chained to the head, with the head row locked meanwhile.
func (s *State) AppendAudit(at float64, session, user, tool, argsHash, outcome, detail string) (entry domain.AuditEntry, err error) {
	err = s.logging("the audit entry was refused", func(t tx) error {
		head, err := s.lockHead(t)
		if err != nil {
			return err
		}
		entry, err = s.appendAudit(t, head, domain.AuditEntry{At: at, Session: session, User: user, Tool: tool,
			ArgsHash: argsHash, Outcome: outcome, Detail: detail})
		return err
	})
	if err != nil {
		return domain.AuditEntry{}, err
	}
	return entry, nil
}

// logging is a transaction that appends to the audit log. refused is what it means if the
// database does not take it.
func (s *State) logging(refused string, work func(tx) error) error {
	err := s.within(pgx.TxOptions{}, work)
	var integrity AuditIntegrityError
	if err == nil || errors.As(err, &integrity) || errors.Is(err, bypasses) {
		return err
	}
	return AuditIntegrityError(refused + ": " + describe(err))
}

func (s *State) lockHead(t tx) (head domain.AuditHead, err error) {
	err = t.row(headQuery+" FOR UPDATE", s.tenant).Scan(&head.Seq, &head.EntryHash)
	if errors.Is(err, pgx.ErrNoRows) {
		err = AuditIntegrityError("the audit log's head is missing")
	}
	return head, err
}

// appendAudit chains an entry to the head, which is locked, and stores both.
func (s *State) appendAudit(t tx, head domain.AuditHead, e domain.AuditEntry) (domain.AuditEntry, error) {
	e.Seq, e.PrevHash = head.Seq+1, head.EntryHash
	e.EntryHash = domain.ChainHash(e.PrevHash, e.Seq, e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail)
	if _, err := t.exec("INSERT INTO audit VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
		e.Seq, e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail, e.PrevHash, e.EntryHash); err != nil {
		return e, err
	}
	_, err := t.exec("UPDATE audit_head SET seq = $1, entry_hash = $2 WHERE tenant = $3", e.Seq, e.EntryHash, s.tenant)
	return e, err
}

// AuditEntries returns every entry, or one session's.
func (s *State) AuditEntries(session string) ([]domain.AuditEntry, error) {
	return listed(s, pgx.RowToStructByPos[domain.AuditEntry],
		selectAudit+"WHERE ($1::text = '' OR session = $1) ORDER BY seq", session)
}

// AuditSnapshot reads every entry and the recorded head at one instant.
func (s *State) AuditSnapshot() (all []domain.AuditEntry, head *domain.AuditHead, err error) {
	snapshot := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err = failed(s.within(snapshot, func(t tx) error {
		if all, err = list(t, pgx.RowToStructByPos[domain.AuditEntry], selectAudit+"ORDER BY seq"); err != nil {
			return err
		}
		var newest domain.AuditHead
		switch err := t.row(headQuery, s.tenant).Scan(&newest.Seq, &newest.EntryHash); {
		case err == nil:
			head = &newest
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		return nil
	}))
	if err != nil {
		return nil, nil, err
	}
	return all, head, nil
}

// AuditCounts counts audit entries by stretch of time, tool and outcome.
func (s *State) AuditCounts(since float64, bucketSeconds int) ([]ports.OutcomeCount, error) {
	return listed(s, pgx.RowToStructByPos[ports.OutcomeCount],
		"SELECT $1::float8 + floor((at - $1::float8) / $2::float8) * $2::float8 AS bucket, tool, outcome, count(*) "+
			"FROM audit WHERE at >= $1 GROUP BY bucket, tool, outcome ORDER BY bucket, tool, outcome",
		since, float64(bucketSeconds))
}
