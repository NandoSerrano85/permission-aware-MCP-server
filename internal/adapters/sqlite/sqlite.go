// Package sqlite keeps pending changes and the audit log in one SQLite file, the same
// file and schema the Python server uses, so that either can read what the other wrote.
//
// SQLite is used because two processes write here: the server and the operator's approve
// command. Its transactions make "append the next audit entry" and "use this approval
// exactly once" atomic across both.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	driver "modernc.org/sqlite" // SQLite in Go, so the binary needs no C library

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const schema = `
CREATE TABLE IF NOT EXISTS pending (
    change_id TEXT PRIMARY KEY, user TEXT NOT NULL, ticket_number TEXT NOT NULL,
    ticket_sys_id TEXT NOT NULL, ticket_version TEXT NOT NULL, work_note TEXT, state TEXT,
    fingerprint TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
    token_hash TEXT, token_expires_at REAL, approved_by TEXT, used_at REAL, outcome TEXT,
    risk TEXT, approvals_needed INTEGER
);
CREATE TABLE IF NOT EXISTS approvals (
    change_id TEXT NOT NULL, approver TEXT NOT NULL, at REAL NOT NULL,
    PRIMARY KEY (change_id, approver)
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY, at REAL NOT NULL, session TEXT NOT NULL, user TEXT NOT NULL,
    tool TEXT NOT NULL, args_hash TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_head (
    id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cursors (
    key TEXT PRIMARY KEY, user TEXT NOT NULL, binding TEXT NOT NULL,
    position INTEGER NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_windows (
    key TEXT NOT NULL, window_start REAL NOT NULL, calls INTEGER NOT NULL,
    PRIMARY KEY (key, window_start)
);
CREATE INDEX IF NOT EXISTS rate_windows_start ON rate_windows (window_start);
CREATE TABLE IF NOT EXISTS holds (key TEXT PRIMARY KEY, until REAL NOT NULL);
CREATE INDEX IF NOT EXISTS audit_at ON audit (at);
CREATE TABLE IF NOT EXISTS reviews (
    change_id TEXT NOT NULL, operator TEXT NOT NULL, channel TEXT NOT NULL,
    risk TEXT NOT NULL, words INTEGER NOT NULL, seen_at REAL NOT NULL,
    shown_at REAL, decided_at REAL,
    PRIMARY KEY (change_id, operator)
);
CREATE INDEX IF NOT EXISTS reviews_seen_at ON reviews (seen_at);
`

// version 0: no recorded head. 1: the head. 2: a commit's outcome. 3: a change's risk and
// how many approvals it needs.
const version = 3

const pendingColumns = "change_id, user, ticket_number, ticket_sys_id, ticket_version, work_note, state, " +
	"fingerprint, created_at, expires_at, token_hash, token_expires_at, approved_by, " +
	"used_at, outcome, risk, approvals_needed"

// How long to wait for another process, as in the URI below, and SQLite's code for that.
const (
	busyTimeout = 10 * time.Second
	sqliteBusy  = 5
)

var errNoHead = errors.New("the audit log's head is missing")

// State is the state store. Every statement binds its values; none is built from input.
type State struct {
	db *sql.DB
	// There is one connection, and database/sql gives it to a waiting caller picked at
	// random, so that one call could lose out to every later one. A mutex takes them in turn.
	turn sync.Mutex
	// clean says that no deleted text is left in the file or its log, as far as this process
	// knows. What an earlier one left behind it does not know, so it begins without.
	clean bool
}

var _ ports.StateStore = (*State)(nil)

// absolute makes a path absolute without tidying it: "link/../x" must mean what it means to
// the system, and to the Python server, or the two would keep their state in different files.
func absolute(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	if runtime.GOOS == "windows" {
		// Where a path can also begin at the top of a drive that it does not name, or in a
		// folder of one that it does. Only the system knows what it means.
		return filepath.Abs(path)
	}
	directory, err := os.Getwd()
	return directory + string(filepath.Separator) + path, err
}

// address is an absolute path as a URI, so that no character in it is read as an option. A
// path on Windows begins with its drive, which would be read as the name of a machine if no
// slash came before it.
func address(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return (&url.URL{Scheme: "file", Path: path}).String()
}

// Seen is what a look at a file found.
type Seen struct {
	Empty bool   // a database with nothing in it, or a file of no bytes
	State bool   // a state store, if only the first of its tables: a server makes them one by one
	Value string // of the setting asked for, or ""
}

// Peek looks at a file that is there and changes nothing in it, where Open would upgrade it.
// It leaves no file beside it either: SQLite is told that nobody writes to it, unless a log
// beside it says that somebody did. A server that starts at this very moment may be missed,
// so what is decided by it must be checked again by what is done next, as Create does.
func Peek(path, key string) (seen Seen, err error) {
	if path, err = absolute(path); err != nil {
		return seen, err
	}
	alone := "&immutable=1"
	beside := path
	if target, err := filepath.EvalSymlinks(path); err == nil {
		beside = target
	}
	for _, log := range []string{"-wal", "-journal"} {
		if _, err := os.Lstat(beside + log); !errors.Is(err, fs.ErrNotExist) {
			alone = ""
		}
	}
	uri := address(filepath.ToSlash(path)) + "?mode=ro&_pragma=busy_timeout(10000)" + alone
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return seen, err
	}
	defer func() { _ = db.Close() }()
	var has int
	err = db.QueryRow("SELECT count(*) = 0 AND (SELECT user_version FROM pragma_user_version) = 0, "+
		"count(*) FILTER (WHERE name = 'pending') > 0, count(*) FILTER (WHERE name = 'settings') FROM sqlite_master").
		Scan(&seen.Empty, &seen.State, &has)
	if err != nil || !seen.State || has == 0 {
		return seen, err
	}
	err = db.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&seen.Value)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return seen, err
}

// Failed says whether an error is SQLite's own: of the file, or of what is in it.
func Failed(err error) bool {
	var failed *driver.Error
	return errors.As(err, &failed) || err != nil && strings.HasPrefix(err.Error(), "sql: ")
}

var errorCode = regexp.MustCompile(` \(\d+\)$`)

// Reason is the text of an error, without the number that SQLite's own end with.
func Reason(err error) string {
	if !Failed(err) {
		return err.Error()
	}
	return errorCode.ReplaceAllString(err.Error(), "")
}

// ErrInUse is why Create made nothing.
var ErrInUse = errors.New("there is something in the file already")

// Create makes a state file with a setting that it has from the start. A server that opens
// the file at the same moment either made the first table before, and this is refused with
// ErrInUse, or finds the setting: it looks only after it has made or found the tables.
func Create(path, key, value string) (*State, error) {
	return open(path, func(s *State) error {
		return s.transaction(func(c conn) error {
			var things, found int
			err := c.row("SELECT (SELECT count(*) FROM sqlite_master), (SELECT user_version FROM pragma_user_version)").
				Scan(&things, &found)
			if err != nil {
				return err
			}
			if things > 0 || found > 0 {
				return ErrInUse
			}
			if _, err := c.exec(schema); err != nil {
				return err
			}
			if err := s.upgrade(c); err != nil {
				return err
			}
			_, err = set(c, key, value)
			return err
		})
	})
}

// Open opens the state file, creating or upgrading it.
func Open(path string) (*State, error) { return open(path, (*State).prepare) }

func open(path string, prepare func(*State) error) (*State, error) {
	path, err := absolute(path)
	if err != nil {
		return nil, err
	}
	parent, _ := filepath.Split(path)
	// The file holds work notes awaiting approval and the audit log. A new one is created
	// readable by its owner only. An existing one keeps its permissions.
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	// O_EXCL, so that an existing file is never opened here. Closing any descriptor of a
	// file drops every lock the process holds on it, which would include the locks of
	// SQLite's own connections: another process would then take itself for the only user,
	// and could discard what had just been written, audit entries included.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	switch {
	case err == nil:
		if err := file.Close(); err != nil {
			return nil, err
		}
	case !errors.Is(err, fs.ErrExist):
		return nil, err
	}
	// Write-ahead logging with synchronous=FULL keeps every commit durable and lets readers
	// not wait. secure_delete overwrites what is deleted, which can be the text of a note.
	uri := address(filepath.ToSlash(path)) +
		"?_pragma=busy_timeout(10000)&_pragma=synchronous(FULL)&_pragma=secure_delete(ON)"
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, err
	}
	// One connection: SQLite takes one writer at a time, and one connection cannot hold
	// two transactions, so calls within this process take turns.
	db.SetMaxOpenConns(1)
	state := &State{db: db}
	err = state.useWAL()
	if err == nil {
		err = prepare(state)
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return state, nil
}

// useWAL turns on write-ahead logging, which the file then keeps. On a new file SQLite
// reads and then writes to do that, and it does not wait to turn a read into a write: when
// two processes start on a new file at once, one is told "database is locked" straight
// away, whatever the busy timeout. So the wait is done here.
func (s *State) useWAL() error {
	for deadline := time.Now().Add(busyTimeout); ; time.Sleep(10 * time.Millisecond) {
		_, err := s.db.Exec("PRAGMA journal_mode = WAL")
		var failed *driver.Error
		if !errors.As(err, &failed) || failed.Code()&0xff != sqliteBusy || time.Now().After(deadline) {
			return err
		}
	}
}

func (s *State) prepare() error {
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	var found int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&found); err != nil {
		return err
	}
	if found >= version {
		return nil
	}
	return s.transaction(s.upgrade)
}

// upgrade brings a new or older file to the current version, once.
func (s *State) upgrade(c conn) error {
	var found int
	if err := c.row("PRAGMA user_version").Scan(&found); err != nil { // another process may be first
		return err
	}
	if found < 1 {
		// The head is recorded once per file: after that, a missing head is a sign of
		// tampering and is never quietly recreated.
		last := domain.AuditHead{Seq: 0, EntryHash: domain.Genesis}
		err := c.row("SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1").Scan(&last.Seq, &last.EntryHash)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := c.exec("INSERT INTO audit_head VALUES (1, ?, ?)", last.Seq, last.EntryHash); err != nil {
			return err
		}
	}
	for _, step := range []struct {
		below    int
		column   string
		addition []string
	}{
		{2, "outcome", []string{"ALTER TABLE pending ADD COLUMN outcome TEXT"}},
		{3, "risk", []string{
			"ALTER TABLE pending ADD COLUMN risk TEXT",
			"ALTER TABLE pending ADD COLUMN approvals_needed INTEGER",
		}},
	} {
		if found >= step.below {
			continue
		}
		var has int
		if err := c.row("SELECT count(*) FROM pragma_table_info('pending') WHERE name = ?", step.column).Scan(&has); err != nil {
			return err
		}
		if has > 0 {
			continue
		}
		for _, statement := range step.addition {
			if _, err := c.exec(statement); err != nil {
				return err
			}
		}
	}
	_, err := c.exec(fmt.Sprintf("PRAGMA user_version = %d", version))
	return err
}

// Close closes the file.
func (s *State) Close() error { return s.db.Close() }

// conn is the connection a transaction holds.
type conn struct{ c *sql.Conn }

func (c conn) exec(query string, args ...any) (sql.Result, error) {
	return c.c.ExecContext(context.Background(), query, args...)
}

func (c conn) row(query string, args ...any) *sql.Row {
	return c.c.QueryRowContext(context.Background(), query, args...)
}

func (c conn) query(query string, args ...any) (*sql.Rows, error) {
	return c.c.QueryContext(context.Background(), query, args...)
}

// transaction runs work in a write transaction, taken at the start (BEGIN IMMEDIATE), so
// that what is read in it cannot change before it is written.
func (s *State) transaction(work func(conn) error) (err error) {
	held, err := s.db.Conn(context.Background())
	if err != nil {
		return err
	}
	defer func() { _ = held.Close() }() // returns it to the pool
	c := conn{held}
	if _, err := c.exec("BEGIN IMMEDIATE"); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_, _ = c.exec("ROLLBACK")
		}
	}()
	if err := work(c); err != nil {
		return err
	}
	if _, err := c.exec("COMMIT"); err != nil {
		return err
	}
	done = true
	return nil
}

func changedOne(result sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// Mode is the operating mode an operator set, or "normal".
func (s *State) Mode() (string, error) {
	value, found, err := s.Setting("mode")
	if err != nil || !found {
		return "normal", err
	}
	return value, nil
}

// AddPending stores a previewed change.
func (s *State) AddPending(p domain.PendingChange) error {
	s.turn.Lock()
	defer s.turn.Unlock()
	_, err := s.db.Exec(
		"INSERT INTO pending (change_id, user, ticket_number, ticket_sys_id, ticket_version, work_note, "+
			"state, fingerprint, created_at, expires_at, risk, approvals_needed) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		p.ChangeID, p.User, p.TicketNumber, p.TicketSysID, p.TicketVersion, p.Change.WorkNote, p.Change.State,
		p.Fingerprint, p.CreatedAt, p.ExpiresAt, p.Risk, p.ApprovalsNeeded)
	return err
}

// readPending reads one row of pendingColumns.
func readPending(scan func(...any) error) (p domain.PendingChange, err error) {
	var risk sql.NullString
	var needed sql.NullInt64
	err = scan(&p.ChangeID, &p.User, &p.TicketNumber, &p.TicketSysID, &p.TicketVersion,
		&p.Change.WorkNote, &p.Change.State, &p.Fingerprint, &p.CreatedAt, &p.ExpiresAt,
		&p.TokenHash, &p.TokenExpiresAt, &p.ApprovedBy, &p.UsedAt, &p.Outcome, &risk, &needed)
	p.Risk, p.ApprovalsNeeded = domain.Normal, 1
	if risk.String != "" {
		p.Risk = risk.String
	}
	if needed.Int64 != 0 {
		p.ApprovalsNeeded = int(needed.Int64)
	}
	return p, err
}

// Pending returns the change with this id, or nil.
func (s *State) Pending(changeID string) (*domain.PendingChange, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	p, err := readPending(s.db.QueryRow("SELECT "+pendingColumns+" FROM pending WHERE change_id = ?", changeID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// PurgePending deletes changes that expired before the given time, with their approvals, and
// sees to it that their text leaves the file.
func (s *State) PurgePending(expiredBefore float64) error {
	s.turn.Lock()
	defer s.turn.Unlock()
	err := s.transaction(func(c conn) error {
		if _, err := c.exec("DELETE FROM approvals WHERE change_id IN "+
			"(SELECT change_id FROM pending WHERE expires_at < ?)", expiredBefore); err != nil {
			return err
		}
		gone, err := c.exec("DELETE FROM pending WHERE expires_at < ?", expiredBefore)
		if err != nil {
			return err
		}
		if rows, err := gone.RowsAffected(); err != nil || rows > 0 {
			s.clean = false
		}
		return nil
	})
	if err != nil || s.clean {
		return err
	}
	s.clean, err = s.checkpoint()
	return err
}

// checkpoint writes what the log beside the file holds to the file, and empties the log.
// Until then a page with a deleted note in it is still in the file as it was, and the note
// still in the log. It hardly waits for a process that is reading, and then says that it is
// not done: the caller's own call does not depend on it.
func (s *State) checkpoint() (done bool, err error) {
	held, err := s.db.Conn(context.Background())
	if err != nil {
		return false, err
	}
	defer func() { _ = held.Close() }()
	c := conn{held}
	if _, err := c.exec("PRAGMA busy_timeout = 100"); err != nil {
		return false, err
	}
	var busy, pages, written int
	err = c.row("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &pages, &written)
	var failed *driver.Error
	if errors.As(err, &failed) && failed.Code()&0xff == sqliteBusy {
		busy, err = 1, nil
	}
	_, restored := c.exec(fmt.Sprintf("PRAGMA busy_timeout = %d", busyTimeout.Milliseconds()))
	return busy == 0 && err == nil, errors.Join(err, restored)
}

// AddApproval records one approval of the change stored with this fingerprint, and returns
// every approver so far.
func (s *State) AddApproval(changeID, fingerprint, approver string, at float64) (added bool, approvers []string, err error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	err = s.transaction(func(c conn) error {
		if added, err = changedOne(c.exec(
			"INSERT INTO approvals SELECT ?, ?, ? WHERE EXISTS "+
				"(SELECT 1 FROM pending WHERE change_id = ? AND fingerprint = ?) ON CONFLICT DO NOTHING",
			changeID, approver, at, changeID, fingerprint)); err != nil {
			return err
		}
		approvers, err = names(c.query(approversQuery, changeID))
		return err
	})
	return added, approvers, err
}

const approversQuery = "SELECT approver FROM approvals WHERE change_id = ? ORDER BY at, approver"

func names(rows *sql.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// Approvals lists who has approved the change, oldest first.
func (s *State) Approvals(changeID string) ([]string, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	return names(s.db.Query(approversQuery, changeID))
}

// NoteShown records the first time an operator was shown a change.
func (s *State) NoteShown(changeID, operator, channel, risk string, words int, at float64) error {
	s.turn.Lock()
	defer s.turn.Unlock()
	_, err := s.db.Exec("INSERT INTO reviews VALUES (?, ?, ?, ?, ?, ?, ?, NULL) ON CONFLICT DO NOTHING",
		changeID, operator, channel, risk, words, at, at)
	return err
}

// NoteDecided records an operator's approval, never moving an earlier one.
func (s *State) NoteDecided(changeID, operator, channel, risk string, words int, at float64) error {
	s.turn.Lock()
	defer s.turn.Unlock()
	_, err := s.db.Exec("INSERT INTO reviews VALUES (?, ?, ?, ?, ?, ?, NULL, ?) "+
		"ON CONFLICT (change_id, operator) DO UPDATE SET decided_at = excluded.decided_at, "+
		"channel = excluded.channel WHERE reviews.decided_at IS NULL",
		changeID, operator, channel, risk, words, at, at)
	return err
}

// Reviews are those begun at or after since, oldest first.
func (s *State) Reviews(since float64, operator string) ([]domain.Review, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	rows, err := s.db.Query(
		"SELECT change_id, operator, channel, risk, words, seen_at, shown_at, decided_at "+
			"FROM reviews WHERE seen_at >= ? AND (? = '' OR operator = ?) "+
			"ORDER BY seen_at, change_id, operator", since, operator, operator)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []domain.Review
	for rows.Next() {
		var r domain.Review
		if err := rows.Scan(&r.ChangeID, &r.Operator, &r.Channel, &r.Risk, &r.Words,
			&r.SeenAt, &r.ShownAt, &r.DecidedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PurgeReviews deletes reviews begun before the given time.
func (s *State) PurgeReviews(before float64) error {
	s.turn.Lock()
	defer s.turn.Unlock()
	_, err := s.db.Exec("DELETE FROM reviews WHERE seen_at < ?", before)
	return err
}

// Setting returns a setting and whether it is set.
func (s *State) Setting(key string) (string, bool, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	var value string
	err := s.db.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return value, err == nil, err
}

func set(c conn, key, value string) (before string, err error) {
	err = c.row("SELECT value FROM settings WHERE key = ?", key).Scan(&before)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	_, err = c.exec("INSERT INTO settings VALUES (?, ?) "+
		"ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	return before, err
}

// SetSetting sets a setting and returns the value it replaced, or "".
func (s *State) SetSetting(key, value string) (before string, err error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	err = s.transaction(func(c conn) error {
		before, err = set(c, key, value)
		return err
	})
	return before, err
}

// Switch sets a setting and logs it, in one transaction.
func (s *State) Switch(key, value string, logged func(before string) domain.AuditEntry) (before string, err error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	err = s.transaction(func(c conn) error {
		if before, err = set(c, key, value); err != nil {
			return err
		}
		_, err = appendAudit(c, logged(before))
		return err
	})
	return before, err
}

// AddCursor stores a search cursor.
func (s *State) AddCursor(c domain.SearchCursor) error {
	s.turn.Lock()
	defer s.turn.Unlock()
	_, err := s.db.Exec("INSERT INTO cursors VALUES (?, ?, ?, ?, ?, ?)",
		c.Key, c.User, c.Binding, c.Position, c.CreatedAt, c.ExpiresAt)
	return err
}

// Cursor returns the cursor stored under key, or nil.
func (s *State) Cursor(key string) (*domain.SearchCursor, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	var c domain.SearchCursor
	err := s.db.QueryRow("SELECT key, user, binding, position, created_at, expires_at FROM cursors WHERE key = ?", key).
		Scan(&c.Key, &c.User, &c.Binding, &c.Position, &c.CreatedAt, &c.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// PurgeCursors deletes cursors that expired before the given time.
func (s *State) PurgeCursors(expiredBefore float64) error {
	s.turn.Lock()
	defer s.turn.Unlock()
	_, err := s.db.Exec("DELETE FROM cursors WHERE expires_at < ?", expiredBefore)
	return err
}

// Approve attaches an approval. False if the change is unknown, used or already approved,
// or is not stored with this fingerprint.
func (s *State) Approve(changeID, fingerprint, tokenHash string, tokenExpiresAt float64, approvedBy string) (bool, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	return changedOne(s.db.Exec(
		"UPDATE pending SET token_hash = ?, token_expires_at = ?, approved_by = ? "+
			"WHERE change_id = ? AND fingerprint = ? AND used_at IS NULL AND token_hash IS NULL",
		tokenHash, tokenExpiresAt, approvedBy, changeID, fingerprint))
}

// GiveBack undoes the Approve that left this hash, unless the change was used since.
func (s *State) GiveBack(changeID, tokenHash string) (bool, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	return changedOne(s.db.Exec(
		"UPDATE pending SET token_hash = NULL, token_expires_at = NULL, approved_by = NULL "+
			"WHERE change_id = ? AND token_hash = ? AND used_at IS NULL AND outcome IS NULL", changeID, tokenHash))
}

// MarkUsed claims the change for one commit. The WHERE clause makes this single-use.
func (s *State) MarkUsed(changeID string, at float64) (bool, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	return changedOne(s.db.Exec(
		"UPDATE pending SET used_at = ? WHERE change_id = ? AND used_at IS NULL", at, changeID))
}

// CloseWith claims the change and keeps its outcome, in one step.
func (s *State) CloseWith(changeID, outcome string, at float64) (bool, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	return changedOne(s.db.Exec(
		"UPDATE pending SET used_at = ?, outcome = ? WHERE change_id = ? AND used_at IS NULL", at, outcome, changeID))
}

// RecordOutcome keeps a claimed change's outcome, once.
func (s *State) RecordOutcome(changeID, outcome string) (bool, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	return changedOne(s.db.Exec(
		"UPDATE pending SET outcome = ? WHERE change_id = ? AND used_at IS NOT NULL AND outcome IS NULL",
		outcome, changeID))
}

// CountCalls counts one call. The write lock makes the counts exact across processes, and
// one transaction for every key keeps it to one commit per call.
func (s *State) CountCalls(keys []ports.RateKey, windowStart, forgetBefore float64) (counts []int, err error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	err = s.transaction(func(c conn) error {
		fresh := false
		for _, key := range keys {
			if _, err := c.exec("INSERT INTO rate_windows VALUES (?, ?, 1) "+
				"ON CONFLICT (key, window_start) DO UPDATE SET calls = calls + 1", key.Key, windowStart); err != nil {
				return err
			}
			var calls int
			if err := c.row("SELECT calls FROM rate_windows WHERE key = ? AND window_start = ?",
				key.Key, windowStart).Scan(&calls); err != nil {
				return err
			}
			counts = append(counts, calls)
			fresh = fresh || calls == 1
			if calls > key.Limit {
				break
			}
		}
		if fresh {
			_, err := c.exec("DELETE FROM rate_windows WHERE window_start < ?", forgetBefore)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

// Hold keeps key held until the later of until and any time it is already held to.
func (s *State) Hold(key string, until float64) error {
	s.turn.Lock()
	defer s.turn.Unlock()
	_, err := s.db.Exec("INSERT INTO holds VALUES (?, ?) "+
		"ON CONFLICT (key) DO UPDATE SET until = max(until, excluded.until)", key, until)
	return err
}

// HeldUntil says when the hold on key ends, if it was ever held.
func (s *State) HeldUntil(key string) (float64, bool, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	var until float64
	err := s.db.QueryRow("SELECT until FROM holds WHERE key = ?", key).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return until, err == nil, err
}

// collect reads every row with read, and closes them.
func collect[T any](rows *sql.Rows, err error, read func(scan func(...any) error) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []T
	for rows.Next() {
		one, err := read(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, one)
	}
	return out, rows.Err()
}

// OpenChanges are those neither committed nor expired, oldest first.
func (s *State) OpenChanges(now float64) ([]domain.PendingChange, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	rows, err := s.db.Query("SELECT "+pendingColumns+
		" FROM pending WHERE used_at IS NULL AND expires_at > ? ORDER BY created_at", now)
	return collect(rows, err, readPending)
}

// AuditCounts counts audit entries by stretch of time, tool and outcome.
func (s *State) AuditCounts(since float64, bucketSeconds int) ([]ports.OutcomeCount, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	rows, err := s.db.Query("SELECT ? + CAST((at - ?) / ? AS INTEGER) * ? AS bucket, tool, outcome, count(*) "+
		"FROM audit WHERE at >= ? GROUP BY bucket, tool, outcome ORDER BY bucket, tool, outcome",
		since, since, bucketSeconds, bucketSeconds, since)
	return collect(rows, err, func(scan func(...any) error) (c ports.OutcomeCount, err error) {
		err = scan(&c.Start, &c.Tool, &c.Outcome, &c.Calls)
		return c, err
	})
}

// CallCounts is what has been counted under each key in one window.
func (s *State) CallCounts(windowStart float64) (map[string]int, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	rows, err := s.db.Query("SELECT key, calls FROM rate_windows WHERE window_start = ?", windowStart)
	counts := map[string]int{}
	_, err = collect(rows, err, func(scan func(...any) error) (struct{}, error) {
		var key string
		var calls int
		err := scan(&key, &calls)
		counts[key] = calls
		return struct{}{}, err
	})
	return counts, err
}

// AppendAudit appends one entry, chained to the recorded head. Chaining to the head and
// not to the last line means that appending after the newest lines were deleted leaves a
// visible gap instead of covering it.
func (s *State) AppendAudit(at float64, session, user, tool, argsHash, outcome, detail string) (entry domain.AuditEntry, err error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	err = s.transaction(func(c conn) error {
		entry, err = appendAudit(c, domain.AuditEntry{At: at, Session: session, User: user, Tool: tool,
			ArgsHash: argsHash, Outcome: outcome, Detail: detail})
		return err
	})
	if err != nil {
		return domain.AuditEntry{}, err
	}
	return entry, nil
}

// appendAudit chains an entry to the head and stores both.
func appendAudit(c conn, e domain.AuditEntry) (domain.AuditEntry, error) {
	head, err := readHead(c.row(headQuery))
	if err != nil {
		return e, err
	}
	if head == nil {
		return e, errNoHead
	}
	e.Seq, e.PrevHash = head.Seq+1, head.EntryHash
	e.EntryHash = domain.ChainHash(e.PrevHash, e.Seq, e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail)
	if _, err := c.exec("INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		e.Seq, e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail, e.PrevHash, e.EntryHash); err != nil {
		return e, err
	}
	_, err = c.exec("UPDATE audit_head SET seq = ?, entry_hash = ?", e.Seq, e.EntryHash)
	return e, err
}

const headQuery = "SELECT seq, entry_hash FROM audit_head"

func readHead(row *sql.Row) (*domain.AuditHead, error) {
	var head domain.AuditHead
	err := row.Scan(&head.Seq, &head.EntryHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &head, nil
}

const auditColumns = "seq, at, session, user, tool, args_hash, outcome, detail, prev_hash, entry_hash"

func entries(rows *sql.Rows, err error) ([]domain.AuditEntry, error) {
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []domain.AuditEntry
	for rows.Next() {
		var e domain.AuditEntry
		if err := rows.Scan(&e.Seq, &e.At, &e.Session, &e.User, &e.Tool, &e.ArgsHash,
			&e.Outcome, &e.Detail, &e.PrevHash, &e.EntryHash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditEntries returns every entry, or one session's.
func (s *State) AuditEntries(session string) ([]domain.AuditEntry, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	return entries(s.db.Query(
		"SELECT "+auditColumns+" FROM audit WHERE (? = '' OR session = ?) ORDER BY seq", session, session))
}

// AuditSnapshot reads every entry and the recorded head at one instant.
func (s *State) AuditSnapshot() (all []domain.AuditEntry, head *domain.AuditHead, err error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	err = s.transaction(func(c conn) error {
		if all, err = entries(c.query("SELECT " + auditColumns + " FROM audit ORDER BY seq")); err != nil {
			return err
		}
		head, err = readHead(c.row(headQuery))
		return err
	})
	return all, head, err
}
