package sqlite_test

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// A file that an older version made is brought up to date, with nothing in it lost.
func TestAnOlderStateFileIsCarriedOn(t *testing.T) {
	const noRisk = "ALTER TABLE pending DROP COLUMN risk; ALTER TABLE pending DROP COLUMN approvals_needed; "
	const noOutcome = "ALTER TABLE pending DROP COLUMN outcome; "
	// The first version had changes and the log, and no more.
	const noTables = "DROP TABLE settings; DROP TABLE cursors; DROP TABLE rate_windows; DROP TABLE holds; DROP TABLE approvals; DROP TABLE reviews; "
	for version, older := range []string{
		"DROP TABLE audit_head; " + noTables + noRisk + noOutcome, noTables + noRisk + noOutcome, "DROP TABLE reviews; " + noRisk} {
		path := filepath.Join(t.TempDir(), "state.sqlite")
		ok := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatalf("version %d: %v", version, err)
			}
		}
		state, err := sqlite.Open(path)
		ok(err)
		note := "Rebooted the AP."
		ok(state.AddPending(domain.PendingChange{ChangeID: "chg_1", User: "alice", TicketNumber: "INC0010001", TicketSysID: "1",
			Change: domain.Change{WorkNote: &note}, Fingerprint: "f", CreatedAt: 1, ExpiresAt: 600, Risk: domain.Normal, ApprovalsNeeded: 1}))
		for _, detail := range []string{"one", "two"} {
			_, err := state.AppendAudit(1, "s", "alice", "get_ticket", "h", "allowed", detail)
			ok(err)
		}
		before, head, err := state.AuditSnapshot()
		ok(err)
		ok(state.Close())
		db, err := sql.Open("sqlite", path)
		ok(err)
		_, err = db.Exec(older + "PRAGMA user_version = " + string(rune('0'+version)))
		ok(err)
		ok(db.Close())

		for range 2 { // and the second time there is nothing to do
			state, err = sqlite.Open(path)
			ok(err)
			after, now, err := state.AuditSnapshot()
			ok(err)
			if len(after) != len(before) || now == nil || *now != *head {
				t.Errorf("version %d: %d entries, head %+v, was %+v", version, len(after), now, head)
			}
			pending, err := state.Pending("chg_1")
			ok(err)
			if pending == nil || *pending.Change.WorkNote != note || pending.ApprovalsNeeded < 1 {
				t.Fatalf("version %d: %+v", version, pending)
			}
			ok(state.Close())
		}
		state, err = sqlite.Open(path)
		ok(err)
		entry, err := state.AppendAudit(2, "s", "alice", "get_ticket", "h", "allowed", "three")
		ok(err)
		if entry.Seq != 3 || entry.PrevHash != head.EntryHash {
			t.Errorf("version %d: the chain goes on with %+v", version, entry)
		}
		_, err = state.MarkUsed("chg_1", 3)
		ok(err)
		kept, err := state.RecordOutcome("chg_1", "done")
		ok(err)
		if pending, err := state.Pending("chg_1"); err != nil || !kept || pending.Outcome == nil || *pending.Outcome != "done" {
			t.Errorf("version %d: %+v %v", version, pending, err)
		}
		ok(state.Close())
		db, err = sql.Open("sqlite", path)
		ok(err)
		var columns string
		ok(db.QueryRow("SELECT group_concat(name) FROM pragma_table_info('pending')").Scan(&columns))
		// It has what a new file has.
		var tables int
		ok(db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN " +
			"('pending', 'approvals', 'audit', 'audit_head', 'settings', 'cursors', 'rate_windows', 'holds', 'reviews')").Scan(&tables))
		ok(db.Close())
		if tables != 9 {
			t.Errorf("version %d has %d of 9 tables", version, tables)
		}
		for _, column := range []string{"outcome", "risk", "approvals_needed"} {
			if !strings.Contains(columns, column) {
				t.Errorf("version %d has no %s", version, column)
			}
		}
	}
}
