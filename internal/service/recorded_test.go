package service_test

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/recorded"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// Whoever ran the Python server keeps what it stored: the log goes on as one chain, a change
// that was approved can be written, and one that waits can be approved.
func TestAStateFileOfThePythonServerIsCarriedOn(t *testing.T) {
	left, path := recorded.StateFile(t)
	w := newWorld(t)
	state, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	w.state, w.path, w.now = state, path, left.Now

	intact := func() ([]domain.AuditEntry, domain.AuditHead) {
		t.Helper()
		entries, head, err := state.AuditSnapshot()
		if err != nil || head == nil {
			t.Fatalf("no head: %v", err)
		}
		if seq, broken := domain.FirstProblem(entries, head); broken {
			t.Fatalf("the log is broken at %d", seq)
		}
		return entries, *head
	}
	before, head := intact()
	if want := fmt.Sprintf("head %d:%s", head.Seq, head.EntryHash); !strings.HasSuffix(left.Verify, want) {
		t.Errorf("the head is %s, and not as in %q", want, left.Verify)
	}

	if note := w.pending(left.Approved).Change.WorkNote; note == nil || *note != left.Note {
		t.Errorf("the note that was approved is not %q", left.Note)
	}
	if result, err := w.commit(left.Approved, strings.Join(left.Token, "")); err != nil {
		t.Errorf("the change that was approved: %v", err)
	} else if text(t, result, "written") != "true" || text(t, result, "confirmed") != "true" {
		t.Errorf("the change that was approved: %v", result)
	}
	// An agent that asks again about the change the Python server wrote gets its answer. Its
	// token was not recorded, so it is given one that is known.
	written, notes := w.pending(left.Written), len(w.fake.Notes(w.pending(left.Written).TicketNumber))
	w.sql("UPDATE pending SET token_hash = ? WHERE change_id = ?", domain.HashToken("known", written.Fingerprint), left.Written)
	if result, err := w.commit(left.Written, "known"); err != nil {
		t.Errorf("the change that was written: %v", err)
	} else if text(t, result, "repeat") != "true" || text(t, result, "written") != "true" || text(t, result, "confirmed") != "true" ||
		text(t, result, "change_id") != left.Written || len(w.fake.Notes(written.TicketNumber)) != notes || w.last().Outcome != "repeated" {
		t.Errorf("the change that was written: %s", domain.Result.Encode(result))
	}

	pending := w.pending(left.Waiting)
	if pending.User != "alice" || pending.TokenHash != nil {
		t.Errorf("the change that waits: %+v", pending)
	}
	token, err := service.Approve(context.Background(), state, left.Waiting, "bob", w.policy.Limits, w.clock)
	if err != nil {
		t.Fatalf("the change that waits: %v", err)
	}
	// Its ticket has changed since, by the write above, so it has to be previewed again.
	_, err = w.commit(left.Waiting, token)
	refused(t, err, "changed")

	if after, _ := intact(); len(after) <= len(before) || !slices.Equal(after[:len(before)], before) {
		t.Error("the log was not carried on")
	}
}

// A new file has the tables of the Python server's, under the same version.
func TestANewStateFileIsThePythonServers(t *testing.T) {
	_, theirs := recorded.StateFile(t)
	w := newWorld(t)
	schema := func(path string) []string {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		var version int
		if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
			t.Fatal(err)
		}
		made := []string{fmt.Sprint("version ", version)}
		rows, err := db.Query("SELECT type || ' ' || name || ': ' || coalesce(sql, '') FROM sqlite_master ORDER BY name")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var one string
			if err := rows.Scan(&one); err != nil {
				t.Fatal(err)
			}
			made = append(made, one)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return made
	}
	if got, want := schema(w.path), schema(theirs); !slices.Equal(got, want) {
		t.Errorf("it is\n%s\nand not\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
