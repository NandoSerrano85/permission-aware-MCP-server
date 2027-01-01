package service_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/recorded"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// pythonState is a state file that a Python server left, and what that server said of it.
type pythonState struct {
	Now                        float64
	Note                       string
	Written, Approved, Waiting string
	Token, Screen, Log         []string
	Verify                     string
	Version                    int `json:"user_version"`
	SQL                        []string
}

func python(t *testing.T) (pythonState, string) {
	t.Helper()
	var left pythonState
	recorded.Load(t, "state.json", &left)
	path := filepath.Join(t.TempDir(), "state.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1) // the statements are one transaction
	for _, statement := range append(left.SQL, fmt.Sprintf("PRAGMA user_version = %d", left.Version)) {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	return left, path
}

// Whoever ran the Python server keeps what it stored: the log goes on as one chain, a change
// that was approved can be written, and one that waits can be approved.
func TestAStateFileOfThePythonServerIsCarriedOn(t *testing.T) {
	left, path := python(t)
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

	if result, err := w.commit(left.Approved, strings.Join(left.Token, "")); err != nil {
		t.Errorf("the change that was approved: %v", err)
	} else if text(t, result, "written") != "true" || text(t, result, "confirmed") != "true" {
		t.Errorf("the change that was approved: %v", result)
	}
	if got := w.pending(left.Written); got.ChangeID != left.Written || got.User != "alice" {
		t.Errorf("the change that was written: %+v", got)
	}

	pending := w.pending(left.Waiting)
	shown := strings.Split(service.Describe(pending, nil), "\n")
	if want := left.Screen[:len(shown)]; !slices.Equal(shown, want) {
		t.Errorf("the screen is\n%s\nand not\n%s", strings.Join(shown, "\n"), strings.Join(want, "\n"))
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
	_, theirs := python(t)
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
