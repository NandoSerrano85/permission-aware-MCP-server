//go:build unix

package sqlite_test

// SQLite's locks must survive the server opening its own state file again. Closing any
// descriptor of a file drops all of a process's POSIX locks on it; the Python server once
// did that, and another process's audit entry could vanish while the chain still verified
// (tests/test_state_locks.py).

import (
	"database/sql"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const probe, write = "TICKET_MCP_TEST_PROBE", "TICKET_MCP_TEST_WRITE"

// TestMain lets the tests run this binary as another process: one that says whether anyone
// holds SQLite's shared lock on a database, or one that appends to its audit log.
func TestMain(m *testing.M) {
	if path := os.Getenv(probe); path != "" {
		file, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			panic(err)
		}
		// SQLite's SHARED_FIRST and SHARED_SIZE, above its 1 GiB pending byte.
		lock := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: io.SeekStart, Start: 0x40000002, Len: 510}
		if err := syscall.FcntlFlock(file.Fd(), syscall.F_SETLK, &lock); err != nil {
			fmt.Print("held")
		} else {
			fmt.Print("free")
		}
		os.Exit(0)
	}
	if path := os.Getenv(write); path != "" {
		state, err := sqlite.Open(path)
		if err == nil {
			_, err = state.AppendAudit(1, "s", "bob", "get_ticket", "hash", "other", "detail")
		}
		if err == nil {
			err = state.Close()
		}
		if err != nil {
			panic(err)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func another(t *testing.T, role, path string) string {
	t.Helper()
	command := exec.Command(os.Args[0])
	command.Env = append(os.Environ(), role+"="+path)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func add(t *testing.T, state *sqlite.State, outcome string) {
	t.Helper()
	if _, err := state.AppendAudit(1, "session", "alice", "get_ticket", "hash", outcome, "detail"); err != nil {
		t.Fatal(err)
	}
}

func TestASecondOpenKeepsTheLockAndEveryEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	server, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	add(t, server, "first")
	if got := another(t, probe, path); got != "held" {
		t.Fatal("before:", got)
	}
	again, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	add(t, again, "second")
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	if got := another(t, probe, path); got != "held" {
		t.Fatal("after a second open:", got)
	}
	another(t, write, path)
	add(t, server, "third")
	entries, head, err := server.AuditSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	var outcomes []string
	for _, e := range entries {
		outcomes = append(outcomes, e.Outcome)
	}
	if got := strings.Join(outcomes, " "); got != "first second other third" {
		t.Fatal(got)
	}
	if seq, broken := domain.FirstProblem(entries, head); broken {
		t.Fatal("broken at", seq)
	}
}

// "link/.." is the parent of what the link points at, to the system and to the Python
// server. Tidying it away would give each server its own state.
func TestAPathIsNotTidiedBeforeItIsOpened(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "real", "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "real", "inner"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root + "/link/../state.sqlite", "link/../relative.sqlite"} {
		t.Chdir(root)
		state, err := sqlite.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		add(t, state, "first")
		if err := state.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(root, "real", filepath.Base(path))); err != nil {
			t.Fatal(path, err)
		}
		if _, err := os.Stat(filepath.Join(root, filepath.Base(path))); err == nil {
			t.Fatal(path, "made a second file")
		}
	}
}

// Two servers starting at once on a new file: SQLite refuses the switch to write-ahead
// logging at once, instead of waiting, while the other holds the write lock.
func TestANewFileInUseByAnotherProcessIsWaitedFor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	other, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	writing, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	time.AfterFunc(300*time.Millisecond, func() { _ = writing.Rollback() })
	state, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(began); waited < 250*time.Millisecond {
		t.Fatal("did not have to wait:", waited)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
}
