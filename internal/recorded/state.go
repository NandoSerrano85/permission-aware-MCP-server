package recorded

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite" // the driver
)

// State is a state file that a Python server left, and what that server said of it.
type State struct {
	Now                        float64
	Note                       string
	Written, Approved, Waiting string
	Token, Screen, Log         []string
	Verify                     string
	Version                    int `json:"user_version"`
	SQL                        []string
}

// StateFile makes the recorded state file, and gives its path.
func StateFile(tb testing.TB) (State, string) {
	tb.Helper()
	var left State
	Load(tb, "state.json", &left)
	path := filepath.Join(tb.TempDir(), "state.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1) // the statements are one transaction
	for _, statement := range append(left.SQL, fmt.Sprintf("PRAGMA user_version = %d", left.Version)) {
		if _, err := db.Exec(statement); err != nil {
			tb.Fatalf("%s: %v", statement, err)
		}
	}
	return left, path
}
