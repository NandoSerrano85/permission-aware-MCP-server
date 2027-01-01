package service_test

// The shared fixture: the sample backend, the repository's
// scope file, a state file of its own and a clock the test moves by hand.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

type world struct {
	t       *testing.T
	backend ports.TicketBackend
	fake    *fake.Backend
	policy  *domain.ScopePolicy
	state   *sqlite.State
	path    string
	now     float64
}

func scopeFile(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../config/scopes.toml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func parse(t *testing.T, text string) *domain.ScopePolicy {
	t.Helper()
	policy, err := domain.ParsePolicy([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func newWorld(t *testing.T) *world {
	t.Helper()
	backend, err := fake.New(samples.Tickets)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.sqlite")
	state, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	return &world{t: t, backend: backend, fake: backend, policy: parse(t, scopeFile(t)), state: state,
		path: path, now: 1_000_000}
}

func (w *world) clock() float64 { return w.now }

func (w *world) service(user string) *service.Service {
	return w.serviceWith(service.Config{User: user})
}

func (w *world) serviceWith(config service.Config) *service.Service {
	config.Backend, config.Policy, config.Clock = w.backend, w.policy, w.clock
	if config.State == nil {
		config.State = w.state
	}
	if config.Session == "" {
		config.Session = "s-" + config.User
	}
	return service.New(config)
}

// tickets replaces the backend's tickets.
func (w *world) tickets(tickets ...domain.Ticket) *fake.Backend {
	w.t.Helper()
	data, err := json.Marshal(map[string]any{"tickets": tickets, "articles": []any{}})
	if err != nil {
		w.t.Fatal(err)
	}
	backend, err := fake.New(data)
	if err != nil {
		w.t.Fatal(err)
	}
	w.backend, w.fake = backend, backend
	return backend
}

func (w *world) entries() []domain.AuditEntry {
	w.t.Helper()
	entries, err := w.state.AuditEntries("")
	if err != nil {
		w.t.Fatal(err)
	}
	return entries
}

func (w *world) last() domain.AuditEntry {
	w.t.Helper()
	entries := w.entries()
	if len(entries) == 0 {
		w.t.Fatal("the audit log is empty")
	}
	return entries[len(entries)-1]
}

func (w *world) pending(changeID string) domain.PendingChange {
	w.t.Helper()
	pending, err := w.state.Pending(changeID)
	if err != nil || pending == nil {
		w.t.Fatalf("no pending change %s: %v", changeID, err)
	}
	return *pending
}

// sql changes the state file behind the server's back.
func (w *world) sql(statement string, args ...any) {
	w.t.Helper()
	db, err := sql.Open("sqlite", w.path)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(statement, args...); err != nil {
		w.t.Fatal(err)
	}
}

// count is how many rows a table of the state file has.
func (w *world) count(table string) (rows int) {
	w.t.Helper()
	db, err := sql.Open("sqlite", w.path)
	if err == nil {
		err = errors.Join(db.QueryRow("SELECT count(*) FROM "+table).Scan(&rows), db.Close())
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return rows
}

func text(t *testing.T, object domain.Object, keys ...string) string {
	t.Helper()
	var value any = object
	for _, key := range keys {
		inner, ok := value.(domain.Object)
		if !ok {
			t.Fatalf("%v: not an object at %s", keys, key)
		}
		if value, ok = inner.Get(key); !ok {
			return ""
		}
	}
	switch v := value.(type) {
	case string:
		return v
	case *string:
		if v == nil {
			return ""
		}
		return *v
	}
	return domain.Result.Encode(value)
}

func ptr(s string) *string { return &s }

// preview proposes a change for alice and returns its id.
func (w *world) preview(number, note string, state *string) string {
	w.t.Helper()
	var noted *string
	if note != "" {
		noted = &note
	}
	result, err := w.service("alice").PreviewChange(number, noted, state)
	if err != nil {
		w.t.Fatal(err)
	}
	return text(w.t, result, "change_id")
}

// approved previews a change and has bob approve it.
func (w *world) approved(state *string) (changeID, token string) {
	w.t.Helper()
	changeID = w.preview("INC0010001", "Rebooted the AP.", state)
	token, err := service.Approve(context.Background(), w.state, changeID, "bob", w.policy.Limits, w.clock)
	if err != nil {
		w.t.Fatal(err)
	}
	return changeID, token
}

func (w *world) commit(changeID, token string) (domain.Object, error) {
	return w.service("alice").CommitChange(changeID, token)
}

// refused requires a refusal whose message holds each part.
func refused(t *testing.T, err error, parts ...string) string {
	t.Helper()
	var denied service.Denied
	var approval service.ApprovalError
	if !errors.As(err, &denied) && !errors.As(err, &approval) {
		t.Fatalf("want a refusal, got %v", err)
	}
	for _, part := range parts {
		if !strings.Contains(err.Error(), part) {
			t.Fatalf("%q does not say %q", err, part)
		}
	}
	return err.Error()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
