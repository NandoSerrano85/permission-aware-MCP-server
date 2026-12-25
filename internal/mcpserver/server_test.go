package mcpserver_test

// The server through a real MCP client, in this process.

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/mcpserver"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

type rig struct {
	client *mcp.ClientSession
	state  *sqlite.State
	policy *domain.ScopePolicy
}

func start(t *testing.T, user string, backend ports.TicketBackend) rig {
	t.Helper()
	data, err := os.ReadFile("../../config/scopes.toml")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := domain.ParsePolicy(data)
	if err != nil {
		t.Fatal(err)
	}
	if backend == nil {
		if backend, err = fake.New(samples.Tickets); err != nil {
			t.Fatal(err)
		}
	}
	state, err := sqlite.Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	server := &mcpserver.Server{
		Service: service.New(service.Config{Backend: backend, Policy: policy, State: state, User: user,
			Clock: func() float64 { return 1_000_000 }, Session: "vectors"}),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ctx := context.Background()
	serverSide, clientSide := mcp.NewInMemoryTransports()
	if _, err := server.MCP().Connect(ctx, serverSide, nil); err != nil {
		t.Fatal(err)
	}
	client, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return rig{client, state, policy}
}

func (r rig) call(t *testing.T, tool, arguments string) (isError bool, said string) {
	t.Helper()
	result, err := r.client.CallTool(context.Background(),
		&mcp.CallToolParams{Name: tool, Arguments: json.RawMessage(arguments)})
	if err != nil {
		t.Fatal(tool, arguments, err)
	}
	for _, content := range result.Content {
		if block, ok := content.(*mcp.TextContent); ok {
			said += block.Text
		}
	}
	return result.IsError, said
}

func (r rig) entries(t *testing.T) []domain.AuditEntry {
	t.Helper()
	entries, err := r.state.AuditEntries("")
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// TestToolArgumentsMatchThePythonServer replays evals/vectors.json: what each call is
// accepted as, what is refused and in which words, and what is logged.
func TestToolArgumentsMatchThePythonServer(t *testing.T) {
	data, err := os.ReadFile("../../evals/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Calls []struct {
			Tool      string          `json:"tool"`
			Arguments json.RawMessage `json:"arguments"`
			Refused   bool            `json:"refused"`
			Audit     [][3]string     `json:"audit"`
			Message   *string         `json:"message"`
			Library   bool            `json:"library_message"`
		} `json:"tool_arguments"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Calls) == 0 {
		t.Fatal("no vectors")
	}
	r := start(t, "alice", nil) // one server for all, as the vectors were made
	for i, call := range vectors.Calls {
		before := len(r.entries(t))
		isError, said := r.call(t, call.Tool, string(call.Arguments))
		name := call.Tool + " " + string(call.Arguments)
		if isError != call.Refused {
			t.Errorf("%d %s: refused=%v, said %s", i, name, isError, said)
		}
		logged := r.entries(t)[before:]
		if len(logged) != len(call.Audit) {
			t.Errorf("%d %s: logged %d entries, want %d", i, name, len(logged), len(call.Audit))
			continue
		}
		for j, want := range call.Audit {
			got := [3]string{logged[j].Outcome, logged[j].Detail, logged[j].ArgsHash}
			// Python's detail for arguments its validation library refused names them as
			// that library does.
			if call.Library {
				got[1], want[1] = "", ""
			}
			if got != want {
				t.Errorf("%d %s: logged %v, want %v", i, name, got, want)
			}
		}
		said = strings.TrimPrefix(said, "Error executing tool "+call.Tool+": ")
		if call.Message != nil && said != *call.Message {
			t.Errorf("%d %s: said %q, want %q", i, name, said, *call.Message)
		}
		if call.Library && !strings.Contains(said, "validation error") {
			t.Errorf("%d %s: said %q", i, name, said)
		}
	}
}

func TestEveryRefusedCallIsLoggedOnce(t *testing.T) {
	for _, call := range []struct{ user, tool, arguments, message string }{
		{"alice", "update_ticket", `{"mode":"commit","change_id":"chg_x"}`, "invalid input"},
		{"alice", "update_ticket", `{"mode":"commit","approval_token":"t"}`, "invalid input"},
		{"alice", "update_ticket", `{"mode":"dry_run","work_note":"n"}`, "invalid input"},
		{"alice", "update_ticket", `{"mode":"delete","number":"INC0010001"}`, "validation"},
		{"alice", "search_tickets", `{"text":"wi-fi","limit":"lots"}`, "validation"},
		{"alice", "get_ticket", `{}`, "validation"},
		{"alice", "drop_tables", `{}`, "not permitted"},
		{"bob", "update_ticket", `{"mode":"delete"}`, "not permitted"},
		{"mallory", "get_ticket", `{"number":"INC0010001"}`, "not permitted"},
	} {
		r := start(t, call.user, nil)
		isError, said := r.call(t, call.tool, call.arguments)
		entries := r.entries(t)
		if !isError || !strings.Contains(said, call.message) || len(entries) != 1 ||
			entries[0].User != call.user || entries[0].Tool != call.tool || entries[0].Outcome != "denied" {
			t.Errorf("%+v: said %q, logged %+v", call, said, entries)
		}
	}
}

func TestALoggedRefusalLeavesOutTheTokenAndTheValues(t *testing.T) {
	r := start(t, "alice", nil)
	r.call(t, "update_ticket", `{"mode":"commit","approval_token":"secret"}`)
	want := domain.HashArguments(domain.Object{{Key: "mode", Value: "commit"}, {Key: "change_id", Value: nil}})
	if got := r.entries(t)[0].ArgsHash; got != want {
		t.Fatal(got, want)
	}
	_, said := r.call(t, "search_tickets", `{"text":"wi-fi","limit":"my password"}`)
	if strings.Contains(said+r.entries(t)[1].Detail, "password") {
		t.Fatal(said, r.entries(t)[1].Detail)
	}
}

func TestMalformedCallsCountAgainstTheRateLimit(t *testing.T) {
	r := start(t, "alice", nil)
	for range r.policy.Limits.CallsPerMinute {
		r.call(t, "get_ticket", `{}`)
	}
	isError, said := r.call(t, "get_ticket", `{"number":"INC0010001"}`)
	if !isError || !strings.Contains(said, "rate limit") {
		t.Fatal(said)
	}
}

func TestACallerChosenToolNameIsStoredEscapedAndShort(t *testing.T) {
	r := start(t, "alice", nil)
	r.call(t, "x\x1b[2J"+strings.Repeat("y", 200), `{}`)
	if tool := r.entries(t)[0].Tool; !strings.HasPrefix(tool, `x\x1b[2J`) || domain.Length(tool) != 64 {
		t.Fatalf("%q", tool)
	}
}

type crashing struct{ ports.TicketBackend }

func (crashing) GetTicket(string) (*domain.Ticket, error) { panic("disk on fire") }

func TestACrashIsLoggedAndItsCauseKeptBack(t *testing.T) {
	r := start(t, "alice", crashing{})
	isError, said := r.call(t, "get_ticket", `{"number":"INC0010001"}`)
	entries := r.entries(t)
	if !isError || said != "Error executing tool get_ticket" || len(entries) != 1 ||
		entries[0].Tool != "get_ticket" || entries[0].Outcome != "error" {
		t.Fatal(said, entries)
	}
}

func TestAUserIsShownOnlyTheToolsInTheirScope(t *testing.T) {
	for user, want := range map[string]string{
		"alice":   "get_ticket search_knowledge search_tickets update_ticket",
		"bob":     "get_ticket search_knowledge search_tickets",
		"mallory": "",
	} {
		list, err := start(t, user, nil).client.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tool := range list.Tools {
			names = append(names, tool.Name)
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("%s: %q", user, got)
		}
	}
}

func TestThePublishedToolListMatchesTheServer(t *testing.T) {
	published, err := os.ReadFile("../../docs/tool-list.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := mcpserver.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if got := (domain.Format{Indent: 2}).Encode(manifest) + "\n"; got != string(published) {
		t.Fatalf("the tool list differs from docs/tool-list.json:\n%s", got)
	}
}
