package mcpserver_test

// The server through a real MCP client, the Go SDK's, in this process.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

func build(t *testing.T, user string, backend ports.TicketBackend) (*mcpserver.Server, rig) {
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
	return &mcpserver.Server{
		Service: service.New(service.Config{Backend: backend, Policy: policy, State: state, User: user,
			Clock: func() float64 { return 1_000_000 }, Session: "vectors"}),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, rig{state: state, policy: policy}
}

func start(t *testing.T, user string, backend ports.TicketBackend) rig {
	t.Helper()
	server, r := build(t, user, backend)
	fromClient, toServer := io.Pipe()
	fromServer, toClient := io.Pipe()
	ended := make(chan error, 1)
	go func() {
		ended <- server.Serve(fromClient, toClient)
		_ = toClient.Close()
	}()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(
		context.Background(), &mcp.IOTransport{Reader: fromServer, Writer: toServer}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	})
	r.client = client
	return r
}

// slow answers a read only when it is let go.
type slow struct {
	ports.TicketBackend
	asked, let chan struct{}
}

func (s slow) GetTicket(ctx context.Context, number string) (*domain.Ticket, error) {
	s.asked <- struct{}{}
	<-s.let
	return s.TicketBackend.GetTicket(ctx, number)
}

// A client that stops listening, but does not close its other end, ends the session. The
// call under way is finished and logged first, and one sent afterwards is not started.
func TestACallIsFinishedAfterTheClientStopsListening(t *testing.T) {
	tickets, err := fake.New(samples.Tickets)
	if err != nil {
		t.Fatal(err)
	}
	backend := slow{tickets, make(chan struct{}), make(chan struct{})}
	server, r := build(t, "alice", backend)
	fromClient, toServer := io.Pipe()
	fromServer, toClient := io.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- server.Serve(fromClient, toClient) }()
	t.Cleanup(func() { _ = toServer.Close() })
	send := func(line string) {
		if _, err := io.WriteString(toServer, line+"\n"); err != nil {
			t.Error(err)
		}
	}
	const call = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_ticket",` +
		`"arguments":{"number":"INC0010001"}}}`
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(call)
	<-backend.asked
	gone := errors.New("nobody is listening")
	_ = fromServer.CloseWithError(gone)
	// Its answer fails, and the call right after it comes too late.
	send(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n" + call)
	select {
	case err := <-ended:
		t.Fatalf("ended with a call under way: %v", err)
	case <-backend.asked:
		t.Fatal("a call was started that nobody can hear the answer to")
	case <-time.After(50 * time.Millisecond):
	}
	backend.let <- struct{}{}
	select {
	case err := <-ended:
		if !errors.Is(err, gone) {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting for a client that is gone")
	}
	if logged := r.entries(t); len(logged) != 1 || logged[0].Outcome != "allowed" {
		t.Errorf("logged %+v", logged)
	}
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

// A flood of calls waits to be read, not in memory: only so many are under way at once.
func TestOnlySoManyCallsRunAtOnce(t *testing.T) {
	const most, sent = 64, 200
	tickets, err := fake.New(samples.Tickets)
	if err != nil {
		t.Fatal(err)
	}
	backend := slow{tickets, make(chan struct{}, sent), make(chan struct{})}
	server, r := build(t, "alice", backend)
	r.policy.Limits.CallsPerMinute = sent
	fromClient, toServer := io.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- server.Serve(fromClient, io.Discard) }()
	_, _ = io.WriteString(toServer, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	var read atomic.Int64
	go func() {
		for id := range sent {
			_, _ = fmt.Fprintf(toServer, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":`+
				`{"name":"get_ticket","arguments":{"number":"INC0010001"}}}`+"\n", id)
			read.Add(1)
		}
		_ = toServer.Close()
	}()
	<-backend.asked
	time.Sleep(200 * time.Millisecond)
	// One more is held by the reader, one by the loop that waits for a slot.
	if n := read.Load(); n < most || n > most+3 {
		t.Errorf("%d calls were read while none had finished", n)
	}
	close(backend.let)
	if err := <-ended; err != nil {
		t.Error(err)
	}
	if n := len(r.entries(t)); n != sent {
		t.Errorf("%d calls logged of %d", n, sent)
	}
}

// broken fails every read, as nothing expected would.
type broken struct{ ports.TicketBackend }

func (broken) GetTicket(context.Context, string) (*domain.Ticket, error) { panic("out of order") }

// audited is a log that notes how many audit entries there were at each line written to it.
type audited struct {
	slog.Handler
	entries func() int
	seen    *[]int
}

func (a audited) Handle(context.Context, slog.Record) error {
	*a.seen = append(*a.seen, a.entries())
	return nil
}

// The client reads the server's log, or does not: the audit entry must not wait for it.
func TestACrashIsAuditedBeforeItIsLogged(t *testing.T) {
	tickets, err := fake.New(samples.Tickets)
	if err != nil {
		t.Fatal(err)
	}
	server, r := build(t, "alice", broken{tickets})
	var seen []int
	server.Log = slog.New(audited{slog.NewTextHandler(io.Discard, nil), func() int { return len(r.entries(t)) }, &seen})
	const sent = `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{"number":"INC0010001"}}}`
	if err := server.Serve(strings.NewReader(sent), io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != 1 {
		t.Errorf("entries at each line of the log: %v, want one", seen)
	}
}

// The vectors leave out the links to the validation library, which hold its version.
var moreInformation = regexp.MustCompile(`\n +For further information visit \S+`)

// TestToolArgumentsMatchThePythonServer replays recorded/vectors.json: what each call is
// accepted as, what is refused and in which words, and what is logged.
func TestToolArgumentsMatchThePythonServer(t *testing.T) {
	data, err := os.ReadFile("../recorded/vectors.json")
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
			if got != want {
				t.Errorf("%d %s: logged %v, want %v", i, name, got, want)
			}
		}
		said = strings.TrimPrefix(said, "Error executing tool "+call.Tool+": ")
		said = moreInformation.ReplaceAllString(said, "")
		if call.Message != nil && said != *call.Message {
			t.Errorf("%d %s: said %q, want %q", i, name, said, *call.Message)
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

const (
	handshake = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	envelope  = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
		`"io.modelcontextprotocol/clientCapabilities":{}}`
	read = `"name":"get_ticket","arguments":{"number":"INC0010001"}`
)

// serve sends these lines and returns the answers.
func serve(t *testing.T, server *mcpserver.Server, lines ...string) string {
	t.Helper()
	var out strings.Builder
	if err := server.Serve(strings.NewReader(strings.Join(lines, "\n")), &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// To a proxy that splits on newlines this is one ping.
func TestACallCannotHideBehindCarriageReturns(t *testing.T) {
	server, r := build(t, "alice", nil)
	said := serve(t, server, handshake, `{"jsonrpc":"2.0","id":"seen","method":"ping","params":{"x":[`+"\r"+
		`{"jsonrpc":"2.0","id":"hidden","method":"tools/call","params":{`+read+`}}`+"\r]}}")
	if said != `{"jsonrpc":"2.0","id":"seen","result":{}}`+"\n" || len(r.entries(t)) != 0 {
		t.Errorf("answered %s, logged %+v", said, r.entries(t))
	}
}

func TestACallRefusedForItsShapeIsLoggedOnce(t *testing.T) {
	const modern = `{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{` + envelope + `}}`
	const ping = `{"jsonrpc":"2.0","id":0,"method":"ping"}`
	deep := strings.Repeat("[", 20_000) + strings.Repeat("]", 20_000)
	for _, test := range []struct{ opening, params, tool, said string }{
		{handshake, `{"name":"get_ticket","arguments":["SECRET"]}`, "get_ticket", "Invalid request parameters"},
		{handshake, `{"name":"get_ticket","arguments":"SECRET"}`, "get_ticket", "Invalid request parameters"},
		{handshake, `{"arguments":{"number":"SECRET"}}`, service.Unnamed, "Invalid request parameters"},
		{handshake, `{"name":["SECRET"]}`, service.Unnamed, "Invalid request parameters"},
		{handshake, `{` + read + `,"requestState":"SECRET"}`, "get_ticket", "Invalid or expired requestState"},
		{handshake, `{` + read + `,"task":"SECRET"}`, "get_ticket", "Invalid request parameters"},
		{handshake, `{` + read + `,"_meta":"SECRET"}`, "get_ticket", "Invalid request parameters"},
		{ping, `{` + read + `,` + envelope + `}`, "get_ticket", "handshake protocol era"},
		{handshake, `["SECRET"]`, service.Unnamed, "Invalid request"},
		{handshake, `{"name":"get_ticket","arguments":{"SECRET":"\ud800"}}`, "get_ticket", "Parse error"},
		{handshake, `{"name":"\ud800"}`, service.Unnamed, "Parse error"},
		{handshake, `{"name":"get_ticket","arguments":{"SECRET":` + deep + `}}`, "get_ticket", "Parse error"},
		{ping, `{` + read + `}`, "get_ticket", "before initialization"},
		{modern, `{` + read + `}`, "get_ticket", "params._meta must be an object"},
	} {
		server, r := build(t, "alice", nil)
		said := serve(t, server, test.opening, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+test.params+`}`)
		entries := r.entries(t)
		if !strings.Contains(said, test.said) || len(entries) != 1 {
			t.Errorf("%.120s: said %s, logged %+v", test.params, said, entries)
			continue
		}
		detail := entries[0].Detail
		if entries[0].Tool != test.tool || entries[0].Outcome != "denied" || strings.Contains(detail, "SECRET") ||
			!strings.HasPrefix(detail, "refused before reaching a tool: ") || !strings.Contains(detail, test.said) {
			t.Errorf("%.120s: logged %+v", test.params, entries[0])
		}
	}
}

func TestACallWithNoIDToAnswerIsNotLogged(t *testing.T) {
	server, r := build(t, "alice", nil)
	for _, id := range []string{``, `"id":1.5,`, `"id":null,`} {
		serve(t, server, handshake, `{"jsonrpc":"2.0",`+id+`"method":"tools/call","params":{`+read+`}}`)
	}
	if entries := r.entries(t); len(entries) != 0 {
		t.Errorf("logged %+v", entries)
	}
}

func TestCallsRefusedForTheirShapeCountAgainstTheRateLimit(t *testing.T) {
	server, r := build(t, "alice", nil)
	lines := []string{handshake}
	for range r.policy.Limits.CallsPerMinute {
		lines = append(lines, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`)
	}
	serve(t, server, lines...)
	said := serve(t, server, handshake, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{`+read+`}}`)
	if !strings.Contains(said, "rate limit") {
		t.Error(said)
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

func (crashing) GetTicket(context.Context, string) (*domain.Ticket, error) { panic("disk on fire") }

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
		"alice":   "search_tickets get_ticket search_knowledge update_ticket",
		"bob":     "search_tickets get_ticket search_knowledge",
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
	if got := (domain.Format{Indent: 2}).Encode(mcpserver.Manifest()) + "\n"; got != string(published) {
		t.Fatalf("the tool list differs from docs/tool-list.json:\n%s", got)
	}
}
