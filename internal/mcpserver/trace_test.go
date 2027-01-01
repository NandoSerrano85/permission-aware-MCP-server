package mcpserver_test

// What a request puts in a trace. tests/test_go_tracing.py compares it with what the Python
// server puts in one.

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry/tracetest"
)

const (
	canary    = "CANARY7731"
	inTrace   = "0af7651916cd43dd8448eb211c80319c"
	enveloped = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
)

func request(id, method, params string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":%q,"params":{%s}}`, id, method, params)
}

func tool(id, name, arguments string) string {
	return request(id, "tools/call", fmt.Sprintf(`"name":%q,"arguments":%s,%s`, name, arguments, enveloped))
}

func TestNothingTheCallerTheTicketOrTheOperatorWroteReachesASpan(t *testing.T) {
	spans := tracetest.Record(t)
	server, r := build(t, "alice", nil)
	first := serve(t, server,
		tool("1", "search_tickets", `{"text":"Wi-Fi `+canary+`"}`),
		tool("2", "get_ticket", `{"number":"INC0010001"}`),
		tool("3", canary+`\u001b[31m-tool`, `{"x":"`+canary+`"}`),
		tool("4", "get_ticket", `{"number":7}`),
		tool("5", "update_ticket", `{"mode":"commit","change_id":"chg_`+canary+`","approval_token":"`+canary+`"}`),
		tool("6", "update_ticket", `{"mode":"dry_run","number":"INC0010001","work_note":"Note `+canary+`."}`),
		tool(`"`+canary+`"`, "get_ticket", `{"number":"INC0010001"}`),
		request("8", canary, enveloped),
		request("9", "tools/list", `"cursor":"`+canary+`",`+enveloped),
		request("10", "tools/call", `"name":"`+canary+`"`), // without the envelope
		request("11", "resources/read", `"uri":"`+canary+`",`+enveloped),
		`{"jsonrpc":"2.0","method":"notifications/`+canary+`","params":{`+enveloped+`}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"`+canary+`\ud800"}}`,
		`{`+canary)
	id := regexp.MustCompile(`chg_[A-Za-z0-9_-]{16}`).FindString(first)
	if id == "" || !strings.Contains(first, "Laptop will not connect") {
		t.Fatal(first)
	}
	token, err := service.Approve(context.Background(), r.state, id, "carol", r.policy.Limits, func() float64 { return 1_000_000 })
	if err != nil {
		t.Fatal(err)
	}
	if done := serve(t, server, tool("1", "update_ticket", fmt.Sprintf(
		`{"mode":"commit","change_id":%q,"approval_token":%q}`, id, token))); !strings.Contains(done, `\"confirmed\":true`) {
		t.Fatal(done)
	}
	spans.Hold(canary, token, "Laptop", "INC0010001", "alice", "carol")
	names := map[string]int{}
	for _, span := range spans.All() {
		names[span.Name]++
	}
	for name, count := range map[string]int{
		"tools/call search_tickets": 1, "tools/call get_ticket": 3, "tools/call unknown": 1, "tools/call update_ticket": 3,
		"ticketmcp approve": 1, "unknown": 2, "tools/list": 1, "resources/read": 1,
	} {
		if names[name] != count {
			t.Errorf("%d spans named %q, not %d", names[name], name, count)
		}
		delete(names, name)
	}
	if len(names) > 0 {
		t.Errorf("and %v", names)
	}
}

func TestACallIsOneServerSpanThatNamesItsAuditEntry(t *testing.T) {
	spans := tracetest.Record(t)
	server, r := build(t, "alice", nil)
	serve(t, server, tool("7", "get_ticket", `{"number":"INC0010001"}`), tool("8", "get_ticket", `{"number":"INC0010099"}`))
	entries := r.entries(t)
	found := spans.Named("tools/call get_ticket")
	if len(found) != 2 || len(entries) != 2 {
		t.Fatalf("%d spans, %d entries", len(found), len(entries))
	}
	for _, span := range found {
		id, outcome, seq, end := "7", "allowed", 0, ""
		if span.Failed {
			id, outcome, end = "8", "denied", "error.type=tool_error "
		}
		for _, entry := range entries {
			if entry.Outcome == outcome {
				seq = entry.Seq
			}
		}
		want := end + "gen_ai.operation.name=execute_tool gen_ai.tool.name=get_ticket jsonrpc.request.id=" + id +
			" mcp.method.name=tools/call mcp.protocol.version=2026-07-28 ticketmcp.outcome=" + outcome + " ticketmcp.session=vectors"
		event := fmt.Sprintf("ticketmcp.audit ticketmcp.audit.seq=%d ticketmcp.outcome=%s", seq, outcome)
		if span.Says != want || span.Kind != "server" || len(span.Events) != 1 || span.Events[0] != event || span.Description != "" {
			t.Errorf("%+v\nwant %s\nand  %s", span, want, event)
		}
	}
	if found[0].Failed == found[1].Failed {
		t.Error("one of the two was refused")
	}
}

func TestOnlyAnIDThatHoldsNoTextIsRecorded(t *testing.T) {
	const uuid = "0193c5a2-7f3e-7abc-9def-0123456789ab"
	for id, recorded := range map[string]string{
		"0": "0", "-7": "-7", "12345678901234567890": "12345678901234567890", `"42"`: "42", `"` + uuid + `"`: uuid,
		"123456789012345678901": "", `"req-1"`: "", `"` + uuid + `x"`: "", `"42\n"`: "", `""`: "", `"٤٢"`: "",
	} {
		spans := tracetest.Record(t)
		server, _ := build(t, "alice", nil)
		serve(t, server, request(id, "tools/list", enveloped))
		want := "mcp.method.name=tools/list mcp.protocol.version=2026-07-28"
		if recorded != "" {
			want = "jsonrpc.request.id=" + recorded + " " + want
		}
		if got := spans.One("tools/list").Says; got != want {
			t.Errorf("%s: %s", id, got)
		}
	}
}

func TestTheCallersTraceContinuesFromMeta(t *testing.T) {
	spans := tracetest.Record(t)
	server, _ := build(t, "alice", nil)
	carrying := func(flags string) string {
		return strings.Replace(enveloped, "{", `{"traceparent":"00-`+inTrace+`-b7ad6b7169203331-`+flags+`","tracestate":"vendor=`+canary+`","baggage":"user=`+canary+`",`, 1)
	}
	serve(t, server, request("1", "tools/list", carrying("01")), request("2", "server/discover", carrying("00")),
		request("3", "prompts/list", strings.Replace(enveloped, "{", `{"traceparent":["`+canary+`"],`, 1)))
	if span := spans.One("tools/list"); span.Trace != inTrace || span.Parent != "b7ad6b7169203331" {
		t.Errorf("%+v", span)
	}
	if span := spans.One("server/discover"); span.Trace != inTrace { // recorded, whatever its caller does with the trace
		t.Errorf("%+v", span)
	}
	if span := spans.One("prompts/list"); span.Trace == inTrace || span.Parent != "0000000000000000" {
		t.Errorf("%+v", span)
	}
	spans.Hold(canary)
}

func TestASubscriptionsSpanEndsWithIt(t *testing.T) {
	spans := tracetest.Record(t)
	server, _ := build(t, "alice", nil)
	listen := func(id string) string {
		return request(id, "subscriptions/listen", `"notifications":{"toolsListChanged":true},`+enveloped)
	}
	serve(t, server, listen("1"), listen("2"),
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,`+enveloped+`}}`, request("3", "tools/list", enveloped))
	var order []string
	for _, span := range spans.All() {
		order = append(order, span.Name)
		if span.Failed {
			t.Errorf("%+v", span)
		}
	}
	if got := strings.Join(order, " "); got != "subscriptions/listen notifications/cancelled tools/list subscriptions/listen" {
		t.Error(got)
	}
}

func TestARequestThatIsRefusedIsMarkedWithItsCode(t *testing.T) {
	spans := tracetest.Record(t)
	server, _ := build(t, "alice", nil)
	serve(t, server, request("1", "resources/read", `"uri":"x",`+enveloped), request("2", "nothing/here", enveloped))
	for name, want := range map[string]string{
		"resources/read": "error.type=-32602 jsonrpc.request.id=1 mcp.method.name=resources/read " +
			"mcp.protocol.version=2026-07-28 rpc.response.status_code=-32602",
		"unknown": "error.type=-32601 jsonrpc.request.id=2 mcp.method.name=unknown " +
			"mcp.protocol.version=2026-07-28 rpc.response.status_code=-32601",
	} {
		if span := spans.One(name); !span.Failed || span.Says != want || span.Description != "" {
			t.Errorf("%+v\nwant %s", span, want)
		}
	}
}

func TestTheVersionRecordedIsTheOneTheSessionSpeaks(t *testing.T) {
	spans := tracetest.Record(t)
	server, _ := build(t, "alice", nil)
	serve(t, server,
		request("1", "initialize", `"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}`),
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`, request("2", "tools/list", ""))
	if got := spans.One("tools/list").Says; got != "jsonrpc.request.id=2 mcp.method.name=tools/list mcp.protocol.version=2025-06-18" {
		t.Error(got)
	}
}

// onAnswer looks each time something is written.
type onAnswer func()

func (look onAnswer) Write(data []byte) (int, error) {
	look()
	return len(data), nil
}

func TestACallsSpanHasEndedWhenItsAnswerIsSent(t *testing.T) {
	spans := tracetest.Record(t)
	server, _ := build(t, "alice", nil)
	answered := 0
	look := onAnswer(func() {
		answered++
		spans.One("tools/call get_ticket")
	})
	if err := server.Serve(strings.NewReader(tool("1", "get_ticket", `{"number":"INC0010001"}`)+"\n"), look); err != nil {
		t.Fatal(err)
	}
	if answered == 0 {
		t.Fatal("nothing was answered")
	}
}
