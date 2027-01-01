package remote_test

// An HTTP request is a span that holds its method, the route it matched and its status.

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry/tracetest"
)

const (
	canary  = "CANARY7731"
	inTrace = "0af7651916cd43dd8448eb211c80319c"
)

func TestAnHTTPRequestIsASpanWithItsRouteAndStatusOnly(t *testing.T) {
	r, spans := newRig(t, ""), tracetest.Record(t)
	bearer := token(alice, readWrite)
	r.post("tools/call", map[string]any{"name": "get_ticket", "arguments": map[string]any{"number": "INC0010001"}}, bearer,
		map[string]string{"traceparent": "00-" + inTrace + "-b7ad6b7169203331-01", "tracestate": "vendor=" + canary, "baggage": "user=" + canary})
	found := spans.One("POST /mcp")
	equal(t, found.Says, "http.request.method=POST http.response.status_code=200 http.route=/mcp")
	equal(t, found.Kind+found.Trace+found.Parent, "server"+inTrace+"b7ad6b7169203331")
	called := spans.One("tools/call get_ticket")
	equal(t, called.Trace+called.Parent, inTrace+found.ID)
	for _, held := range []string{bearer, alice, canary, "Laptop", "INC0010001", "127.0.0.1"} {
		spans.Hold(held)
	}
}

func TestOnlyThisServersOwnPathsAndMethodsAreNamed(t *testing.T) {
	r, spans := newPageRig(t, ""), tracetest.Record(t)
	for _, c := range []struct{ method, path, name, says string }{
		{"GET", "/" + canary + "?q=" + canary, "GET", "http.request.method=GET http.response.status_code=404"},
		{"GET", "/mcp?q=" + canary, "GET /mcp", "http.request.method=GET http.response.status_code=401 http.route=/mcp"},
		{"POST", "/mcp/", "POST", "http.request.method=POST http.response.status_code=307"},
		{canary, "/mcp", "_OTHER /mcp", "http.request.method=_OTHER http.response.status_code=401 http.route=/mcp"},
		{"GET", "/.well-known/oauth-protected-resource/mcp", "GET /.well-known/oauth-protected-resource/mcp",
			"http.request.method=GET http.response.status_code=200 http.route=/.well-known/oauth-protected-resource/mcp"},
		{"GET", "/approve", "GET /approve", "http.request.method=GET http.response.status_code=200 http.route=/approve"},
		{"GET", "/approve/api/changes/" + canary, "GET", "http.request.method=GET http.response.status_code=401"},
		{"GET", "/approve/api/overview", "GET /approve/api/overview",
			"http.request.method=GET http.response.status_code=401 http.route=/approve/api/overview"},
	} {
		before := len(spans.All())
		r.send(c.method, c.path, "", nil)
		all := spans.All()[before:]
		if len(all) != 1 || all[0].Name != c.name || all[0].Says != c.says || all[0].Failed {
			t.Errorf("%s %s: %+v", c.method, c.path, all)
		}
	}
	spans.Hold(canary)
}

func TestARequestRefusedBeforeItsBodyCountsIsAuditedInItsOwnSpan(t *testing.T) {
	r, spans := newRig(t, ""), tracetest.Record(t)
	r.post("tools/call", map[string]any{"name": "update_ticket", "arguments": map[string]any{}}, token(alice, "tickets:read"), nil)
	entries := r.audit()
	found := spans.One("POST /mcp")
	equal(t, len(found.Events), 1)
	equal(t, found.Events[0], fmt.Sprintf("ticketmcp.audit ticketmcp.audit.seq=%d ticketmcp.outcome=denied", entries[len(entries)-1].Seq))
	contains(t, found.Says, "http.response.status_code=403", "ticketmcp.session=")
}

// brokenStore fails, or falls over, when it is asked for the mode.
type brokenStore struct {
	ports.StateStore
	falls bool
}

func (b brokenStore) CountCalls([]ports.RateKey, float64, float64) ([]int, error) {
	if b.falls {
		panic(canary)
	}
	return nil, fmt.Errorf("the disk is full: %s", canary)
}

func TestARequestThatFailsIsMarkedAndSaysNoMore(t *testing.T) {
	for _, falls := range []bool{false, true} {
		r := newRigOf(t, "", func(_ *remote.Config, base *service.Config, _ *slog.Logger) {
			base.State = brokenStore{base.State, falls}
		})
		spans := tracetest.Record(t)
		r.post("tools/call", map[string]any{"name": "get_ticket", "arguments": map[string]any{"number": "INC0010001"}}, token(alice, readWrite), nil)
		if called := spans.One("tools/call get_ticket"); !called.Failed || !strings.Contains(called.Says, "error.type=tool_error") {
			t.Errorf("%+v", called)
		}
		spans.Hold(canary)
	}
}

func TestAnAnswerOf500MarksItsSpanFailed(t *testing.T) {
	r := newRigOf(t, "", func(_ *remote.Config, base *service.Config, _ *slog.Logger) {
		base.State = brokenAudit{base.State}
	})
	spans := tracetest.Record(t)
	got := r.post("tools/call", map[string]any{"name": "update_ticket", "arguments": map[string]any{}}, token(alice, "tickets:read"), nil)
	equal(t, got.status, http.StatusInternalServerError)
	found := spans.One("POST /mcp")
	equal(t, found.Says, "error.type=500 http.request.method=POST http.response.status_code=500 http.route=/mcp")
	equal(t, found.Failed, true)
	spans.Hold(canary)
}

func TestEachTenantsRouteHasItsPrefixAndAnUnknownTenantHasNone(t *testing.T) {
	one := newRigWith(t, "", func(c *remote.Config) {
		c.Tenant, c.PublicURL = "acme", "http://127.0.0.1:8000/t/acme/mcp"
	})
	front := httptest.NewServer(must(remote.NewTenants(slog.New(slog.DiscardHandler), one.handler)))
	defer front.Close()
	spans := tracetest.Record(t)
	for path, name := range map[string]string{
		"/t/acme/mcp": "GET /t/acme/mcp", "/t/" + canary + "/mcp": "GET", "/mcp": "GET",
		"/.well-known/oauth-protected-resource/t/acme/mcp": "GET /.well-known/oauth-protected-resource/t/acme/mcp",
	} {
		before := len(spans.All())
		response := must(http.Get(front.URL + path))
		_ = response.Body.Close()
		if all := spans.All()[before:]; len(all) != 1 || all[0].Name != name {
			t.Errorf("%s: %+v", path, all)
		}
	}
	spans.Hold(canary)
}

// brokenAudit cannot write to the audit log.
type brokenAudit struct{ ports.StateStore }

func (brokenAudit) AppendAudit(float64, string, string, string, string, string, string) (domain.AuditEntry, error) {
	return domain.AuditEntry{}, fmt.Errorf("the disk is full: %s", canary)
}

func TestAnApprovalInSlackAndItsAnswerAreInThePressesTrace(t *testing.T) {
	r := newSlackRig(t, "")
	r.proposed(map[string]any{"number": "INC0010001", "work_note": "Note " + canary + "."})
	button := r.button()
	r.side.forget()
	spans := tracetest.Record(t)
	if got := r.press(memberCarol, button); got.status != 200 {
		t.Fatal(got)
	}
	r.handler.Finish()
	press := spans.One("POST /slack/actions")
	equal(t, press.Says, "http.request.method=POST http.response.status_code=200 http.route=/slack/actions")
	equal(t, spans.One("ticketmcp approve").Parent, press.ID)
	answers := spans.Named("Slack response_url")
	if len(answers) == 0 || len(answers) != len(r.side.answers()) {
		t.Fatalf("%d spans, %d answers", len(answers), len(r.side.answers()))
	}
	for _, answer := range answers {
		equal(t, answer.Parent, press.ID)
	}
	spans.Hold(canary, "carol", "hooks.slack")
}

func TestARequestThatNamesTwoParentsIsUnderNeither(t *testing.T) {
	r, spans := newRig(t, ""), tracetest.Record(t)
	const parent = "00-" + inTrace + "-b7ad6b7169203331-01"
	r.send("GET", "/mcp", "", map[string]string{"traceparent": parent + "\n" + parent})
	if span := spans.One("GET /mcp"); span.Trace == inTrace || span.Parent != "0000000000000000" {
		t.Errorf("%+v", span)
	}
}
