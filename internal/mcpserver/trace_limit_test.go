package mcpserver

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry/tracetest"
)

const overLimit = "error.type=-32603 jsonrpc.request.id=1 mcp.method.name=subscriptions/listen " +
	"mcp.protocol.version=2026-07-28 rpc.response.status_code=-32603"

func listening() *message {
	return &message{method: "subscriptions/listen", id: "1", params: domain.Object{
		{Key: "notifications", Value: domain.Object{}},
		{Key: "_meta", Value: domain.Object{
			{Key: metaVersion, Value: "2026-07-28"},
			{Key: "io.modelcontextprotocol/clientCapabilities", Value: domain.Object{}},
		}},
	}}
}

// post sends a subscription over HTTP, as exchange gets it.
func post(ctx context.Context, shared *Posts) string {
	r := httptest.NewRequest("POST", "/mcp", nil).WithContext(ctx)
	r.Header.Set(versionHeader, "2026-07-28")
	r.Header.Set(methodHeader, "subscriptions/listen")
	w := httptest.NewRecorder()
	(&Server{}).exchange(w, r, listening(), true, "2026-07-28", shared)
	return w.Body.String()
}

func TestASubscriptionOverTheLimitIsMarkedAlikeOverHTTPAndStdio(t *testing.T) {
	spans := tracetest.Record(t)
	shared := NewPosts()
	shared.streams = maxSubscriptions
	if said := post(context.Background(), shared); !strings.Contains(said, "Subscription limit reached") {
		t.Fatal(said)
	}
	if span := spans.One("subscriptions/listen"); !span.Failed || span.Says != overLimit {
		t.Errorf("over HTTP: %+v", span)
	}

	spans = tracetest.Record(t)
	var sent []domain.Object
	c := &conversation{
		server: &Server{}, ctx: context.Background(), version: "2026-07-28", running: map[string]*pending{},
		subscriptions: make([]*pending, maxSubscriptions), answered: func(m domain.Object) { sent = append(sent, m) },
	}
	_, span := c.trace(listening(), nil)
	c.listen(span, "1", nil)
	if len(sent) != 1 || !strings.Contains(domain.Result.Encode(sent[0]), "Subscription limit reached") {
		t.Fatal(sent)
	}
	if span := spans.One("subscriptions/listen"); !span.Failed || span.Says != overLimit {
		t.Errorf("over stdio: %+v", span)
	}
}

func TestASubscriptionOverHTTPEndsItsSpanWhenTheClientLeaves(t *testing.T) {
	spans := tracetest.Record(t)
	gone, leave := context.WithCancel(context.Background())
	leave()
	if said := post(gone, NewPosts()); !strings.Contains(said, "acknowledged") {
		t.Fatal(said)
	}
	if span := spans.One("subscriptions/listen"); span.Failed {
		t.Errorf("%+v", span)
	}
}

func TestACallWhoseClientHasGoneEndsItsSpan(t *testing.T) {
	spans := tracetest.Record(t)
	c := &conversation{ // no call can begin, and nobody is there to wait for one
		server: &Server{}, ctx: context.Background(), slots: make(chan struct{}), broken: make(chan struct{}),
	}
	close(c.broken)
	_, span := telemetry.Start(c.ctx, "tools/call", telemetry.Server)
	c.callTool(c.server, span, "1", nil)
	if span := spans.One("tools/call"); !span.Failed || span.Says != "error.type=cancelled" {
		t.Errorf("%+v", span)
	}
}
