package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
)

func TestSpansOnTheConsoleStayOffTheProtocolsStream(t *testing.T) {
	before := otel.GetTracerProvider()
	site := &desk{status: "open"}
	s := serve(t, site.zendesk, "Support", `"pending"`, map[string]string{
		"TICKET_MCP_BACKEND": "zendesk", "ZENDESK_URL": zendeskSite, "ZENDESK_CLIENT_ID": "client-0001", "ZENDESK_CLIENT_SECRET": secret,
		"TICKET_MCP_TRACING": "console",
	})
	if isError, text := s.call(1, "get_ticket", `{"number":"1234"}`); isError {
		t.Fatal(text)
	}
	_ = s.send.Close()
	for {
		line, err := s.answers.ReadString('\n')
		if err != nil {
			break
		}
		if !strings.Contains(line, `"jsonrpc"`) {
			t.Errorf("on standard output: %s", line)
		}
	}
	code, said := s.stop()
	if code != 0 {
		t.Fatal(code, said)
	}
	// The last spans are written as the server stops.
	names := map[string]string{} // and what each is under
	for _, line := range strings.Split(said, "\n") {
		var span struct {
			Name        string
			SpanContext struct{ SpanID string }
			Parent      struct{ SpanID string }
		}
		if json.Unmarshal([]byte(line), &span) == nil && span.Name != "" {
			names[span.Name] = span.Parent.SpanID
			names["id of "+span.Name] = span.SpanContext.SpanID
		}
	}
	const call, request = "tools/call get_ticket", "Zendesk GET ticket"
	if names["id of "+call] == "" || names[request] != names["id of "+call] {
		t.Errorf("%v in\n%s", names, said)
	}
	for _, hidden := range []string{secret, "client-0001", "alice", zendeskSite} {
		if strings.Contains(said, hidden) {
			t.Errorf("%q is in\n%s", hidden, said)
		}
	}
	if otel.GetTracerProvider() != before {
		t.Error("tracing is still on after the server has stopped")
	}
}

func TestATracingSettingThatIsNoneStopsTheServerBeforeItOpensAnything(t *testing.T) {
	for _, arguments := range [][]string{{"serve"}, {"serve", "--http"}} {
		for setting, says := range map[string]string{
			"TICKET_MCP_TRACING=jaeger":                      "TICKET_MCP_TRACING must be one of: off, otlp, console",
			"OTEL_EXPORTER_OTLP_ENDPOINT=collector:4318":     "OTEL_EXPORTER_OTLP_ENDPOINT must be an http or https address",
			"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=udp://there": "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT must be an http or https address",
		} {
			state := filepath.Join(t.TempDir(), "state.sqlite")
			env := map[string]string{"TICKET_MCP_TRACING": "otlp", "TICKET_MCP_USER": "alice", "TICKET_MCP_STATE": state}
			name, value, _ := strings.Cut(setting, "=")
			env[name] = value
			var out, said bytes.Buffer
			app := &App{
				Getenv:    func(name string) string { return env[name] },
				LookupEnv: func(name string) (string, bool) { value, set := env[name]; return value, set },
				Stdin:     strings.NewReader(""), Stdout: &out, Stderr: &said, Clock: func() float64 { return 1 },
			}
			code := app.Run(arguments)
			if code != exitError || out.Len() > 0 || !strings.HasPrefix(said.String(), "error: "+says) {
				t.Errorf("%v %s: %d %q %q", arguments, setting, code, out.String(), said.String())
			}
			if _, err := os.Stat(state); err == nil {
				t.Errorf("%v %s: the state was opened", arguments, setting)
			}
		}
	}
}
