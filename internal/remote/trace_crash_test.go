package remote

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry/tracetest"
)

func TestARequestThatCrashesTheHandlerEndsItsSpan(t *testing.T) {
	const canary = "CANARY7731"
	spans := tracetest.Record(t)
	func() {
		defer func() {
			if recover() != canary { // the HTTP server's own handling of a crash is left as it is
				t.Error("the crash did not go on")
			}
		}()
		logged(slog.New(slog.DiscardHandler), httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp", nil), "/mcp",
			func(http.ResponseWriter, *http.Request) { panic(canary) })
	}()
	if span := spans.One("POST /mcp"); !span.Failed || span.Says != "error.type=panic http.request.method=POST http.route=/mcp" {
		t.Errorf("%+v", span)
	}
	spans.Hold(canary)
}
