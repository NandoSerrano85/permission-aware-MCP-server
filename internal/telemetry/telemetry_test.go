package telemetry_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry/tracetest"
)

const (
	canary      = "CANARY7731"
	traceID     = "0af7651916cd43dd8448eb211c80319c"
	traceparent = "00-" + traceID + "-b7ad6b7169203331-01"
)

type mistake struct{ text string }

func (m *mistake) Error() string { return m.text }

func TestAnErrorIsRecordedByItsTypeNeverItsMessage(t *testing.T) {
	spans := tracetest.Record(t)
	_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
	var err error = &mistake{canary}
	span.Done(&err)
	err = nil
	for _, none := range []*error{nil, &err} {
		_, fine := telemetry.Start(context.Background(), "fine", telemetry.Internal)
		fine.Done(none)
	}
	if work := spans.One("work"); !work.Failed || work.Description != "" || work.Events != nil || work.Says != "error.type=mistake" {
		t.Errorf("%+v", work)
	}
	for _, done := range spans.Named("fine") {
		if done.Failed || done.Says != "" {
			t.Errorf("%+v", done)
		}
	}
	spans.Hold(canary)
	if got := telemetry.Kind(errors.New(canary)); got != "errorString" {
		t.Error(got)
	}
}

func TestAPanicEndsItsSpanAndGoesOn(t *testing.T) {
	spans := tracetest.Record(t)
	func() {
		defer func() {
			if got := recover(); got != canary {
				t.Errorf("it went on as %v", got)
			}
		}()
		_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
		var err error
		defer span.Done(&err)
		panic(canary)
	}()
	if work := spans.One("work"); !work.Failed || work.Says != "error.type=panic" {
		t.Errorf("%+v", work)
	}
	spans.Hold(canary)
}

func TestAMissingOrMalformedTraceContextIsIgnored(t *testing.T) {
	spans := tracetest.Record(t)
	outer, around := telemetry.Start(context.Background(), "outer", telemetry.Internal)
	defer around.End()
	for _, given := range []string{"", "garbage", canary, strings.ToUpper(traceparent), "00-" + strings.Repeat("0", 32) + "-b7ad6b7169203331-01",
		"ff" + traceparent[2:], traceparent + "-" + canary, " " + traceparent} {
		if telemetry.From(outer, given) != outer {
			t.Errorf("%q was taken for a trace context", given)
		}
	}
	_, span := telemetry.Start(telemetry.From(outer, traceparent), "work", telemetry.Server)
	span.End()
	if work := spans.One("work"); work.Trace != traceID || work.Parent != "b7ad6b7169203331" {
		t.Errorf("%+v", work)
	}
	spans.Hold(canary)
}

func env(settings map[string]string) func(string) string {
	return func(name string) string { return settings[name] }
}

// logs is a log that may be written to from several goroutines.
type logs struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *logs) Write(data []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(data)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func setUp(settings map[string]string) (stop func(), console, said *logs, err error) {
	return setUpWithin(settings, 5*time.Second, time.Second) // as SetUp
}

// setUpWithin has other times for the last spans, and before the first new try.
func setUpWithin(settings map[string]string, flush, again time.Duration) (stop func(), console, said *logs, err error) {
	console, said = &logs{}, &logs{}
	stop, err = telemetry.SetUpWithin(env(settings), console, slog.New(slog.NewTextHandler(said, nil)), flush, again)
	return stop, console, said, err
}

func TestTracingIsOffUnlessAskedFor(t *testing.T) {
	before := otel.GetTracerProvider()
	for _, settings := range []map[string]string{
		{}, {"TICKET_MCP_TRACING": "off"}, {"TICKET_MCP_TRACING": " OFF\n"},
		{"TICKET_MCP_TRACING": "otlp", "OTEL_SDK_DISABLED": "True"},
		// An address alone does not turn it on.
		{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:1"},
	} {
		stop, _, _, err := setUp(settings)
		if err != nil {
			t.Fatal(settings, err)
		}
		if otel.GetTracerProvider() != before {
			t.Errorf("%v turned it on", settings)
		}
		stop()
	}
}

func TestTheConsoleIsWhereItIsToldToBe(t *testing.T) {
	stop, console, _, err := setUp(map[string]string{"TICKET_MCP_TRACING": "console"})
	if err != nil {
		t.Fatal(err)
	}
	_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
	span.End()
	stop()
	if !strings.Contains(console.String(), `"work"`) || !strings.Contains(console.String(), "ticket-mcp") {
		t.Error(console)
	}
}
