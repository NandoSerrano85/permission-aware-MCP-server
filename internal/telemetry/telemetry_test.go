package telemetry_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	span.Close(&mistake{canary})
	_, fine := telemetry.Start(context.Background(), "fine", telemetry.Internal)
	fine.Close(nil)
	if work := spans.One("work"); !work.Failed || work.Description != "" || work.Events != nil || work.Says != "error.type=mistake" {
		t.Errorf("%+v", work)
	}
	if done := spans.One("fine"); done.Failed || done.Says != "" {
		t.Errorf("%+v", done)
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
		defer span.Crashed()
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
	// A caller that does not sample its trace is not traced.
	_, unsampled := telemetry.Start(telemetry.From(outer, traceparent[:53]+"00"), "unsampled", telemetry.Server)
	unsampled.End()
	if len(spans.Named("unsampled")) != 0 {
		t.Error("a trace its caller does not sample was recorded")
	}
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
	console, said = &logs{}, &logs{}
	stop, err = telemetry.SetUp(env(settings), console, slog.New(slog.NewTextHandler(said, nil)))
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

func TestWhatTracingCannotBeSetUpWithIsRefused(t *testing.T) {
	const addresses = " must be an http or https address, with no user name and no query; " +
		"credentials go in OTEL_EXPORTER_OTLP_HEADERS"
	for _, c := range []struct {
		settings map[string]string
		says     string
	}{
		{map[string]string{"TICKET_MCP_TRACING": "jaeger"}, "TICKET_MCP_TRACING must be one of: off, otlp, console"},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": canary + ":4318"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "grpc://" + canary}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://" + canary + "@collector"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector?key=" + canary}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://\x7f"}, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT" + addresses},
	} {
		if c.settings["TICKET_MCP_TRACING"] == "" {
			c.settings["TICKET_MCP_TRACING"] = "otlp"
		}
		_, _, _, err := setUp(c.settings)
		var refused telemetry.ConfigError
		if !errors.As(err, &refused) || err.Error() != c.says {
			t.Errorf("%v: %v", c.settings, err)
		}
	}
}

func TestSpansAreSentWhereTheSettingsSay(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{} // by path
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Encoding") == "gzip" {
			unpacked, err := gzip.NewReader(bytes.NewReader(body))
			if err == nil {
				body, _ = io.ReadAll(unpacked)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		got[r.URL.Path] = string(body)
	}))
	defer collector.Close()
	for path, settings := range map[string]map[string]string{
		"/v1/traces":      {"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL},
		"/base/v1/traces": {"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL + "/base/"},
		"/exactly/here":   {"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": collector.URL + "/exactly/here", "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:1"},
	} {
		settings["TICKET_MCP_TRACING"], settings["OTEL_SERVICE_NAME"] = " OTLP ", "tickets-east"
		stop, _, said, err := setUp(settings)
		if err != nil {
			t.Fatal(err)
		}
		_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
		span.End()
		stop()
		mu.Lock()
		for _, want := range []string{"work", "tickets-east", "ticketmcp", "0.3.0"} {
			if !strings.Contains(got[path], want) {
				t.Errorf("%s: %q was not sent there; the log says %s", path, want, said)
			}
		}
		mu.Unlock()
		if !strings.Contains(said.String(), "tracing on") {
			t.Errorf("the log does not say that it is on: %s", said)
		}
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

func TestACollectorThatDoesNotAnswerCostsNoCallAndDoesNotKeepTheServer(t *testing.T) {
	telemetry.FlushWithin(t, 300*time.Millisecond)
	release := make(chan struct{})
	collector := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer collector.Close()
	defer close(release)
	stop, _, said, err := setUp(map[string]string{"TICKET_MCP_TRACING": "otlp", "OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL})
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	for range 5000 { // more than wait to be sent
		_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
		span.End()
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("making spans waited %s for the collector", took)
	}
	began = time.Now()
	stop()
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("stopping took %s", took)
	}
	if !strings.Contains(said.String(), "the last spans were not sent") {
		t.Errorf("the log says %s", said)
	}
}
