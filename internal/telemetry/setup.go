package telemetry

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/sdk/resource"
	sdk "go.opentelemetry.io/otel/sdk/trace"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// Setting is the variable that turns tracing on.
const Setting = "TICKET_MCP_TRACING"

// times are the two that only a test changes.
type times struct {
	// How long the last spans may take to be sent once the server has stopped serving. A
	// collector that does not answer must not keep it from ending.
	flush time.Duration
	// How long the collector is first left alone when it is busy or cannot be reached.
	again time.Duration
}

// ConfigError means tracing was asked for and cannot be set up. The message says why.
type ConfigError string

func (e ConfigError) Error() string { return string(e) }

// SetUp turns tracing on as TICKET_MCP_TRACING says. What it returns sends the spans that
// are left and turns tracing off again: it is for when the server stops. console is where
// spans go in console mode, which over stdio must not be standard output.
func SetUp(getenv func(string) string, console io.Writer, log *slog.Logger) (stop func(), err error) {
	return setUp(getenv, console, log, times{flush: 5 * time.Second, again: time.Second})
}

func setUp(getenv func(string) string, console io.Writer, log *slog.Logger, within times) (stop func(), err error) {
	mode := domain.Lower(domain.Strip(getenv(Setting)))
	if mode == "" || mode == "off" {
		return func() {}, nil
	}
	if mode != "otlp" && mode != "console" {
		return nil, ConfigError(Setting + " must be one of: off, otlp, console")
	}
	if strings.EqualFold(strings.TrimSpace(getenv("OTEL_SDK_DISABLED")), "true") {
		log.Warn("tracing stays off: OTEL_SDK_DISABLED is true", "mode", mode)
		return func() {}, nil
	}
	get := settings(getenv)
	sampler, err := get.sampler()
	if err != nil {
		return nil, err
	}
	if err := get.limits(); err != nil {
		return nil, err
	}
	batch, err := get.batches()
	if err != nil {
		return nil, err
	}
	ending := func() {}
	var exporter sdk.SpanExporter
	if mode == "otlp" {
		to, problem := get.collector(batch.within)
		if problem != nil {
			return nil, problem
		}
		if name, asked := get.either("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "OTEL_EXPORTER_OTLP_PROTOCOL"); asked != "" && asked != "http/protobuf" {
			log.Warn("spans are sent as http/protobuf, whatever " + name + " says")
		}
		if get.inClear() {
			log.Warn("what OTEL_EXPORTER_OTLP_HEADERS holds is sent to the collector over http, where others can read it")
		}
		to.first, ending = within.again, to.ended
		exporter, err = otlptrace.New(context.Background(), to)
	} else {
		exporter, err = stdouttrace.New(stdouttrace.WithWriter(console))
	}
	if err != nil {
		return nil, ConfigError("tracing cannot be set up: " + Kind(err))
	}
	name := getenv("OTEL_SERVICE_NAME")
	if name == "" {
		name = "ticket-mcp"
	}
	// The host, the user and the command line are left out. WithService is a random id of this
	// process. Then comes what OTEL_RESOURCE_ATTRIBUTES names, which the operator chose to send.
	described, err := resource.New(context.Background(), resource.WithService(), resource.WithTelemetrySDK(), resource.WithFromEnv(),
		resource.WithAttributes(attribute.String("service.name", name),
			attribute.String("service.version", domain.Version)))
	// A part of that variable that cannot be read is left out. The library reads it again
	// below, and says so then.
	if err != nil && !errors.Is(err, resource.ErrPartialResource) {
		return nil, ConfigError("tracing cannot be set up: " + Kind(err))
	}
	count := &tally{log: log, room: int64(batch.room)}
	// What the library itself finds wrong, such as part of OTEL_RESOURCE_ATTRIBUTES.
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { count.warn("tracing", "error", err) }))
	provider := sdk.NewTracerProvider(sdk.WithResource(described), sdk.WithSampler(sampler),
		sdk.WithSpanProcessor(entrance{sdk.NewBatchSpanProcessor(exit{exporter, count},
			// The collector has its own limits on how long a batch may take.
			sdk.WithBatchTimeout(batch.every), sdk.WithExportTimeout(0),
			sdk.WithMaxQueueSize(batch.room), sdk.WithMaxExportBatchSize(batch.most)), count}))
	before := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	log.Info("tracing on", "mode", mode)
	return sync.OnceFunc(func() {
		otel.SetTracerProvider(before)
		ending()
		limit, cancel := context.WithTimeout(context.Background(), within.flush)
		defer cancel()
		err := provider.Shutdown(limit)
		count.lost()
		if left := count.waiting.Load() + count.sending.Load(); err != nil || left > 0 {
			count.warn("the last spans were not sent", "spans", left)
		}
		count.over.Store(true)
	}), nil
}
