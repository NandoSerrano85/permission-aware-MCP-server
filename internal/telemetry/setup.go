package telemetry

import (
	"context"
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

// How long the last spans may take to be sent once the server has stopped serving. A
// collector that does not answer must not keep it from ending. Only a test changes it.
var flushWithin = 5 * time.Second

// ConfigError means tracing was asked for and cannot be set up. The message says why.
type ConfigError string

func (e ConfigError) Error() string { return string(e) }

// SetUp turns tracing on as TICKET_MCP_TRACING says. What it returns sends the spans that
// are left and turns tracing off again: it is for when the server stops. console is where
// spans go in console mode, which over stdio must not be standard output.
func SetUp(getenv func(string) string, console io.Writer, log *slog.Logger) (stop func(), err error) {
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
	batch, err := get.batches()
	if err != nil {
		return nil, err
	}
	ending := func() {}
	var exporter sdk.SpanExporter
	if mode == "otlp" {
		to, problem := get.collector()
		if problem != nil {
			return nil, problem
		}
		if name, asked := get.either("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "OTEL_EXPORTER_OTLP_PROTOCOL"); asked != "" && asked != "http/protobuf" {
			log.Warn("spans are sent as http/protobuf, whatever "+name+" says", "asked", domain.Truncate(asked, 40))
		}
		ending = to.ended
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
	// The host, the user and the command line are left out. The library adds what
	// OTEL_RESOURCE_ATTRIBUTES names, which the operator chose to send.
	described, err := resource.New(context.Background(), resource.WithTelemetrySDK(),
		resource.WithAttributes(attribute.String("service.name", name),
			attribute.String("service.version", domain.Version)))
	if err != nil {
		return nil, ConfigError("tracing cannot be set up: " + Kind(err))
	}
	count := &tally{log: log, room: int64(batch.room)}
	// What the library itself finds wrong, such as part of OTEL_RESOURCE_ATTRIBUTES.
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { count.warn("tracing", "error", err) }))
	provider := sdk.NewTracerProvider(sdk.WithResource(described), sdk.WithSampler(sampler),
		sdk.WithSpanProcessor(entrance{sdk.NewBatchSpanProcessor(exit{exporter, count},
			sdk.WithBatchTimeout(batch.every), sdk.WithExportTimeout(batch.within),
			sdk.WithMaxQueueSize(batch.room), sdk.WithMaxExportBatchSize(batch.most)), count}))
	before := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	log.Info("tracing on", "mode", mode)
	return sync.OnceFunc(func() {
		otel.SetTracerProvider(before)
		ending()
		limit, cancel := context.WithTimeout(context.Background(), flushWithin)
		defer cancel()
		err := provider.Shutdown(limit)
		count.lost()
		if left := count.waiting.Load() + count.sending.Load(); err != nil || left > 0 {
			count.warn("the last spans were not sent", "spans", left)
		}
		count.over.Store(true)
	}), nil
}
