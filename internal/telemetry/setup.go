package telemetry

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/sdk/resource"
	sdk "go.opentelemetry.io/otel/sdk/trace"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// Setting is the variable that turns tracing on.
const Setting = "TICKET_MCP_TRACING"

const (
	endpointVariable = "OTEL_EXPORTER_OTLP_ENDPOINT"
	tracesVariable   = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	defaultEndpoint  = "http://localhost:4318"
)

// How long the last spans may take to be sent once the server has stopped serving. A
// collector that does not answer must not keep it from ending. Only a test changes it.
var flushWithin = 5 * time.Second

// ConfigError means tracing was asked for and cannot be set up. The message says why.
type ConfigError string

func (e ConfigError) Error() string { return string(e) }

// SetUp turns tracing on as TICKET_MCP_TRACING says. What it returns sends the spans that
// are left and turns tracing off again: it is for when the server stops. console is where
// spans go in console mode, which over stdio must not be standard output.
//
// The exporter reads the other standard OTEL_* variables itself, from the environment.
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
	var exporter sdk.SpanExporter
	if mode == "otlp" {
		address, problem := endpoint(getenv)
		if problem != nil {
			return nil, problem
		}
		exporter, err = otlptracehttp.New(context.Background(), otlptracehttp.WithEndpointURL(address))
	} else {
		exporter, err = stdouttrace.New(stdouttrace.WithWriter(console))
	}
	if err != nil {
		return nil, ConfigError("tracing cannot be set up: " + err.Error())
	}
	name := getenv("OTEL_SERVICE_NAME")
	if name == "" {
		name = "ticket-mcp"
	}
	// The host, the user and the command line are left out: the library would add them.
	described, err := resource.New(context.Background(), resource.WithFromEnv(), resource.WithTelemetrySDK(),
		resource.WithAttributes(attribute.String("service.name", name),
			attribute.String("service.version", domain.Version)))
	if err != nil {
		log.Warn("part of OTEL_RESOURCE_ATTRIBUTES cannot be read", "error", err)
	}
	// What goes wrong with sending is logged, and costs no call: spans wait in a queue of
	// limited length, and those that do not fit are dropped.
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { log.Warn("tracing", "error", err) }))
	provider := sdk.NewTracerProvider(sdk.WithBatcher(exporter), sdk.WithResource(described))
	before := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	log.Info("tracing on", "mode", mode)
	return func() {
		otel.SetTracerProvider(before)
		limit, cancel := context.WithTimeout(context.Background(), flushWithin)
		defer cancel()
		if err := provider.Shutdown(limit); err != nil {
			log.Warn("the last spans were not sent", "error", err)
		}
	}, nil
}

// endpoint is where spans are sent: the address for traces as it is, or the one for every
// signal with the path for traces after it. The library sends to its default address when it
// cannot read one, and drops a user name in one without a word, so both are refused here.
func endpoint(getenv func(string) string) (string, error) {
	name, path := tracesVariable, ""
	given := strings.TrimSpace(getenv(name))
	if given == "" {
		name, path = endpointVariable, "/v1/traces"
		if given = strings.TrimSpace(getenv(name)); given == "" {
			given = defaultEndpoint
		}
	}
	address, err := url.Parse(given)
	if err != nil || (address.Scheme != "http" && address.Scheme != "https") || address.Host == "" ||
		address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return "", ConfigError(name + " must be an http or https address, with no user name and no query; " +
			"credentials go in OTEL_EXPORTER_OTLP_HEADERS")
	}
	return strings.TrimSuffix(given, "/") + path, nil
}
