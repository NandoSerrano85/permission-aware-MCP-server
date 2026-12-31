// Package telemetry is OpenTelemetry tracing: off by default, and never a copy of the data.
//
// What a span may hold is decided here and in the few places that call this package: the
// names of methods and tools the server has, outcomes, the change id, the risk, counts,
// HTTP methods, routes and status codes, and the random session id with the sequence number
// of each audit entry the call wrote. Never the arguments, ticket text, work notes, tokens,
// user names, an error's message, a URL's query or the ticketing system's address. The
// audit log is the one place that says who did what; a trace says which entries to read.
//
// The span a piece of work belongs to is in its context.Context, and nothing else is: no
// call is cut short because the context it was given ends.
package telemetry

import (
	"context"
	"fmt"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const scope = "ticketmcp"

// The kinds of span there are.
const (
	Internal = trace.SpanKindInternal
	Server   = trace.SpanKindServer // a request that came in
	Client   = trace.SpanKindClient // one that went out
)

// Attribute is one name and value of a span or an event.
type Attribute = attribute.KeyValue

// Text is an attribute.
func Text(name, value string) Attribute { return attribute.String(name, value) }

// Number is an attribute.
func Number(name string, value int) Attribute { return attribute.Int(name, value) }

// Seconds is an attribute.
func Seconds(name string, value float64) Attribute { return attribute.Float64(name, value) }

// Flag is an attribute.
func Flag(name string, value bool) Attribute { return attribute.Bool(name, value) }

// Span is a piece of work that has begun. End must be called.
type Span struct{ span trace.Span }

// Start begins a span under the one in ctx, and returns the context for what is under it.
func Start(ctx context.Context, name string, kind trace.SpanKind, attributes ...Attribute) (context.Context, Span) {
	// Asked for each time: the provider is set once the settings have been read.
	tracer := otel.GetTracerProvider().Tracer(scope, trace.WithInstrumentationVersion(domain.Version))
	ctx, span := tracer.Start(ctx, name, trace.WithSpanKind(kind), trace.WithAttributes(attributes...))
	return ctx, Span{span}
}

// Set sets attributes.
func (s Span) Set(attributes ...Attribute) { s.span.SetAttributes(attributes...) }

// Fail marks the span failed, with a short word for how and never a message, which may
// hold the caller's data.
func (s Span) Fail(errorType string) {
	s.span.SetAttributes(attribute.String("error.type", errorType))
	s.span.SetStatus(codes.Error, "")
}

// End ends the span.
func (s Span) End() { s.span.End() }

// Close ends the span of a function that is returning err: failed, with the kind of error,
// if there is one.
func (s Span) Close(err error) {
	if err != nil {
		s.Fail(Kind(err))
	}
	s.End()
}

// Crashed ends the span of a function that is panicking, and lets it go on. It does nothing
// when there is no panic. It must be deferred.
func (s Span) Crashed() {
	if crash := recover(); crash != nil {
		s.Fail("panic")
		s.End()
		panic(crash)
	}
}

// Kind is the name of an error's type, which holds nothing anybody wrote.
func Kind(err error) string {
	name := fmt.Sprintf("%T", err)
	return name[strings.LastIndexByte(name, '.')+1:]
}

// Annotate sets attributes on the span ctx is in, if it is in one.
func Annotate(ctx context.Context, attributes ...Attribute) {
	trace.SpanFromContext(ctx).SetAttributes(attributes...)
}

// Event adds an event to the span ctx is in, if it is in one.
func Event(ctx context.Context, name string, attributes ...Attribute) {
	trace.SpanFromContext(ctx).AddEvent(name, trace.WithAttributes(attributes...))
}

// From is ctx in the trace that a caller's traceparent names, so that a span begun in it is
// under the caller's own. It is ctx itself when there is none or it is malformed. The
// tracestate that may come with it is not asked for: it is text of the caller's choosing,
// for whoever is called next, and this server passes no trace on.
func From(ctx context.Context, traceparent string) context.Context {
	found := propagation.TraceContext{}.Extract(context.Background(), propagation.MapCarrier{"traceparent": traceparent})
	caller := trace.SpanContextFromContext(found)
	if !caller.IsValid() {
		return ctx
	}
	return trace.ContextWithRemoteSpanContext(ctx, caller)
}
