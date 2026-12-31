// Package tracetest keeps the spans a test makes, to look at. It is for tests alone.
package tracetest

import (
	"fmt"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdk "go.opentelemetry.io/otel/sdk/trace"
	kept "go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// Span is one that has ended.
type Span struct {
	Name, Kind        string
	Trace, ID, Parent string
	Says              string // its attributes, in the order of their names: a=1 b=two
	Events            []string
	Failed            bool
	Description       string // of its status: never anything
}

// Spans are the ones a test has ended.
type Spans struct {
	t    testing.TB
	kept *kept.InMemoryExporter
}

// Record turns tracing on until the test ends. No test that uses it may run beside another.
func Record(t testing.TB) *Spans {
	t.Helper()
	exporter := kept.NewInMemoryExporter()
	before := otel.GetTracerProvider()
	otel.SetTracerProvider(sdk.NewTracerProvider(sdk.WithSyncer(exporter), sdk.WithSampler(sdk.ParentBased(sdk.AlwaysSample()))))
	t.Cleanup(func() { otel.SetTracerProvider(before) })
	return &Spans{t, exporter}
}

func said(attributes []attribute.KeyValue) string {
	set := attribute.NewSet(attributes...) // which sorts them
	var parts []string
	for _, one := range set.ToSlice() {
		parts = append(parts, fmt.Sprintf("%s=%v", one.Key, one.Value.AsInterface()))
	}
	return strings.Join(parts, " ")
}

// All is every span ended so far, in the order they ended.
func (s *Spans) All() []Span {
	var all []Span
	for _, one := range s.kept.GetSpans() {
		span := Span{
			Name: one.Name, Kind: one.SpanKind.String(), Says: said(one.Attributes),
			Trace: one.SpanContext.TraceID().String(), ID: one.SpanContext.SpanID().String(), Parent: one.Parent.SpanID().String(),
			Failed: one.Status.Code == codes.Error, Description: one.Status.Description,
		}
		for _, event := range one.Events {
			span.Events = append(span.Events, strings.TrimSpace(event.Name+" "+said(event.Attributes)))
		}
		all = append(all, span)
	}
	return all
}

// Named is the spans of that name.
func (s *Spans) Named(name string) []Span {
	var found []Span
	for _, span := range s.All() {
		if span.Name == name {
			found = append(found, span)
		}
	}
	return found
}

// One is the only span of that name.
func (s *Spans) One(name string) Span {
	s.t.Helper()
	found := s.Named(name)
	if len(found) != 1 {
		s.t.Fatalf("%d spans named %q, of\n%s", len(found), name, s)
	}
	return found[0]
}

// String is all that the spans hold.
func (s *Spans) String() string {
	var out strings.Builder
	for _, one := range s.kept.GetSpans() {
		fmt.Fprintf(&out, "%+v %+v %s %v %+v %+v\n", one.Name, one.SpanContext, said(one.Attributes), one.Events, one.Links, one.Status)
	}
	return out.String()
}

// Hold fails the test if any of the words is in a span.
func (s *Spans) Hold(none ...string) {
	s.t.Helper()
	all := s.String()
	for _, word := range none {
		if strings.Contains(all, word) {
			s.t.Errorf("%q is in a span:\n%s", word, all)
		}
	}
}
