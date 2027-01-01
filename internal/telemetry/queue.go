package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"

	sdk "go.opentelemetry.io/otel/sdk/trace"
)

// tally counts the spans between a call and the collector, so that the log can say when
// some were lost. The library drops them without a word when its queue is full. Here they
// are counted in front of that queue and dropped before it overflows.
type tally struct {
	log                       *slog.Logger
	room                      int64 // how many may wait
	waiting, sending, dropped atomic.Int64
	over                      atomic.Bool // the server has stopped, and what comes later is not logged
}

func (t *tally) warn(message string, about ...any) {
	if !t.over.Load() {
		t.log.Warn(message, about...)
	}
}

// entrance is where ended spans go in.
type entrance struct {
	sdk.SpanProcessor
	*tally
}

// OnEnd takes a span to be sent, if there is room. It never waits.
func (e entrance) OnEnd(span sdk.ReadOnlySpan) {
	if e.waiting.Add(1) > e.room {
		e.waiting.Add(-1)
		e.dropped.Add(1)
		return
	}
	e.SpanProcessor.OnEnd(span)
}

// exit is where they go out.
type exit struct {
	sdk.SpanExporter
	*tally
}

// ExportSpans sends a batch. What goes wrong is logged here: it costs no call, and the
// library would do no more with it.
func (e exit) ExportSpans(ctx context.Context, spans []sdk.ReadOnlySpan) error {
	all := int64(len(spans))
	e.sending.Store(all)
	e.waiting.Add(-all)
	err := e.SpanExporter.ExportSpans(ctx, spans)
	e.sending.Store(0)
	if err != nil {
		why := Kind(err)
		var known *unsent
		if errors.As(err, &known) {
			why = known.why
			if known.spans > 0 {
				all = min(all, known.spans)
			}
		}
		message := "spans were not sent"
		if known != nil && known.doubt {
			message = "spans may not have been sent"
		}
		e.warn(message, "spans", all, "reason", why)
	}
	e.lost()
	return nil
}

// lost logs how many spans were dropped since it was last asked.
func (t *tally) lost() {
	if dropped := t.dropped.Swap(0); dropped > 0 {
		t.warn("spans were dropped: more ended than could be sent in time", "spans", dropped)
	}
}
