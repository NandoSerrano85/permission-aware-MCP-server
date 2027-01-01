package service_test

// What the service puts in a trace, as tests/test_tracing.py tests the Python server's.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry/tracetest"
)

const canary = "CANARY7731"

// traced does something in a span of its own and returns the span.
func traced(t *testing.T, spans *tracetest.Spans, do func(ctx context.Context)) tracetest.Span {
	t.Helper()
	ctx, span := telemetry.Start(context.Background(), t.Name(), telemetry.Server)
	do(ctx)
	span.End()
	all := spans.Named(t.Name())
	return all[len(all)-1]
}

func equalText(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestACallsSpanNamesItsAuditEntry(t *testing.T) {
	w, spans := newWorld(t), tracetest.Record(t)
	span := traced(t, spans, func(ctx context.Context) {
		_, err := w.service("alice").In(ctx).GetTicket(moderate)
		must(t, err)
	})
	equalText(t, span.Says, "ticketmcp.outcome=allowed ticketmcp.session=s-alice")
	equalText(t, strings.Join(span.Events, "; "),
		fmt.Sprintf("ticketmcp.audit ticketmcp.audit.seq=%d ticketmcp.outcome=allowed", w.last().Seq))
	// One user's calls run side by side: what one does is never in another's trace.
	alice := w.service("alice")
	other := traced(t, spans, func(ctx context.Context) {
		alice.In(ctx)
		_, err := alice.GetTicket(moderate)
		must(t, err)
	})
	equalText(t, other.Says, "")
}

func TestPreviewCommitAndApprovalSpansCarryTheChange(t *testing.T) {
	w, spans := newWorld(t), tracetest.Record(t)
	var id string
	span := traced(t, spans, func(ctx context.Context) {
		result, err := w.service("alice").In(ctx).PreviewChange(moderate, ptr("Note "+canary+"."), nil)
		must(t, err)
		id = text(t, result, "change_id")
	})
	equalText(t, span.Says, "ticketmcp.approvals_needed=1 ticketmcp.change_id="+id+
		" ticketmcp.outcome=previewed ticketmcp.risk=normal ticketmcp.session=s-alice")

	w.show(id, "carol", "terminal")
	w.now += 0.25
	var token string
	above := traced(t, spans, func(ctx context.Context) {
		var err error
		token, err = service.Approve(ctx, w.state, id, "carol", w.policy.Limits, w.clock)
		must(t, err)
	})
	approval := spans.One("ticketmcp approve")
	equalText(t, approval.Says, "ticketmcp.approvals=1 ticketmcp.approvals_needed=1 ticketmcp.approved=true "+
		"ticketmcp.change_id="+id+" ticketmcp.decision_quick=true ticketmcp.decision_seconds=0.25")
	if approval.Failed || approval.Parent != above.ID || approval.Kind != "internal" {
		t.Errorf("%+v", approval)
	}

	span = traced(t, spans, func(ctx context.Context) {
		_, err := w.service("alice").In(ctx).CommitChange(id, token)
		must(t, err)
	})
	equalText(t, span.Says, "ticketmcp.change_id="+id+" ticketmcp.outcome=committed ticketmcp.session=s-alice")
	if len(span.Events) != 2 { // that it began, and how it ended
		t.Errorf("%v", span.Events)
	}

	// An id that names no change is the caller's own text.
	span = traced(t, spans, func(ctx context.Context) {
		_, err := w.service("alice").In(ctx).CommitChange("chg_"+canary, canary)
		refused(t, err)
	})
	equalText(t, span.Says, "ticketmcp.outcome=refused ticketmcp.session=s-alice")
	spans.Hold(canary, token, "carol", "Wi-Fi", moderate)
}

func TestAnApprovalThatIsNotTheLastSaysSo(t *testing.T) {
	w, spans := newWorld(t), tracetest.Record(t)
	w.rules()
	id, _ := w.highRisk()
	_, err := w.record(id, "bob")
	must(t, err)
	equalText(t, spans.One("ticketmcp approve").Says, "ticketmcp.approvals=1 ticketmcp.approvals_needed=2 "+
		"ticketmcp.approved=false ticketmcp.change_id="+id)
}

func TestAFailedApprovalNamesNoChange(t *testing.T) {
	w, spans := newWorld(t), tracetest.Record(t)
	_, err := service.Approve(context.Background(), w.state, "chg_"+canary, "carol", w.policy.Limits, w.clock)
	refused(t, err)
	if failed := spans.One("ticketmcp approve"); !failed.Failed || failed.Says != "error.type=ApprovalError" || failed.Events != nil {
		t.Errorf("%+v", failed)
	}
	spans.Hold(canary, "carol")
}

func TestAnAutomaticApprovalIsMarkedAndIsNotTimed(t *testing.T) {
	w, spans := newWorld(t), tracetest.Record(t)
	w.rules()
	w.auto(true)
	var id string
	span := traced(t, spans, func(ctx context.Context) {
		result, err := w.service("alice").In(ctx).PreviewChange(lowPriority, ptr("Sent the user a link."), nil)
		must(t, err)
		id = text(t, result, "change_id")
	})
	equalText(t, span.Says, "ticketmcp.approvals_needed=1 ticketmcp.auto_approved=true ticketmcp.change_id="+id+
		" ticketmcp.outcome=previewed ticketmcp.risk=low ticketmcp.session=s-alice")
	approval := spans.One("ticketmcp approve")
	if approval.Parent != span.ID || strings.Contains(approval.Says, "decision") {
		t.Errorf("%+v", approval)
	}
}

func TestAnAlertOfRubberStampingIsAnEvent(t *testing.T) {
	w, spans := newWorld(t), tracetest.Record(t)
	w.policy.Limits.CallsPerMinute = 1000
	for range 30 {
		id := w.preview(moderate, "Rebooted the AP.", nil)
		w.show(id, "carol", "terminal")
		w.now += 0.1
		_, err := service.Approve(context.Background(), w.state, id, "carol", w.policy.Limits, w.clock)
		must(t, err)
	}
	var told []string
	for _, span := range spans.Named("ticketmcp approve") {
		told = append(told, span.Events...)
	}
	if alerts := len(w.alerts()); alerts != 1 || len(told) != 1 || !strings.HasPrefix(told[0], "ticketmcp rubber-stamp signal ticketmcp.timed=") {
		t.Errorf("%d alerts, and %v", alerts, told)
	}
	spans.Hold("carol")
}

// busy is a ticketing system that asks for a pause.
type busy struct{ ports.TicketBackend }

func (busy) GetTicket(context.Context, string) (*domain.Ticket, error) {
	return nil, &ports.RateLimitedError{RetryAfter: 41.5}
}

func TestAPauseTheTicketingSystemAsksForIsAnEvent(t *testing.T) {
	w, spans := newWorld(t), tracetest.Record(t)
	w.backend = busy{w.backend}
	span := traced(t, spans, func(ctx context.Context) {
		_, err := w.service("alice").In(ctx).GetTicket(moderate)
		refused(t, err)
	})
	if len(span.Events) != 2 || span.Events[0] != "ticketmcp.rate_limited ticketmcp.hold_seconds=42" {
		t.Errorf("%v", span.Events)
	}
}

// follows keeps the contexts its calls came with.
type follows struct {
	ports.TicketBackend
	given []context.Context
}

func (f *follows) GetTicket(ctx context.Context, number string) (*domain.Ticket, error) {
	f.given = append(f.given, ctx)
	return f.TicketBackend.GetTicket(ctx, number)
}

func TestACallIsCarriedThroughWhateverBecomesOfWhoeverMadeIt(t *testing.T) {
	w, spans := newWorld(t), tracetest.Record(t)
	backend := &follows{TicketBackend: w.backend}
	w.backend = backend
	traced(t, spans, func(ctx context.Context) {
		gone, leave := context.WithCancel(ctx)
		leave()
		_, err := w.service("alice").In(gone).GetTicket(moderate)
		must(t, err)
	})
	if len(backend.given) != 1 || backend.given[0].Err() != nil || backend.given[0].Done() != nil {
		t.Error("the call to the ticketing system would end with the client's request")
	}
}

// broken is a state store whose every method panics.
type broken struct{ ports.StateStore }

func TestAnApprovalThatPanicsIsMarked(t *testing.T) {
	spans := tracetest.Record(t)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic did not go on")
			}
		}()
		_, _ = service.RecordApproval(context.Background(), broken{}, "chg_x", "carol", domain.Limits{}, func() float64 { return 1 }, nil, "cli")
	}()
	if span := spans.One("ticketmcp approve"); !span.Failed || span.Says != "error.type=panic" {
		t.Errorf("%+v", span)
	}
}
