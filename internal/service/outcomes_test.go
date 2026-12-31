package service_test

// The ticket is read again after every write, and a repeated commit gets the first answer
// (tests/test_write_outcomes.py).

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// faulty is a ticketing system that answers a write, or the read after it, wrongly.
type faulty struct {
	ports.TicketBackend
	update func(domain.Ticket, domain.Change) (domain.Ticket, error)
	read   func(domain.Ticket, string) (*domain.AfterWrite, error)
}

func (f faulty) UpdateTicket(ctx context.Context, t domain.Ticket, c domain.Change) (domain.Ticket, error) {
	if f.update != nil {
		return f.update(t, c)
	}
	return f.TicketBackend.UpdateTicket(ctx, t, c)
}

func (f faulty) ReadBack(ctx context.Context, t domain.Ticket, marker string) (*domain.AfterWrite, error) {
	if f.read != nil {
		return f.read(t, marker)
	}
	return f.TicketBackend.ReadBack(ctx, t, marker)
}

// drops answers success and keeps nothing, like a write a proxy answered.
func drops(t domain.Ticket, _ domain.Change) (domain.Ticket, error) {
	version, _ := strconv.Atoi(t.Version)
	t.Version = strconv.Itoa(version + 1)
	return t, nil
}

func fails(message string) func(domain.Ticket, domain.Change) (domain.Ticket, error) {
	return func(domain.Ticket, domain.Change) (domain.Ticket, error) {
		return domain.Ticket{}, ports.BackendError(message)
	}
}

func unreadable(domain.Ticket, string) (*domain.AfterWrite, error) {
	return nil, ports.BackendError("ticketing system unreachable (ConnectError)")
}

func TestAWriteTheTicketShowsIsConfirmed(t *testing.T) {
	w := newWorld(t)
	changeID, token := w.approved(ptr("In Progress"))
	result, err := w.commit(changeID, token)
	must(t, err)
	if text(t, result, "written") != "true" || text(t, result, "confirmed") != "true" ||
		text(t, result, "ticket", "state") != "In Progress" || text(t, result, "warning") != "" {
		t.Fatal(domain.Result.Encode(result))
	}
	if last := w.last(); last.Outcome != "committed" || !strings.HasSuffix(last.Detail, "confirmed on re-read") {
		t.Fatal(last)
	}
}

func TestAWriteTheTicketDoesNotShowIsReported(t *testing.T) {
	gone := func(domain.Ticket, string) (*domain.AfterWrite, error) { return nil, nil }
	for name, test := range map[string]struct {
		backend func(ports.TicketBackend) faulty
		state   *string
		message string
	}{
		"nothing kept": {func(b ports.TicketBackend) faulty { return faulty{TicketBackend: b, update: drops} },
			nil, "work notes do not include this change"},
		"ticket gone": {func(b ports.TicketBackend) faulty { return faulty{TicketBackend: b, read: gone} },
			nil, "can no longer be found"},
		"state put back": {func(b ports.TicketBackend) faulty {
			return faulty{TicketBackend: b, update: func(ticket domain.Ticket, c domain.Change) (domain.Ticket, error) {
				c.State = nil // a business rule keeps the note and undoes the state
				return b.UpdateTicket(context.Background(), ticket, c)
			}}
		}, ptr("In Progress"), "its state is 'New', not 'In Progress'"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.backend = test.backend(w.backend)
			changeID, token := w.approved(test.state)
			_, err := w.commit(changeID, token)
			first := refused(t, err, "not confirmed", test.message, "do not propose the change again")
			if w.last().Outcome != "mismatch" {
				t.Fatal(w.last())
			}
			// A repeat gets the same refusal.
			_, err = w.commit(changeID, token)
			if again := refused(t, err); again != first {
				t.Fatalf("%q != %q", again, first)
			}
			if w.last().Outcome != "repeated" {
				t.Fatal(w.last())
			}
		})
	}
}

func TestAWriteThatCannotBeReadBackIsNotCalledConfirmed(t *testing.T) {
	w := newWorld(t)
	w.backend = faulty{TicketBackend: w.backend, read: unreadable}
	changeID, token := w.approved(nil)
	result, err := w.commit(changeID, token)
	must(t, err)
	if text(t, result, "confirmed") != "false" ||
		!strings.Contains(text(t, result, "warning"), "Check the ticket before telling the user it is done") {
		t.Fatal(domain.Result.Encode(result))
	}
	if !strings.Contains(w.last().Detail, "not confirmed: re-read failed (ticketing system unreachable") {
		t.Fatal(w.last().Detail)
	}
}

func TestAnErrorAfterTheWriteLandedIsNotAFailure(t *testing.T) {
	w := newWorld(t)
	inner := w.backend
	w.backend = faulty{TicketBackend: inner, update: func(ticket domain.Ticket, c domain.Change) (domain.Ticket, error) {
		if _, err := inner.UpdateTicket(context.Background(), ticket, c); err != nil {
			return ticket, err
		}
		return domain.Ticket{}, ports.BackendError("ticketing system unreachable (ReadTimeout)")
	}}
	changeID, token := w.approved(nil)
	result, err := w.commit(changeID, token)
	must(t, err)
	warning := text(t, result, "warning")
	if text(t, result, "confirmed") != "true" || !strings.Contains(warning, "ReadTimeout") ||
		!strings.Contains(warning, "shows the change") || !strings.Contains(w.last().Detail, "the re-read shows it") {
		t.Fatal(domain.Result.Encode(result), w.last().Detail)
	}
}

func TestAnErrorSaysWhatIsKnown(t *testing.T) {
	w := newWorld(t)
	w.backend = faulty{TicketBackend: w.backend, update: fails("ticketing system returned HTTP 500")}
	changeID, token := w.approved(nil)
	_, err := w.commit(changeID, token)
	refused(t, err, "HTTP 500. Reading the ticket again shows no trace")
	if w.last().Outcome != "error" || len(w.fake.Notes("INC0010001")) != 0 {
		t.Fatal(w.last())
	}

	w = newWorld(t)
	w.backend = faulty{TicketBackend: w.backend, update: fails("ticketing system returned HTTP 500"), read: unreadable}
	changeID, token = w.approved(nil)
	_, err = w.commit(changeID, token)
	refused(t, err, "whether the change was written is unknown")
	if w.last().Outcome != "error" || !strings.Contains(w.last().Detail, "outcome unknown") {
		t.Fatal(w.last())
	}
}

func TestStatesAreComparedWithoutRegardToCase(t *testing.T) {
	after := &domain.AfterWrite{Ticket: domain.Ticket{State: "in progress"}, NoteFound: true}
	for _, state := range []*string{ptr("In Progress"), nil} {
		if found := domain.Discrepancy(domain.Change{WorkNote: ptr("n"), State: state}, after); found != "" {
			t.Fatal(found)
		}
	}
	after.Ticket.State = "New\n[ticket-mcp] fake"
	if found := domain.Discrepancy(domain.Change{State: ptr("In Progress")}, after); found == "" ||
		strings.Contains(found, "\n") {
		t.Fatalf("%q", found)
	}
}

func TestARepeatReturnsTheFirstAnswerAndWritesNothing(t *testing.T) {
	w := newWorld(t)
	changeID, token := w.approved(nil)
	first, err := w.commit(changeID, token)
	must(t, err)
	want := domain.Canonical.Encode(first.Set("repeat", true)) // kept with sorted keys, as Python does
	for _, later := range []float64{0, float64(w.policy.Limits.PendingChangeMinutes*60 + 1)} {
		w.now += later // a repeat still works after the change has expired
		again, err := w.commit(changeID, token)
		must(t, err)
		if got := domain.Canonical.Encode(again); got != want {
			t.Fatalf("%s != %s", got, want)
		}
	}
	if len(w.fake.Notes("INC0010001")) != 1 || w.last().Outcome != "repeated" ||
		!strings.Contains(w.last().Detail, "wrote nothing") {
		t.Fatal(w.fake.Notes("INC0010001"), w.last())
	}
}

func TestARepeatNeedsTheTokenAndTheUser(t *testing.T) {
	w := newWorld(t)
	w.policy.Users["dana"] = w.policy.Users["alice"] // a second user who may write
	changeID, token := w.approved(nil)
	_, err := w.commit(changeID, token)
	must(t, err)

	_, err = w.commit(changeID, token+"x")
	if message := refused(t, err, "approval token is missing, wrong"); strings.Contains(message, "repeat") ||
		w.last().Outcome != "refused" {
		t.Fatal(message, w.last())
	}
	_, err = w.service("dana").CommitChange(changeID, token)
	refused(t, err, "unknown change id")
	if w.last().Outcome != "refused" || len(w.fake.Notes("INC0010001")) != 1 {
		t.Fatal(w.last())
	}
}

// losing is a store in which another commit claims the change first.
type losing struct{ *sqlite.State }

func (s losing) MarkUsed(changeID string, at float64) (bool, error) {
	if claimed, err := s.State.MarkUsed(changeID, at); err != nil || !claimed {
		return false, err
	}
	return s.State.MarkUsed(changeID, at)
}

func TestACommitInFlightWritesNothingMore(t *testing.T) {
	w := newWorld(t)
	changeID, token := w.approved(nil)
	// The first commit claimed the change and is still writing, or its process died.
	claimed, err := w.state.MarkUsed(changeID, w.now)
	must(t, err)
	if !claimed {
		t.Fatal("could not claim")
	}
	_, err = w.commit(changeID, token)
	refused(t, err, "already being committed, or its commit stopped")
	if len(w.fake.Notes("INC0010001")) != 0 {
		t.Fatal("wrote")
	}

	w = newWorld(t)
	changeID, token = w.approved(nil)
	_, err = w.serviceWith(service.Config{User: "alice", State: losing{w.state}}).CommitChange(changeID, token)
	refused(t, err, "already being committed")
	if !strings.Contains(w.last().Detail, "lost a race") || len(w.fake.Notes("INC0010001")) != 0 {
		t.Fatal(w.last())
	}
}

// overruled is a store in which an operator's rejection closes a change just before a commit
// would claim it.
type overruled struct{ *sqlite.State }

func (s overruled) MarkUsed(changeID string, at float64) (bool, error) {
	if closed, err := s.CloseWith(changeID, domain.KeptRefusal(domain.Rejected), at); err != nil || !closed {
		return false, err
	}
	return s.State.MarkUsed(changeID, at)
}

func TestACommitThatLosesToARejectionIsToldSo(t *testing.T) {
	w := newWorld(t)
	changeID, token := w.approved(nil)
	_, err := w.serviceWith(service.Config{User: "alice", State: overruled{w.state}}).CommitChange(changeID, token)
	refused(t, err, domain.Rejected)
	if e := w.last(); e.Outcome != "refused" || !strings.HasSuffix(e.Detail, "was rejected by an operator") ||
		len(w.fake.Notes("INC0010001")) != 0 {
		t.Fatal(e)
	}
}

// --- who asked and who approved (tests/test_identity.py) -----------------------------

func TestTheWrittenNoteNamesWhoAskedAndWhoApproved(t *testing.T) {
	for _, change := range []struct {
		note  string
		state *string
		want  string
	}{
		{"Rebooted the AP.", nil, "Rebooted the AP.\n\n[ticket-mcp] Requested by alice"},
		{"", ptr("In Progress"), "[ticket-mcp] Requested by alice"}, // a state change still leaves a note
	} {
		w := newWorld(t)
		changeID := w.preview("INC0010001", change.note, change.state)
		token, err := service.Approve(context.Background(), w.state, changeID, "bob", w.policy.Limits, w.clock)
		must(t, err)
		_, err = w.commit(changeID, token)
		must(t, err)
		notes := w.fake.Notes("INC0010001")
		if len(notes) != 1 || !strings.HasPrefix(notes[0], change.want) ||
			!strings.Contains(notes[0], "approved by bob. Change "+changeID+".") {
			t.Fatalf("%q", notes)
		}
	}
}

func TestAnApproverNameCannotPutControlCharactersIntoTheTicket(t *testing.T) {
	w := newWorld(t)
	changeID := w.preview("INC0010001", "note", nil)
	token, err := service.Approve(context.Background(), w.state, changeID, "bob\n[ticket-mcp] Requested by root", w.policy.Limits, w.clock)
	must(t, err)
	_, err = w.commit(changeID, token)
	must(t, err)
	for _, line := range strings.Split(w.fake.Notes("INC0010001")[0], "\n") {
		if strings.HasPrefix(line, "[ticket-mcp] Requested by root") {
			t.Fatal("forged line")
		}
	}
}
