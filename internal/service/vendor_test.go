package service_test

// What the service makes of a ticketing system's own rules, and of a write that went
// otherwise than it should.

import (
	"context"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// ruled is a ticketing system with rules of its own, which are asked at the preview.
type ruled struct {
	ports.TicketBackend
	note, change error
	asked        []domain.Change
}

func (r *ruled) CheckNote(string) error { return r.note }

func (r *ruled) CheckChange(_ context.Context, _ domain.Ticket, change domain.Change) error {
	r.asked = append(r.asked, change)
	return r.change
}

// Nobody is asked to approve what the system could not store or do.
func TestTheSystemsOwnRulesAreAskedAtThePreview(t *testing.T) {
	for name, c := range map[string]struct {
		system  ruled
		note    string
		state   *string
		message string
		outcome string
	}{
		"a note that it cannot keep as it is": {ruled{note: domain.InvalidInput("the note holds {noformat}")}, "x", nil,
			"the note holds {noformat}", "denied"},
		"a change that it cannot make": {ruled{change: ports.ChangeRefused("this transition needs the field Resolution")}, "x",
			ptr("In Progress"), "this transition needs the field Resolution", "error"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			c.system.TicketBackend = w.backend
			w.backend = &c.system
			_, err := w.service("alice").PreviewChange("INC0010001", &c.note, c.state)
			refused(t, err, c.message)
			if last := w.last(); last.Outcome != c.outcome || !strings.Contains(last.Detail, c.message) {
				t.Error(last)
			}
			if n := w.count("pending"); n != 0 {
				t.Errorf("%d changes wait for approval", n)
			}
		})
	}
	// A refusal by scope says nothing of what the system would do: it is not asked.
	w := newWorld(t)
	system := &ruled{TicketBackend: w.backend, change: ports.ChangeRefused("it says no")}
	w.backend = system
	_, err := w.service("alice").PreviewChange("INC0010001", nil, ptr("Closed"))
	refused(t, err, "not permitted")
	if len(system.asked) != 0 {
		t.Error("it was asked about", system.asked)
	}
}

// What was approved under one scope file is not written under a narrower one.
func TestScopeIsCheckedAgainAtTheCommit(t *testing.T) {
	for name, c := range map[string]struct {
		narrow  func(*domain.UserScope)
		message string
	}{
		"a state taken away": {func(s *domain.UserScope) { s.MaySetStates = []string{"Resolved"} }, "not permitted: "},
		"notes taken away":   {func(s *domain.UserScope) { s.MayAddWorkNotes = false }, "not permitted: "},
		"the group taken away": {func(s *domain.UserScope) { s.AssignmentGroups = []string{"Network"} },
			"ticket not found, or outside your scope"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			changeID, token := w.approved(ptr("In Progress"))
			scope := w.policy.Users["alice"]
			c.narrow(&scope)
			w.policy.Users["alice"] = scope
			_, err := w.commit(changeID, token)
			refused(t, err, c.message)
			if w.last().Outcome != "denied" || len(w.fake.Notes("INC0010001")) != 0 {
				t.Error(w.last(), w.fake.Notes("INC0010001"))
			}
			if pending := w.pending(changeID); pending.UsedAt != nil {
				t.Error("the approval was used up")
			}
		})
	}
}

// exposed is a re-read that finds the note where the customer can read it.
func exposed(state string) func(domain.Ticket, string) (*domain.AfterWrite, error) {
	return func(ticket domain.Ticket, _ string) (*domain.AfterWrite, error) {
		ticket.State = state
		return &domain.AfterWrite{Ticket: ticket, Exposed: true}, nil
	}
}

func TestANoteThatReachedTheCustomerIsReportedAndNotOfferedAgain(t *testing.T) {
	const loud = "THE WORK NOTE WAS POSTED WHERE THE CUSTOMER CAN READ IT"
	// The system says that all is well, and then that the transition after the note failed.
	for name, system := range map[string]faulty{
		"after a success": {read: exposed("In Progress")},
		"after an error":  {read: exposed("New"), update: fails("ticketing system returned HTTP 500")},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			system.TicketBackend = w.backend
			w.backend = system
			changeID, token := w.approved(ptr("In Progress"))
			_, err := w.commit(changeID, token)
			first := refused(t, err, loud, "do not propose the change again")
			if strings.Contains(first, "no trace") {
				t.Error(first)
			}
			if last := w.last(); last.Outcome != "mismatch" || !strings.Contains(last.Detail, loud) {
				t.Error(last)
			}
			_, err = w.commit(changeID, token)
			if again := refused(t, err); again != first {
				t.Errorf("%q\nand first %q", again, first)
			}
		})
	}
}

// halfWritten has added the note, and was then told to wait before the transition.
func halfWritten(b ports.TicketBackend) func(domain.Ticket, domain.Change) (domain.Ticket, error) {
	return func(ticket domain.Ticket, change domain.Change) (domain.Ticket, error) {
		change.State = nil
		if _, err := b.UpdateTicket(context.Background(), ticket, change); err != nil {
			return ticket, err
		}
		return ticket, &ports.HalfWrittenError{Message: "the note was added, and the state was not set", RetryAfter: 30}
	}
}

func TestAHalfWrittenChangeIsSaidToBeAndHoldsTheAccount(t *testing.T) {
	w := newWorld(t)
	inner := w.backend
	w.backend = faulty{TicketBackend: inner, update: halfWritten(inner)}
	changeID, token := w.approved(ptr("In Progress"))
	_, err := w.commit(changeID, token)
	refused(t, err, "not confirmed", "its state is 'New', not 'In Progress'")
	if w.last().Outcome != "mismatch" {
		t.Error(w.last())
	}
	refused(t, w.get(w.service("bob")), "asked for a pause; try again in 30 seconds")

	// Nor is it called unknown when the ticket cannot be read again.
	w = newWorld(t)
	w.backend = faulty{TicketBackend: w.backend, update: halfWritten(w.backend), read: unreadable}
	changeID, token = w.approved(ptr("In Progress"))
	_, err = w.commit(changeID, token)
	said := refused(t, err, "the note was added, and the state was not set", "could not be read again to confirm it",
		"Check the ticket before proposing the change again")
	if last := w.last(); strings.Contains(said, "unknown") || last.Outcome != "error" || !strings.Contains(last.Detail, "half written") {
		t.Error(said, last)
	}
}
