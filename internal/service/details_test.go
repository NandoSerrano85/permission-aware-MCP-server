package service_test

// What the audit log says of a call, and when what is kept is deleted.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// said requires the last audit entry to have this outcome and detail.
func (w *world) said(outcome, detail string) {
	w.t.Helper()
	if last := w.last(); last.Outcome != outcome || last.Detail != detail {
		w.t.Errorf("the log says %s, %q\nand not %s, %q", last.Outcome, last.Detail, outcome, detail)
	}
}

func TestTheLogSaysWhyACommitWasRefused(t *testing.T) {
	w := newWorld(t)
	w.policy.Users["carla"] = w.policy.Users["alice"]
	changeID, token := w.approved(nil)
	_, err := w.service("carla").CommitChange(changeID, token)
	refused(t, err, "unknown change id")
	w.said("refused", "change belongs to 'alice', not 'carla'")
	_, err = w.commit(changeID, "not-the-token")
	refused(t, err, domain.TokenRefused)
	w.said("refused", "approval token does not match")
	w.now += float64(w.policy.Limits.ApprovalTokenMinutes * 60)
	_, err = w.commit(changeID, token)
	refused(t, err, domain.TokenRefused)
	w.said("refused", "approval token expired")
	w.now += float64(w.policy.Limits.PendingChangeMinutes * 60)
	_, err = w.commit(changeID, token)
	refused(t, err, "this change has expired")
	w.said("refused", "pending change expired")
}

func TestTheLogSaysWhyACursorWasRefusedAndWhereAPageStarted(t *testing.T) {
	w := newWorld(t)
	w.tickets(mixed(12)...)
	found, err := w.search("alice", "acquisition", 2, "")
	must(t, err)
	w.said("allowed", "2 returned, cursor issued for position 2")
	cursor := text(t, found, "next_cursor")
	_, err = w.search("alice", "acquisition", 2, cursor)
	must(t, err)
	w.said("allowed", "2 returned from position 2, cursor issued for position 4")
	_, err = w.search("alice", "acquis", 2, cursor)
	refused(t, err, "belongs to a different search")
	w.said("refused", "cursor was issued for a different search term")
	w.now += float64(w.policy.Limits.SearchCursorMinutes * 60)
	_, err = w.search("alice", "acquisition", 2, cursor)
	refused(t, err, "expired")
	w.said("refused", "cursor expired")
}

// unfiltered has visible tickets and then hidden ones, and returns both.
type unfiltered struct {
	ports.TicketBackend
	tickets []domain.Ticket
	calls   int
}

func (u *unfiltered) SearchTickets(_ context.Context, _ string, limit int, _ []string, offset int) ([]domain.Ticket, error) {
	u.calls++
	from := min(offset, len(u.tickets))
	return u.tickets[from:min(from+limit, len(u.tickets))], nil
}

// However many hidden tickets a careless system returns, one call asks it a few times at
// most, and the next page goes on behind them.
func TestASearchThatMeetsOnlyHiddenTicketsStopsAndGoesOnFromThere(t *testing.T) {
	w := newWorld(t)
	site := &unfiltered{TicketBackend: w.backend}
	for n := range 65 {
		group := "Network"
		if n < 5 {
			group = "Service Desk"
		}
		site.tickets = append(site.tickets, ticket(n, group))
	}
	w.backend = site
	cursor, seen := "", 0
	for page, c := range []struct {
		returned, calls int
		detail          string
	}{
		{5, 5, "5 returned, 25 dropped: outside the user's scope, cursor issued for position 30"},
		{0, 5, "0 returned from position 30, 30 dropped: outside the user's scope, cursor issued for position 60"},
		{0, 1, "0 returned from position 60, 5 dropped: outside the user's scope"},
	} {
		site.calls = 0
		found, err := w.search("alice", "acquisition", 5, cursor)
		must(t, err)
		seen += len(numbers(t, found))
		if len(numbers(t, found)) != c.returned || site.calls != c.calls {
			t.Errorf("page %d: %d tickets in %d calls", page, len(numbers(t, found)), site.calls)
		}
		w.said("allowed", c.detail)
		if cursor = text(t, found, "next_cursor"); (cursor == "") != (page == 2) {
			t.Fatalf("page %d: cursor %q", page, cursor)
		}
	}
	if seen != 5 {
		t.Error(seen)
	}
}

func TestAThrottledWriteIsLoggedAndItsRefusalKept(t *testing.T) {
	w := newWorld(t)
	changeID, token := w.approved(nil)
	w.backend = &throttling{TicketBackend: w.backend}
	_, err := w.commit(changeID, token)
	first := refused(t, err, "nothing was written", "Wait 30 seconds")
	if last := w.last(); last.Outcome != "error" || !strings.HasPrefix(last.Detail, changeID+" on INC0010001: ") ||
		!strings.HasSuffix(last.Detail, "; nothing written; account held for 30 s") {
		t.Error(last)
	}
	refused(t, w.get(w.service("bob")), "asked for a pause")
	w.said("denied", "account held by the ticketing system's Retry-After, 30 s left")
	// Asked again once the pause is over, the same commit gets the same answer.
	w.now += 30
	_, err = w.commit(changeID, token)
	if again := refused(t, err); again != first {
		t.Errorf("%q\nand first %q", again, first)
	}
	w.said("repeated", changeID+" repeated: returned the first commit's outcome, wrote nothing")
}

func TestAThrottledReadBackHoldsTheAccountAndConfirmsNothing(t *testing.T) {
	w := newWorld(t)
	changeID, token := w.approved(nil)
	w.backend = faulty{TicketBackend: w.backend, read: func(domain.Ticket, string) (*domain.AfterWrite, error) {
		return nil, &ports.RateLimitedError{RetryAfter: 30}
	}}
	result, err := w.commit(changeID, token)
	must(t, err)
	if text(t, result, "written") != "true" || text(t, result, "confirmed") != "false" || len(w.fake.Notes("INC0010001")) != 1 {
		t.Error(domain.Result.Encode(result))
	}
	refused(t, w.get(w.service("bob")), "asked for a pause; try again in 30 seconds")
}

func TestWhatIsKeptIsDeletedOnTime(t *testing.T) {
	w := newWorld(t)
	w.now = 10 * domain.ReviewRetention
	w.cursor("acquisition")
	expires := w.now + float64(w.policy.Limits.SearchCursorMinutes*60)
	for _, c := range []struct {
		at   float64
		left int
	}{{expires + 3600, 2}, {expires + 3601, 2}} { // each search adds one, and the second deletes the first
		w.now = c.at
		_, err := w.search("alice", "acquisition", 2, "")
		must(t, err)
		if got := w.count("cursors"); got != c.left {
			t.Errorf("%d cursors, %v seconds after the first expired", got, c.at-expires)
		}
	}
	for i, age := range []float64{domain.ReviewRetention + 1, domain.ReviewRetention - 1} {
		must(t, w.state.NoteShown(fmt.Sprintf("chg_%d", i), "carol", "terminal", "normal", 10, w.now-age))
	}
	w.tickets(ticket(1, "Service Desk"))
	_, err := w.service("alice").PreviewChange("INC0000001", ptr("x"), nil)
	must(t, err)
	reviews, err := w.state.Reviews(0, "")
	must(t, err)
	if len(reviews) != 1 || reviews[0].ChangeID != "chg_1" {
		t.Errorf("%+v", reviews)
	}
}
