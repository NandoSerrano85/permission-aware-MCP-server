package service_test

// What the service does with approval by push, whatever sends the pushes
// (tests/test_push_approvals.py): what a preview says of one, and which commits may come
// without a token.

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// pusher stands in for the pushes: it says how many operators it asked.
type pusher struct {
	asks    int
	changes []domain.PendingChange
	fails   bool
	secret  string
	order   *[]string
}

func (p *pusher) Send(pending domain.PendingChange) int {
	p.changes = append(p.changes, pending)
	if p.order != nil {
		*p.order = append(*p.order, "push")
	}
	if p.fails {
		panic("the pusher fell over")
	}
	return p.asks
}

func (p *pusher) ReleaseToken(changeID string) string { return p.secret + "release of " + changeID }

func (p *pusher) Released(pending domain.PendingChange) bool {
	return pending.TokenHash != nil &&
		*pending.TokenHash == domain.HashToken(p.ReleaseToken(pending.ChangeID), pending.Fingerprint)
}

// inOrder is a notifier that says when it was told.
type inOrder struct{ order *[]string }

func (n inOrder) AwaitingApproval(context.Context, domain.PendingChange) {
	*n.order = append(*n.order, "notifier")
}

func (w *world) pushing(p *pusher, user string) *service.Service {
	return w.serviceWith(service.Config{User: user, Push: p})
}

// released has bob approve a change on his own device.
func (w *world) released(p *pusher, changeID string) error {
	return service.ReleaseAsShown(context.Background(), w.state, changeID, "bob", w.pending(changeID).Fingerprint, w.policy.Limits,
		w.clock, "push", p.ReleaseToken(changeID))
}

var inProgress = ptr("In Progress")

func TestAPreviewSaysHowManyWereAskedOnTheirDevices(t *testing.T) {
	w := newWorld(t)
	var order []string
	p := &pusher{asks: 2, order: &order}
	result, err := w.serviceWith(service.Config{User: "alice", Push: p, Notifier: inOrder{&order}}).
		PreviewChange(moderate, nil, inProgress)
	must(t, err)
	if len(p.changes) != 1 || p.changes[0].Fingerprint != w.pending(text(t, result, "change_id")).Fingerprint {
		t.Fatalf("pushed %+v", p.changes)
	}
	if said := text(t, result, "next_step"); !strings.HasSuffix(said, "do not guess it. 2 operator(s) were also asked "+
		"on their own device. If their approval there completes it, no token is issued: commit with the change_id "+
		"alone once the user says it is approved.") {
		t.Errorf("said %q", said)
	}
	if sent, _ := result.Get("push_sent"); sent != 2 {
		t.Errorf("push_sent is %v", sent)
	}
	if strings.Join(order, ",") != "push,notifier" {
		t.Errorf("told in the order %q", order)
	}
	// Nobody could be asked: nothing is said of it.
	result, err = w.pushing(&pusher{}, "alice").PreviewChange(moderate, nil, inProgress)
	must(t, err)
	if _, given := result.Get("push_sent"); given || strings.Contains(text(t, result, "next_step"), "device") {
		t.Errorf("said %v", result)
	}
}

func TestNothingIsPushedThatAwaitsNobody(t *testing.T) {
	w := newWorld(t)
	p := &pusher{asks: 1}
	alice := w.pushing(p, "alice")
	_, err := alice.PreviewChange(moderate, nil, ptr("Closed"))
	refused(t, err)
	w.rules()
	w.auto(true)
	result, err := alice.PreviewChange(lowPriority, ptr("Sent the user a link."), nil)
	must(t, err)
	if text(t, result, "approval_token") == "" || len(p.changes) != 0 {
		t.Errorf("pushed %d changes: %v", len(p.changes), result)
	}
}

func TestAPushThatFailsCostsThePreviewNothing(t *testing.T) {
	w := newWorld(t)
	result, err := w.pushing(&pusher{asks: 1, fails: true}, "alice").PreviewChange(moderate, nil, inProgress)
	must(t, err)
	if _, given := result.Get("push_sent"); given || text(t, result, "change_id") == "" {
		t.Errorf("said %v", result)
	}
}

func TestAReleasedChangeIsCommittedByItsIDAlone(t *testing.T) {
	w := newWorld(t)
	p := &pusher{asks: 1}
	alice := w.pushing(p, "alice")
	result, err := alice.PreviewChange(moderate, nil, inProgress)
	must(t, err)
	changeID := text(t, result, "change_id")

	_, err = alice.CommitChange(changeID, "")
	refused(t, err, "refused: no operator has approved this change yet; commit again once one has")
	if e := w.last(); e.Outcome != "refused" || e.Detail != "no operator has approved this change" {
		t.Errorf("logged %+v", e)
	}
	must(t, w.released(p, changeID))
	if e := w.last(); e.Outcome != "approved" || e.User != "bob" || e.Session != "operator" {
		t.Errorf("logged %+v", e)
	}
	// Nobody else's change, and nothing to learn of it.
	w.policy.Users["erin"] = w.policy.Users["alice"]
	_, err = w.pushing(p, "erin").CommitChange(changeID, "")
	refused(t, err, "refused: unknown change id")
	// A token that is not one is still refused, released or not.
	_, err = alice.CommitChange(changeID, "guessed")
	refused(t, err, "refused: "+domain.TokenRefused)
	// Without push approvals, no commit comes without a token.
	plain := w.service("alice")
	if plain.ReleasesByPush() || !alice.ReleasesByPush() {
		t.Error("push approvals are taken for on, or off")
	}
	_, err = plain.CommitChange(changeID, "")
	refused(t, err, "refused: "+domain.TokenRefused)

	written, err := alice.CommitChange(changeID, "")
	must(t, err)
	if done, _ := written.Get("written"); done != true {
		t.Errorf("said %v", written)
	}
	again, err := alice.CommitChange(changeID, "")
	must(t, err)
	if repeat, _ := again.Get("repeat"); repeat != true {
		t.Errorf("a second commit said %v", again)
	}
}

// Whoever's session it is, one commit of a released change writes, however many come at once.
func TestAReleasedChangeIsWrittenOnceHoweverManyCommitItAtOnce(t *testing.T) {
	w := newWorld(t)
	p := &pusher{asks: 1}
	result, err := w.pushing(p, "alice").PreviewChange(moderate, ptr("Rebooted the AP."), inProgress)
	must(t, err)
	changeID := text(t, result, "change_id")
	must(t, w.released(p, changeID))
	w.policy.Limits.CallsPerMinute, w.policy.Limits.AllUsersCallsPerMinute = 1000, 1000
	const commits = 24
	var group sync.WaitGroup
	var first atomic.Int32
	for i := range commits {
		session := w.serviceWith(service.Config{User: "alice", Push: p, Session: fmt.Sprintf("s-%d", i)})
		group.Go(func() {
			written, err := session.CommitChange(changeID, "")
			if err != nil {
				if !strings.Contains(err.Error(), "already being committed") {
					t.Errorf("refused with %v", err)
				}
				return
			}
			if _, repeat := written.Get("repeat"); !repeat {
				first.Add(1)
			}
		})
	}
	group.Wait()
	if first.Load() != 1 || len(w.fake.Notes(moderate)) != 1 {
		t.Errorf("%d commits wrote, and the ticket has %d new notes", first.Load(), len(w.fake.Notes(moderate)))
	}
}

// What an operator can do about a change they approved and nobody has committed yet.
func TestAReleaseThatIsTakenBackIsNotCommitted(t *testing.T) {
	released := func(t *testing.T) (*world, *pusher, string) {
		w := newWorld(t)
		p := &pusher{asks: 1}
		result, err := w.pushing(p, "alice").PreviewChange(moderate, nil, inProgress)
		must(t, err)
		changeID := text(t, result, "change_id")
		must(t, w.released(p, changeID))
		return w, p, changeID
	}
	for _, mode := range []string{"read-only", "paused"} {
		w, p, changeID := released(t)
		_, err := service.SetMode(w.state, mode, "bob", w.clock)
		must(t, err)
		_, err = w.pushing(p, "alice").CommitChange(changeID, "")
		refused(t, err, mode)
	}
	w, p, changeID := released(t)
	_, err := w.pushing(&pusher{secret: "another "}, "alice").CommitChange(changeID, "")
	refused(t, err, "was not released by push") // the push client has a new secret
	_, err = w.service("alice").CommitChange(changeID, "")
	refused(t, err, domain.TokenRefused) // push approvals are switched off
	narrowed := *w.policy
	narrowed.Users = maps.Clone(w.policy.Users)
	narrowed.Users["alice"] = domain.UserScope{}
	w.policy = &narrowed
	_, err = w.pushing(p, "alice").CommitChange(changeID, "")
	refused(t, err) // she may no longer write
	if len(w.fake.Notes(moderate)) != 0 || w.pending(changeID).UsedAt != nil {
		t.Error("something was written")
	}
}

func TestACommitWithoutATokenIsToldWhyItIsNotReleased(t *testing.T) {
	const elsewhere = "refused: this change was not released by push; commit with the operator's token"
	w := newWorld(t)
	p := &pusher{asks: 1}
	alice := w.pushing(p, "alice")
	propose := func() string {
		result, err := alice.PreviewChange(moderate, nil, inProgress)
		must(t, err)
		return text(t, result, "change_id")
	}
	why := func(changeID, want string) {
		t.Helper()
		_, err := alice.CommitChange(changeID, "")
		if got := refused(t, err); got != want {
			t.Errorf("said %q, want %q", got, want)
		}
	}
	atTheTerminal, byPush := propose(), propose()
	typed, err := service.Approve(context.Background(), w.state, atTheTerminal, "bob", w.policy.Limits, w.clock)
	must(t, err)
	must(t, w.released(p, byPush))
	why(atTheTerminal, elsewhere)
	why("chg_nobodys", "refused: unknown change id")

	w.now += float64(w.policy.Limits.ApprovalTokenMinutes * 60)
	why(byPush, "refused: the approval has expired; request a new preview")
	why(atTheTerminal, elsewhere)
	w.now -= 1
	_, err = alice.CommitChange(atTheTerminal, typed)
	must(t, err)
	why(atTheTerminal, "refused: "+domain.TokenRefused) // written, by another token
	w.now += float64(w.policy.Limits.PendingChangeMinutes * 60)
	why(byPush, "refused: this change has expired; request a new preview")
}

func TestAReleasedChangeThatIsAlteredIsNotWritten(t *testing.T) {
	w := newWorld(t)
	p := &pusher{asks: 1}
	alice := w.pushing(p, "alice")
	result, err := alice.PreviewChange(moderate, nil, inProgress)
	must(t, err)
	changeID := text(t, result, "change_id")
	must(t, w.released(p, changeID))
	before, err := w.backend.GetTicket(context.Background(), moderate)
	must(t, err)
	w.sql("UPDATE pending SET work_note = 'slipped in' WHERE change_id = ?", changeID)
	_, err = alice.CommitChange(changeID, "")
	refused(t, err)
	// Nor with a fingerprint made to fit it, as the token was for the one approved.
	altered := w.pending(changeID)
	w.sql("UPDATE pending SET fingerprint = ? WHERE change_id = ?", domain.Fingerprint(altered.User,
		altered.TicketNumber, altered.TicketVersion, altered.Change, altered.ApprovalsNeeded), changeID)
	_, err = alice.CommitChange(changeID, "")
	refused(t, err, "was not released by push")
	after, err := w.backend.GetTicket(context.Background(), moderate)
	must(t, err)
	if after.State != before.State || after.Version != before.Version {
		t.Error("an altered change was written")
	}
}

func TestAChangeRejectedOnADeviceSaysSoWithOrWithoutAToken(t *testing.T) {
	w := newWorld(t)
	alice := w.pushing(&pusher{asks: 1}, "alice")
	result, err := alice.PreviewChange(moderate, nil, inProgress)
	must(t, err)
	changeID := text(t, result, "change_id")
	_, err = w.state.MarkUsed(changeID, w.now)
	must(t, err)
	_, err = w.state.RecordOutcome(changeID, domain.KeptRefusal(domain.Rejected))
	must(t, err)
	for _, given := range []string{"", "anything"} {
		_, err = alice.CommitChange(changeID, given)
		refused(t, err, "an operator rejected this change on their device")
	}
}

// What an operator was asked about is what is approved, and one that differs is refused
// under the push's own name.
func TestAReleaseIsOnlyOfTheChangeThatWasPushed(t *testing.T) {
	w := newWorld(t)
	p := &pusher{asks: 1}
	result, err := w.pushing(p, "alice").PreviewChange(moderate, nil, inProgress)
	must(t, err)
	changeID := text(t, result, "change_id")
	err = service.ReleaseAsShown(context.Background(), w.state, changeID, "bob", strings.Repeat("0", 64), w.policy.Limits, w.clock,
		"push", p.ReleaseToken(changeID))
	refused(t, err, "this change differs from the one you were shown")
	if e := w.last(); e.Session != "push" || e.Outcome != "refused" || e.User != "bob" ||
		e.Detail != "push: "+changeID+" differs from the change shown; not approved" {
		t.Errorf("logged %+v", e)
	}
	w.notReleased(p, changeID)
}

func (w *world) notReleased(p *pusher, changeID string) {
	w.t.Helper()
	if stored := w.pending(changeID); stored.TokenHash != nil || p.Released(stored) {
		w.t.Errorf("released: %+v", stored)
	}
}
