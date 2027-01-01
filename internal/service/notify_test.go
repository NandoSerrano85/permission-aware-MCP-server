package service_test

// Telling operators that a change awaits them (tests/test_slack.py: what the service does
// with a notifier, whatever the notifier is).

import (
	"context"
	"reflect"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

type told struct {
	changes []domain.PendingChange
	fails   bool
}

func (n *told) AwaitingApproval(_ context.Context, pending domain.PendingChange) {
	n.changes = append(n.changes, pending)
	if n.fails {
		panic("the notifier fell over, holding " + *pending.Change.WorkNote)
	}
}

func TestOperatorsAreToldOfTheChangeThatWasStored(t *testing.T) {
	w := newWorld(t)
	heard := &told{}
	result, err := w.serviceWith(service.Config{User: "alice", Notifier: heard}).
		PreviewChange(moderate, ptr("Rebooted the AP."), nil)
	must(t, err)
	if len(heard.changes) != 1 {
		t.Fatalf("told %d times", len(heard.changes))
	}
	// What operators are shown is what the store holds: the fingerprint an approval is checked against.
	if stored := w.pending(text(t, result, "change_id")); !reflect.DeepEqual(heard.changes[0], stored) {
		t.Errorf("told of\n%+v\nand the store holds\n%+v", heard.changes[0], stored)
	}
}

func TestOperatorsAreNotToldOfWhatDidNotBecomeAChange(t *testing.T) {
	w := newWorld(t)
	heard := &told{}
	alice := w.serviceWith(service.Config{User: "alice", Notifier: heard})
	// A change that is refused, and reads, tell nobody.
	_, err := alice.PreviewChange("INC0010099", ptr("x"), nil)
	refused(t, err)
	_, err = alice.PreviewChange(moderate, nil, ptr("Closed"))
	refused(t, err)
	_, err = alice.GetTicket(moderate)
	must(t, err)
	if len(heard.changes) != 0 {
		t.Fatalf("told of %d changes", len(heard.changes))
	}
	// And one that was approved automatically awaits nobody.
	w.rules()
	w.auto(true)
	result, err := alice.PreviewChange(lowPriority, ptr("Sent the user a link."), nil)
	must(t, err)
	if text(t, result, "approval_token") == "" {
		t.Fatal("the change was not approved automatically")
	}
	if len(heard.changes) != 0 {
		t.Errorf("operators were told of a change that awaits nobody")
	}
	// A commit tells nobody either.
	changeID, token := text(t, result, "change_id"), text(t, result, "approval_token")
	_, err = alice.CommitChange(changeID, token)
	must(t, err)
	if len(heard.changes) != 0 {
		t.Errorf("told %d times", len(heard.changes))
	}
}

func TestANotifierThatFailsCostsThePreviewNothing(t *testing.T) {
	w := newWorld(t)
	heard := &told{fails: true}
	result, err := w.serviceWith(service.Config{User: "alice", Notifier: heard}).
		PreviewChange(moderate, ptr("Rebooted the AP."), nil)
	must(t, err)
	changeID := text(t, result, "change_id")
	if len(heard.changes) != 1 || changeID == "" {
		t.Fatalf("told %d times of %q", len(heard.changes), changeID)
	}
	// The change is kept, logged as previewed, and can be approved and written as any other.
	if e := w.last(); e.Outcome != "previewed" {
		t.Errorf("logged as %q", e.Outcome)
	}
	token, err := service.Approve(context.Background(), w.state, changeID, "bob", w.policy.Limits, w.clock)
	must(t, err)
	_, err = w.commit(changeID, token)
	must(t, err)
}

// A tracker server's proposals are decided in the tracker's own inbox, and are not posted.
func TestATrackerProposalTellsNoNotifier(t *testing.T) {
	d := newDesk(t)
	heard := &told{}
	agent := service.New(service.Config{Tracker: d.tracker, Policy: d.policy, State: d.state, Clock: d.clock,
		User: "builder", Session: "s-builder", Notifier: heard})
	out, err := agent.ProposeChange(service.Proposed{Kind: "close", Issue: str(d.two), Reason: "It came up while I worked."})
	if err != nil {
		t.Fatal(err)
	}
	if field(t, out, "change_id") == "" || len(heard.changes) != 0 {
		t.Errorf("told of %d proposals", len(heard.changes))
	}
}
