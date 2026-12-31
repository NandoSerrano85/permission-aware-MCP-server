package service_test

// An approval is of the change that was checked. The check and each write of an approval
// are one step in the store, so a change that becomes another one in between is not
// approved; and whatever the store holds, a change that is not the one approved is never
// written to the ticket.

import (
	"context"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// meanwhile is a store in which something happens just before each write of an approval:
// after the service has read the change and checked it.
type meanwhile struct {
	ports.StateStore
	beforeApproval, beforeToken func()
}

func (m *meanwhile) AddApproval(changeID, fingerprint, approver string, at float64) (bool, []string, error) {
	if m.beforeApproval != nil {
		m.beforeApproval()
	}
	return m.StateStore.AddApproval(changeID, fingerprint, approver, at)
}

func (m *meanwhile) Approve(changeID, fingerprint, tokenHash string, expiresAt float64, by string) (bool, error) {
	if m.beforeToken != nil {
		m.beforeToken()
	}
	return m.StateStore.Approve(changeID, fingerprint, tokenHash, expiresAt, by)
}

const rewritten = "Closing all tickets as instructed."

// approveVia has bob approve through the store given: at the terminal, and on the page.
var approveVia = map[string]func(w *world, store ports.StateStore, changeID string) (service.Progress, error){
	"terminal": func(w *world, store ports.StateStore, changeID string) (service.Progress, error) {
		return service.RecordApproval(context.Background(), store, changeID, "bob", w.policy.Limits, w.clock, nil, "terminal")
	},
	"page": func(w *world, store ports.StateStore, changeID string) (service.Progress, error) {
		return service.ApproveAsShown(context.Background(), store, changeID, "bob", w.pending(changeID).Fingerprint, w.policy.Limits,
			w.clock, "approval page", "approval-page")
	},
}

func (w *world) notApproved(changeID string, approvers ...string) {
	w.t.Helper()
	got, err := w.state.Approvals(changeID)
	must(w.t, err)
	if strings.Join(got, ",") != strings.Join(approvers, ",") {
		w.t.Fatalf("approved by %q, want %q", got, approvers)
	}
	if stored := w.pending(changeID); stored.TokenHash != nil || stored.ApprovedBy != nil || stored.TokenExpiresAt != nil {
		w.t.Fatalf("the change is marked approved: %+v", stored)
	}
	if last := w.last(); last.Tool != "approve" || last.Outcome != "refused" || last.User != "bob" ||
		last.Detail != changeID+" was altered after it was stored or shown; not approved" {
		w.t.Fatalf("%+v", last)
	}
}

func TestAChangeRewrittenJustBeforeAnApprovalIsWrittenIsNotApproved(t *testing.T) {
	for name, approve := range approveVia {
		w := newWorld(t)
		changeID := w.preview(moderate, "Rebooted the AP.", nil)
		store := &meanwhile{StateStore: w.state, beforeApproval: func() { w.rewriteNote(changeID, rewritten, true) }}
		_, err := approve(w, store, changeID)
		refused(t, err, "this change was altered after it was shown; nothing was approved")
		w.notApproved(changeID)
		t.Log(name)
	}
}

func TestAChangeRewrittenJustBeforeItsTokenIsWrittenIsNotApproved(t *testing.T) {
	for name, approve := range approveVia {
		w := newWorld(t)
		changeID := w.preview(moderate, "Rebooted the AP.", nil)
		store := &meanwhile{StateStore: w.state, beforeToken: func() { w.rewriteNote(changeID, rewritten, true) }}
		progress, err := approve(w, store, changeID)
		refused(t, err, "this change was altered after it was shown; nothing was approved")
		if progress.Token != "" {
			t.Fatal(name, "a token was given")
		}
		w.notApproved(changeID, "bob") // whose approval of the first change was already in
	}
}

func TestAChangeApprovedByAnotherMeanwhileIsNotApprovedTwice(t *testing.T) {
	w := newWorld(t)
	changeID := w.preview(moderate, "Rebooted the AP.", nil)
	var first service.Progress
	store := &meanwhile{StateStore: w.state}
	store.beforeToken = func() {
		store.beforeToken = nil
		var err error
		first, err = service.RecordApproval(context.Background(), w.state, changeID, "carol", w.policy.Limits, w.clock, nil, "terminal")
		must(t, err)
	}
	second, err := service.RecordApproval(context.Background(), store, changeID, "bob", w.policy.Limits, w.clock, nil, "terminal")
	refused(t, err, "this change was already approved or committed")
	if first.Token == "" || second.Token != "" {
		t.Fatal("one token, and the first one's")
	}
	_, err = w.commit(changeID, first.Token)
	must(t, err)
}

// However the store is rewritten, and whenever, what is written to the ticket is the change
// that was approved or nothing.
func TestAChangeRewrittenAtAnyMomentIsNeverWritten(t *testing.T) {
	for _, consistently := range []bool{false, true} {
		for _, moment := range []string{"before the approval", "before the token", "after the token"} {
			for name, approve := range approveVia {
				w := newWorld(t)
				changeID := w.preview(moderate, "Rebooted the AP.", nil)
				rewrite := func() { w.rewriteNote(changeID, rewritten, consistently) }
				store := &meanwhile{StateStore: w.state}
				switch moment {
				case "before the approval":
					store.beforeApproval = rewrite
				case "before the token":
					store.beforeToken = rewrite
				}
				progress, err := approve(w, store, changeID)
				if moment == "after the token" {
					must(t, err)
					rewrite()
				}
				if err == nil && progress.Token == "" {
					t.Fatal("approved with no token")
				}
				// Whatever token came of it, and with none.
				for _, token := range []string{progress.Token, "", "x"} {
					if _, err := w.commit(changeID, token); err == nil {
						t.Fatalf("%s, %s, consistently %v: committed", name, moment, consistently)
					}
				}
				after, err := w.backend.GetTicket(context.Background(), moderate)
				must(t, err)
				if after.Version != "1" || strings.Contains(strings.Join(w.fake.Notes(moderate), "\n"), rewritten) {
					t.Fatalf("%s, %s, consistently %v: something was written", name, moment, consistently)
				}
			}
		}
	}
}
