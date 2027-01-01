package service_test

// Approval levels (tests/test_approval_levels.py) and review health (test_oversight.py).

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

func number(n int) json.Number { return json.Number(strconv.Itoa(n)) }

const moderate, lowPriority = "INC0010001", "INC0010002"

// rules adds an [approvals] section under which "On Hold" is high risk and the second
// sample ticket's priority is low.
func (w *world) rules() {
	w.t.Helper()
	found, err := w.backend.GetTicket(context.Background(), lowPriority)
	must(w.t, err)
	w.policy.Approvals = domain.RiskRules{HighRiskStates: []string{"On Hold"},
		LowRiskPriorities: []string{found.Priority}, HighRiskApprovers: 2}
}

func (w *world) record(changeID, approver string) (service.Progress, error) {
	return service.RecordApproval(context.Background(), w.state, changeID, approver, w.policy.Limits, w.clock, nil, "terminal")
}

func (w *world) highRisk() (string, domain.Object) {
	w.t.Helper()
	w.rules()
	preview, err := w.service("alice").PreviewChange(moderate, ptr("Waiting on the vendor."), ptr("On Hold"))
	must(w.t, err)
	return text(w.t, preview, "change_id"), preview
}

func TestAHighRiskChangeNeedsTwoDifferentOperators(t *testing.T) {
	w := newWorld(t)
	changeID, preview := w.highRisk()
	if text(t, preview, "risk") != domain.High || text(t, preview, "approvals_needed") != "2" ||
		text(t, preview, "approval_token") != "" ||
		!strings.Contains(text(t, preview, "next_step"), "2 different human operators, other than alice") {
		t.Fatal(domain.Result.Encode(preview))
	}
	first, err := w.record(changeID, "bob")
	must(t, err)
	if strings.Join(first.Approvers, ",") != "bob" || first.Needed != 2 || first.Token != "" {
		t.Fatal(first)
	}
	if shown := service.Describe(w.pending(changeID), []string{"bob"}); !strings.Contains(shown,
		"Risk        high: needs 2 different operators, not 'alice'; so far 'bob'") {
		t.Fatal(shown)
	}
	_, err = w.record(changeID, "bob")
	refused(t, err, "already approved this change")
	_, err = w.commit(changeID, "a guess")
	refused(t, err, "approval token is missing, wrong")
	if w.last().Detail != "no operator has approved this change" {
		t.Fatal(w.last())
	}
	w.now++
	second, err := w.record(changeID, "carol")
	must(t, err)
	if strings.Join(second.Approvers, ",") != "bob,carol" || second.Token == "" {
		t.Fatal(second)
	}
	_, err = w.record(changeID, "dave")
	refused(t, err, "already approved or committed")
	_, err = w.commit(changeID, second.Token)
	must(t, err)
	if notes := w.fake.Notes(moderate); !strings.Contains(notes[len(notes)-1], "approved by bob and carol.") {
		t.Fatal(notes)
	}
}

func TestTheRequesterCannotApproveAHighRiskChange(t *testing.T) {
	w := newWorld(t)
	changeID, _ := w.highRisk()
	_, err := w.record(changeID, "alice")
	refused(t, err, "you asked for this change")
	approvers, err := w.state.Approvals(changeID)
	must(t, err)
	if len(approvers) != 0 || w.last().User != "alice" || w.last().Outcome != "refused" {
		t.Fatal(approvers, w.last())
	}
	_, err = service.Approve(context.Background(), w.state, changeID, "bob", w.policy.Limits, w.clock)
	refused(t, err, "approval 1 of 2 recorded")
}

func TestLoweringTheNumberNeededInTheStoreBreaksTheChange(t *testing.T) {
	w := newWorld(t)
	changeID, _ := w.highRisk()
	w.sql("UPDATE pending SET approvals_needed = 1 WHERE change_id = ?", changeID)
	_, err := w.record(changeID, "bob")
	refused(t, err, "altered")
}

func (w *world) auto(on bool) bool {
	before, err := service.SetAutoApproval(w.state, on, "ops-lead", w.clock)
	must(w.t, err)
	return before
}

func TestAutomaticApprovalCoversOnlyLowRisk(t *testing.T) {
	w := newWorld(t)
	w.rules()
	propose := func(number string, state *string) domain.Object {
		preview, err := w.service("alice").PreviewChange(number, ptr("Sent the user a link."), state)
		must(t, err)
		return preview
	}
	off := propose(lowPriority, nil)
	if text(t, off, "risk") != domain.Low || text(t, off, "approval_token") != "" ||
		!strings.Contains(text(t, off, "next_step"), "A human operator must approve") {
		t.Fatal(domain.Result.Encode(off))
	}
	if w.auto(true) {
		t.Fatal("was on")
	}
	for _, other := range []struct {
		number string
		state  *string
	}{{moderate, nil}, {lowPriority, ptr("In Progress")}, {moderate, ptr("On Hold")}} {
		if preview := propose(other.number, other.state); text(t, preview, "approval_token") != "" {
			t.Fatal(domain.Result.Encode(preview))
		}
	}
	on := propose(lowPriority, nil)
	changeID := text(t, on, "change_id")
	want := "approved by " + service.AutoApprover + ". Change " + changeID + "."
	if !strings.HasSuffix(text(t, on, "preview", "attribution_to_add"), want) {
		t.Fatal(domain.Result.Encode(on))
	}
	if e := w.last(); e.User != service.AutoApprover || e.Tool != "approve" || e.Outcome != "approved" {
		t.Fatal(e)
	}
	_, err := w.commit(changeID, text(t, on, "approval_token"))
	must(t, err)
	// Automatic approval is not a person, and is not measured.
	reviews, err := w.state.Reviews(0, "")
	must(t, err)
	if len(reviews) != 0 {
		t.Fatal(reviews)
	}
	if !w.auto(false) || text(t, propose(lowPriority, nil), "approval_token") != "" {
		t.Fatal("still approving")
	}
}

// --- review health --------------------------------------------------------------------

func (w *world) show(changeID, operator, channel string) {
	must(w.t, service.ShowTo(w.state, w.pending(changeID), operator, channel, w.now))
}

func (w *world) alerts() []domain.AuditEntry {
	var out []domain.AuditEntry
	for _, e := range w.entries() {
		if e.Tool == "approval-health" {
			out = append(out, e)
		}
	}
	return out
}

func TestAnApprovalIsTimedFromTheFirstShowing(t *testing.T) {
	w := newWorld(t)
	changeID := w.preview(moderate, "Rebooted.", nil)
	w.show(changeID, "carol", "approval page")
	w.now += 30
	w.show(changeID, "carol", "terminal") // seen again: not a new start
	w.now++
	_, err := service.Approve(context.Background(), w.state, changeID, "carol", w.policy.Limits, w.clock)
	must(t, err)
	w.show(changeID, "dana", "approval page") // no longer awaiting approval
	reviews, err := w.state.Reviews(0, "")
	must(t, err)
	if len(reviews) != 1 || *reviews[0].DecidedAt-*reviews[0].ShownAt != 31 ||
		reviews[0].Words != domain.ScreenWords(service.Describe(w.pending(changeID), nil)) {
		t.Fatalf("%+v", reviews)
	}
}

func TestOneAlertWhenAnOperatorTipsIntoRubberStamping(t *testing.T) {
	for _, reading := range []float64{0.5, 45} {
		w := newWorld(t)
		for i := range 12 {
			changeID := w.preview(moderate, "Rebooted.", nil)
			w.show(changeID, "carol", "approval page")
			w.now += reading
			_, err := service.Approve(context.Background(), w.state, changeID, "carol", w.policy.Limits, w.clock)
			must(t, err)
			w.now += 60 // a fresh rate-limit window
			want := 0
			if reading < 1 && i >= 9 {
				want = 1
			}
			if len(w.alerts()) != want {
				t.Fatal(reading, i+1, w.alerts())
			}
		}
		if reading < 1 {
			alert := w.alerts()[0]
			if alert.User != "carol" || !strings.HasPrefix(alert.Detail,
				"possible rubber-stamping: approved 10 of 10 changes shown") || strings.Contains(alert.Detail, "Rebooted") {
				t.Fatal(alert)
			}
		}
	}
}

func TestPreviewsDeleteOldReviews(t *testing.T) {
	w := newWorld(t)
	must(t, w.state.NoteShown("chg_old", "carol", "terminal", "normal", 10, w.now-domain.ReviewRetention-1))
	must(t, w.state.NoteShown("chg_new", "carol", "terminal", "normal", 10, w.now-60))
	w.preview(moderate, "Checked the logs.", nil)
	reviews, err := w.state.Reviews(0, "")
	must(t, err)
	if len(reviews) != 1 || reviews[0].ChangeID != "chg_new" {
		t.Fatalf("%+v", reviews)
	}
}
