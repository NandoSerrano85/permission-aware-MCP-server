package service_test

// What the approval page and the console ask of the service, each on its own. All of an
// overview, compared with the Python server's, is in internal/remote/page_test.go.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

func (w *world) asShown(changeID, approver, fingerprint string) (service.Progress, error) {
	return service.ApproveAsShown(context.Background(), w.state, changeID, approver, fingerprint, w.policy.Limits, w.clock,
		"approval page", "approval-page")
}

func TestOnlyTheChangeThatWasShownIsApproved(t *testing.T) {
	w := newWorld(t)
	changeID := w.preview(moderate, "Rebooted the AP.", nil)
	shown := w.pending(changeID).Fingerprint
	before := len(w.entries())

	if _, err := w.asShown("chg_unknown", "bob", shown); !errors.Is(err, service.ErrUnknownChange) {
		t.Fatal(err)
	}
	if len(w.entries()) != before {
		t.Fatal("a change that does not exist was logged")
	}
	for _, other := range []string{"", strings.Repeat("0", 64), strings.ToUpper(shown), shown + " ", shown[:63]} {
		_, err := w.asShown(changeID, "bob", other)
		var refusal service.ApprovalError
		if !errors.As(err, &refusal) || err.Error() != "this change differs from the one you were shown; nothing was approved" {
			t.Fatalf("%q: %v", other, err)
		}
		last := w.last()
		if last.Session != "approval-page" || last.User != "bob" || last.Tool != "approve" || last.Outcome != "refused" ||
			last.Detail != "approval page: "+changeID+" differs from the change shown; not approved" ||
			last.ArgsHash != domain.HashArguments(domain.Object{{Key: "change_id", Value: changeID}}) {
			t.Fatalf("%+v", last)
		}
	}
	if approvers, err := w.state.Approvals(changeID); err != nil || len(approvers) != 0 {
		t.Fatal(approvers, err)
	}

	progress, err := w.asShown(changeID, "bob", shown)
	must(t, err)
	if strings.Join(progress.Approvers, ",") != "bob" || progress.Needed != 1 || len(progress.Token) != 24 {
		t.Fatalf("%+v", progress)
	}
	if last := w.last(); last.Outcome != "approved" || last.User != "bob" {
		t.Fatalf("%+v", last)
	}
	_, err = w.commit(changeID, progress.Token)
	must(t, err)
}

func TestARangeStartsAtTheOperatorsOwnHourOrMidnight(t *testing.T) {
	const now = 1_766_300_000.0 // 2025-12-21 06:53:20 UTC
	for _, c := range []struct {
		name           string
		tz             int
		start          float64
		size, count    int
		lastStretchEnd float64
	}{
		{"24h", 0, 1_766_214_000, 3600, 24, 1_766_300_400},
		{"24h", 30, 1_766_215_800, 3600, 24, 1_766_302_200},
		{"24h", -7, 1_766_214_420, 3600, 24, 1_766_300_820},
		{"7d", 0, 1_765_756_800, 86400, 7, 1_766_361_600},
		{"7d", -300, 1_765_774_800, 86400, 7, 1_766_379_600},
		{"7d", 840, 1_765_706_400, 86400, 7, 1_766_311_200},
		{"30d", 0, 1_763_769_600, 86400, 30, 1_766_361_600},
		{"30d", -840, 1_763_733_600, 86400, 30, 1_766_325_600},
	} {
		start, size, count, err := service.RangeStart(now, c.name, c.tz)
		if err != nil || start != c.start || size != c.size || count != c.count {
			t.Errorf("%s at %d: %v, %d, %d, %v", c.name, c.tz, start, size, count, err)
		}
		// Now is always in the last stretch.
		if end := start + float64(size*count); end != c.lastStretchEnd || now < end-float64(size) || now >= end {
			t.Errorf("%s at %d ends at %v", c.name, c.tz, end)
		}
	}
	for name, message := range map[string]string{"": "range must be one of: 24h, 7d, 30d", "1y": "range must be one of: 24h, 7d, 30d",
		"7D": "range must be one of: 24h, 7d, 30d", " 7d": "range must be one of: 24h, 7d, 30d"} {
		_, _, _, err := service.RangeStart(now, name, 0)
		var refusal service.RangeError
		if !errors.As(err, &refusal) || err.Error() != message {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, tz := range []int{841, -841, 1 << 30, -(1 << 30)} {
		if _, _, _, err := service.RangeStart(now, "24h", tz); err == nil || err.Error() != "the time zone offset is out of range" {
			t.Errorf("%d: %v", tz, err)
		}
	}
	for _, tz := range []int{840, -840} {
		if _, _, _, err := service.RangeStart(now, "24h", tz); err != nil {
			t.Errorf("%d: %v", tz, err)
		}
	}
}

func TestAnOverviewNamesNoNoteAndNoToken(t *testing.T) {
	w := newWorld(t)
	changeID, token := w.approved(nil)
	waiting := w.preview(moderate, "A note that only its operator may read.", nil)
	view, err := service.Overview(w.state, w.policy, w.now, "24h", 0)
	must(t, err)
	said := domain.Result.Encode(view)
	for _, secret := range []string{token, "A note that only its operator may read.", w.pending(waiting).Fingerprint} {
		if strings.Contains(said, secret) {
			t.Errorf("the overview holds %q", secret)
		}
	}
	for _, part := range []string{`"change_id":"` + changeID + `"`, `"change_id":"` + waiting + `"`,
		`"status":"approved, not yet committed"`, `"status":"awaiting approval"`, `"range":"24h"`, `"bucket_seconds":3600`} {
		if !strings.Contains(said, part) {
			t.Errorf("the overview lacks %s:\n%s", part, said)
		}
	}
	if _, err := service.Overview(w.state, w.policy, w.now, "1y", 0); err == nil {
		t.Fatal("a range it does not offer was taken")
	}
}

// changing is a store in which a change is another one each time it is read.
type changing struct {
	ports.StateStore
	read int
}

func (c *changing) Pending(changeID string) (*domain.PendingChange, error) {
	pending, err := c.StateStore.Pending(changeID)
	if c.read++; pending != nil && c.read > 1 {
		note := "Another note, put there after the operator looked."
		pending.Change.WorkNote = &note
		pending.Fingerprint = domain.Fingerprint(pending.User, pending.TicketNumber, pending.TicketVersion,
			pending.Change, pending.ApprovalsNeeded)
	}
	return pending, err
}

func TestAChangeAlteredBetweenTheComparisonAndTheApprovalIsNotApproved(t *testing.T) {
	w := newWorld(t)
	changeID := w.preview(moderate, "Rebooted the AP.", nil)
	shown := w.pending(changeID)
	store := &changing{StateStore: w.state}
	_, err := service.ApproveAsShown(context.Background(), store, changeID, "bob", shown.Fingerprint, w.policy.Limits, w.clock,
		"approval page", "approval-page")
	refused(t, err, "this change was altered after it was shown; nothing was approved")
	if store.read != 2 {
		t.Fatalf("the change was read %d times", store.read)
	}
	if approvers, err := w.state.Approvals(changeID); err != nil || len(approvers) != 0 {
		t.Fatal(approvers, err)
	}
	if last := w.last(); last.Outcome != "refused" || last.User != "bob" ||
		last.Detail != changeID+" was altered after it was stored or shown; not approved" {
		t.Fatalf("%+v", last)
	}
}
