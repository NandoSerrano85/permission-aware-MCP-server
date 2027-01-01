package service

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// The preview asks for it only for a low-risk change. Should that ever be wrong, this still
// gives no token for another.
func TestAutomaticApprovalItselfTakesOnlyALowRiskChange(t *testing.T) {
	state, err := sqlite.Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	clock := func() float64 { return 1_000 }
	note, limits := "x", domain.Limits{ApprovalTokenMinutes: 5}
	for _, on := range []bool{true, false} {
		if _, err := SetAutoApproval(state, on, "bob", clock); err != nil {
			t.Fatal(err)
		}
		for _, risk := range []string{domain.Low, domain.Normal, domain.High} {
			id, change := "chg_"+risk+map[bool]string{true: "1", false: "0"}[on], domain.Change{WorkNote: &note}
			if err := state.AddPending(domain.PendingChange{ChangeID: id, User: "alice", TicketNumber: "INC0010001", Change: change,
				Fingerprint: domain.Fingerprint("alice", "INC0010001", "", change, 1), CreatedAt: 900, ExpiresAt: 1_600,
				Risk: risk, ApprovalsNeeded: 1}); err != nil {
				t.Fatal(err)
			}
			token, err := autoApprove(context.Background(), state, id, limits, clock)
			if may := on && risk == domain.Low; (err == nil) != may || (token != "") != may {
				t.Errorf("on %v, %s: %v", on, risk, err)
			}
		}
	}
	if token, err := autoApprove(context.Background(), state, "chg_none", limits, clock); err == nil || token != "" {
		t.Error("a change that is not there was approved")
	}
}
