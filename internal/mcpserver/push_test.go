package mcpserver_test

import (
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// releases is push approvals under which every change is released.
type releases struct{}

func (releases) Send(domain.PendingChange) int        { return 0 }
func (releases) ReleaseToken(changeID string) string  { return "release of " + changeID }
func (releases) Released(p domain.PendingChange) bool { return p.TokenHash != nil }

// A commit comes without a token only where a push can have released the change.
func TestACommitWithoutATokenIsTakenOnlyWithPushApprovals(t *testing.T) {
	const commit = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_ticket",` +
		`"arguments":{"mode":"commit"%s}}}`
	plain, r := build(t, "alice", nil)
	needs := "a commit needs change_id and approval_token"
	line := func(more string) string { return strings.Replace(commit, "%s", more, 1) }
	if said := serve(t, plain, handshake, line(`,"change_id":"chg_1"`)); !strings.Contains(said, needs) {
		t.Errorf("without push approvals: %s", said)
	}
	if last := r.entries(t); len(last) != 1 || last[0].Outcome != "denied" {
		t.Errorf("logged %+v", last)
	}
	pushing, _ := build(t, "alice", nil)
	pushing.Service.Push = releases{}
	if said := serve(t, pushing, handshake, line(`,"change_id":"chg_1"`)); !strings.Contains(said, "unknown change id") {
		t.Errorf("with push approvals: %s", said)
	}
	if said := serve(t, pushing, handshake, line(`,"change_id":"chg_1","approval_token":null`)); !strings.Contains(said, "unknown change id") {
		t.Errorf("with a null token: %s", said)
	}
	for _, more := range []string{"", `,"approval_token":"x"`} {
		if said := serve(t, pushing, handshake, line(more)); !strings.Contains(said, needs) {
			t.Errorf("with no change id: %s", said)
		}
	}
}
