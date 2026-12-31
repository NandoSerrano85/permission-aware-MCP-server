package ports_test

import (
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// Each part of the answer on its own: the tracker sends no projects for somebody whose
// access ended, and no role for an agent, but this does not rest on that.
func TestWhoMayHoldAnIssue(t *testing.T) {
	member := func(change func(*ports.Member)) ports.Member {
		m := ports.Member{Kind: "person", Role: "member", Projects: []string{"CHK"}}
		change(&m)
		return m
	}
	for name, c := range map[string]struct {
		change func(*ports.Member)
		may    bool
	}{
		"a member":              {func(*ports.Member) {}, true},
		"an approver":           {func(m *ports.Member) { m.Role = "approver" }, true},
		"an owner":              {func(m *ports.Member) { m.Role = "owner" }, true},
		"a viewer":              {func(m *ports.Member) { m.Role = "viewer" }, false},
		"a role not known here": {func(m *ports.Member) { m.Role = "auditor" }, false},
		"no role":               {func(m *ports.Member) { m.Role = "" }, false},
		"an agent":              {func(m *ports.Member) { m.Kind = "agent" }, false},
		"somebody who left":     {func(m *ports.Member) { m.Ended = true }, false},
		"in another project":    {func(m *ports.Member) { m.Projects = []string{"PAY"} }, false},
	} {
		if got := member(c.change).MayHold("CHK"); got != c.may {
			t.Errorf("%s: %v, want %v", name, got, c.may)
		}
	}
}
