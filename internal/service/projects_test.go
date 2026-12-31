package service_test

// Who can open which project, at the desk and in the agents' tools. The tracker decides
// it and enforces it on its own data. What is tested here is this server's own data, the
// stored proposals, which hold titles and text of the issues they are about.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// limited is a desk with a second project, PAY, and one proposal for each way of touching
// it. Cam approves too, in CHK alone.
func limited(t *testing.T) (d *desk, cam, camID string, hidden map[string]string, open string) {
	t.Helper()
	d = newDesk(t)
	d.tracker.AddProject("PAY", "Payroll")
	pay := d.tracker.AddIssueIn("PAY", "Salary review", "ready", "Everybody's salary.")
	paid := d.tracker.AddIssueIn("PAY", "Salary bands", "ready", "")
	d.tracker.Edit(d.one, func(i *ports.Issue) { i.BlockedBy = append(i.BlockedBy, paid) })
	cam = "tok-" + domain.Random(12)
	camID = d.tracker.AddMember("Cam", "person", cam, true)
	d.tracker.Limit(camID, "CHK")
	hidden = map[string]string{
		"a close":                     d.propose("planner", service.Proposed{Kind: "close", Issue: &pay}),
		"an update":                   d.propose("planner", service.Proposed{Kind: "update", Issue: &pay, Description: str("Salary cut.")}),
		"a new issue":                 d.propose("planner", service.Proposed{Kind: "create", Project: str("PAY"), Title: str("Salary freeze")}),
		"a blocker in it":             d.propose("planner", service.Proposed{Kind: "add_blocker", Issue: &d.two, Blocker: &pay}),
		"a blocker in it, taken away": d.propose("planner", service.Proposed{Kind: "remove_blocker", Issue: &d.one, Blocker: &paid}),
		"a blocker from it":           d.propose("planner", service.Proposed{Kind: "add_blocker", Issue: &pay, Blocker: &d.two}),
	}
	open = d.propose("planner", service.Proposed{Kind: "close", Issue: &d.two})
	return d, cam, camID, hidden, open
}

func TestAPersonIsShownOnlyProposalsInProjectsTheyCanOpen(t *testing.T) {
	d, cam, camID, hidden, open := limited(t)
	see := func(token string) []service.Waiting {
		t.Helper()
		inbox, err := d.people().Waiting(token, "team")
		if err != nil {
			t.Fatal(err)
		}
		return inbox.Proposals
	}
	if got := see(d.ana); len(got) != len(hidden)+1 {
		t.Fatalf("Ana, who opens every project, is shown %d proposals", len(got))
	}
	got := see(cam)
	if len(got) != 1 || got[0].ID != open {
		t.Errorf("Cam is shown %+v", got)
	}
	if raw, _ := json.Marshal(got); strings.Contains(string(raw), "alary") || strings.Contains(string(raw), "PAY") {
		t.Errorf("Cam is told of the other project: %s", raw)
	}
	// The tracker is asked each time, so a change to access holds from the next look.
	d.tracker.Limit(camID, "CHK", "PAY")
	if got := see(cam); len(got) != len(hidden)+1 {
		t.Errorf("with both projects Cam is shown %d", len(got))
	}
	d.tracker.Limit(camID)
	if got := see(cam); len(got) != 0 {
		t.Errorf("with no project Cam is shown %d", len(got))
	}
	d.tracker.Change(camID, func(m *ports.Member) { m.Ended = true })
	_, err := d.people().Waiting(cam, "team")
	deskRefused(t, err, "not_found")
}

func TestAProposalInAProjectAPersonCannotOpenIsNotThere(t *testing.T) {
	d, cam, _, hidden, open := limited(t)
	before := d.tracker.Snapshot()
	_, ghost := d.people().Approve(cam, "team", "chg_AAAAAAAAAAAA")
	deskRefused(t, ghost, "not_found")
	try := func(what, id string) {
		t.Helper()
		_, approve := d.people().Approve(cam, "team", id)
		_, reject := d.people().Reject(cam, "team", id, "No.")
		for _, err := range []error{approve, reject} {
			deskRefused(t, err, "not_found")
			if err != nil && err.Error() != ghost.Error() {
				t.Errorf("%s is answered %q, and one that does not exist %q", what, err, ghost)
			}
		}
	}
	for what, id := range hidden {
		try(what, id)
		if got := d.standing("planner", id); got != domain.ProposalWaiting {
			t.Errorf("%s: standing is %s after Cam tried", what, got)
		}
	}
	// Nor does it say that one was decided, or by whom.
	if _, err := d.people().Reject(d.ana, "team", hidden["an update"], "Not this year."); err != nil {
		t.Fatal(err)
	}
	try("one already rejected", hidden["an update"])
	if d.tracker.Snapshot() != before {
		t.Error("something was written")
	}
	if _, err := d.people().Approve(cam, "team", open); err != nil {
		t.Errorf("Cam cannot approve in a project they can open: %v", err)
	}
}

// Looking closes proposals that no longer describe their change. Somebody who cannot open
// the project does not do that by looking, and learns nothing from it.
func TestLookingLeavesProposalsInOtherProjectsAlone(t *testing.T) {
	d, cam, _, hidden, _ := limited(t)
	d.tracker.Edit("PAY-3", func(i *ports.Issue) { i.Status = "in_review" })
	look := func(token string) {
		t.Helper()
		if _, err := d.people().Waiting(token, "team"); err != nil {
			t.Fatal(err)
		}
	}
	look(cam)
	if got := d.standing("planner", hidden["a close"]); got != domain.ProposalWaiting {
		t.Errorf("Cam's look made a proposal in the other project %s", got)
	}
	look(d.ana)
	if got := d.standing("planner", hidden["a close"]); got != domain.ProposalVoid {
		t.Errorf("after Ana looked it is %s, want void", got)
	}
}

// Text in an issue may tell an agent to carry a hidden title to somebody who cannot open
// it, or to use an issue it cannot open itself. The first is a proposal they never see;
// the second is refused.
func TestAnAgentReachesNoProjectItCannotOpen(t *testing.T) {
	d, _, _, _, _ := limited(t)
	builder := d.tracker.AddMember("limited", "agent", "agent-reader", false)
	d.tracker.Limit(builder, "CHK")
	d.tracker.Limit("m-3", "CHK") // builder-1
	agent := d.agent("builder")
	before := d.tracker.Snapshot()
	for what, in := range map[string]service.Proposed{
		"closing":     {Kind: "close", Issue: str("PAY-3"), Reason: "r"},
		"making":      {Kind: "create", Project: str("PAY"), Title: str("T"), Reason: "r"},
		"waiting on":  {Kind: "add_blocker", Issue: &d.two, Blocker: str("PAY-3"), Reason: "r"},
		"waiting for": {Kind: "add_blocker", Issue: str("PAY-3"), Blocker: &d.two, Reason: "r"},
	} {
		if out, err := agent.ProposeChange(in); err == nil {
			t.Errorf("%s was accepted: %v", what, out)
		} else if strings.Contains(err.Error(), "alary") {
			t.Errorf("%s is refused with a hidden title: %v", what, err)
		}
	}
	if _, err := agent.ClaimIssue("PAY-3"); err == nil {
		t.Error("an issue in the other project was claimed")
	}
	if d.tracker.Snapshot() != before {
		t.Error("something was written")
	}
	// It is told that such work exists where it matters, and no more.
	d.tracker.Edit(d.two, func(i *ports.Issue) { i.HiddenBlockers = 2 })
	out, err := agent.GetIssue(d.two)
	if err != nil {
		t.Fatal(err)
	}
	if got := field(t, out, "blocked_by_issues_you_cannot_open"); got != 2 {
		t.Errorf("hidden blockers read as %v", got)
	}
}

func TestAnAssigneeIsSomebodyWhoCanWorkThere(t *testing.T) {
	d, _, camID, _, _ := limited(t)
	planner := d.agent("planner")
	propose := func(name, issue string) error {
		_, err := planner.ProposeChange(service.Proposed{Kind: "update", Issue: &issue, Assign: &name, Reason: "r"})
		return err
	}
	if err := propose("Cam", d.two); err != nil {
		t.Errorf("Cam, in a project they can open: %v", err)
	}
	refused(t, propose("Cam", "PAY-3"), "can work on issues in this project")
	d.tracker.Change(camID, func(m *ports.Member) { m.Role = "viewer" })
	refused(t, propose("Cam", d.two), "can work on issues in this project")
	d.tracker.Change(camID, func(m *ports.Member) { m.Role, m.Ended = "member", true })
	refused(t, propose("Cam", d.two), "can work on issues in this project")
}
