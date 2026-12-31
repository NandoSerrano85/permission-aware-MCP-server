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
	d.tracker.Limit(d.id("builder-1"), "CHK")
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
	d.tracker.Edit(d.two, func(i *ports.Issue) { i.BlockedBy = append(i.BlockedBy, "PAY-3", "PAY-4") })
	out, err := agent.GetIssue(d.two)
	if err != nil {
		t.Fatal(err)
	}
	if got := field(t, out, "blocked_by_issues_you_cannot_open"); got != 2 {
		t.Errorf("hidden blockers read as %v", got)
	}
	// Nothing it can read holds a key or a word of the other project.
	reads := map[string]func() (domain.Object, error){
		"get_issue":         func() (domain.Object, error) { return agent.GetIssue(d.two) },
		"search_issues":     func() (domain.Object, error) { return agent.SearchIssues("a", "10") },
		"find_ready_issues": func() (domain.Object, error) { return agent.FindReadyIssues(nil, "10") },
	}
	for what, read := range reads {
		out, err := read()
		if err != nil {
			t.Fatal(what, err)
		}
		if raw := (domain.Format{}).Encode(out); strings.Contains(raw, "PAY") || strings.Contains(raw, "alary") {
			t.Errorf("%s tells of the other project: %s", what, raw)
		}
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
	// An agent takes an issue by claiming it, and a role nobody here knows holds nothing.
	refused(t, propose("builder-1", d.two), "can work on issues in this project")
	for _, role := range []string{"", "auditor"} {
		d.tracker.Change(camID, func(m *ports.Member) { m.Role = role })
		refused(t, propose("Cam", d.two), "can work on issues in this project")
	}
	d.tracker.Change(camID, func(m *ports.Member) { m.Role = "viewer" })
	refused(t, propose("Cam", d.two), "can work on issues in this project")
	d.tracker.Change(camID, func(m *ports.Member) { m.Role, m.Ended = "member", true })
	refused(t, propose("Cam", d.two), "can work on issues in this project")
}

// id is a member's id, by name.
func (d *desk) id(name string) string {
	d.t.Helper()
	team, err := d.tracker.Person(d.ana, "team")
	if err != nil {
		d.t.Fatal(err)
	}
	for _, m := range team.Members {
		if m.Name == name {
			return m.ID
		}
	}
	d.t.Fatal("nobody is called " + name)
	return ""
}

// between runs something after this server has looked and before the tracker writes.
type between struct {
	ports.Tracker
	do func()
}

func (b between) Apply(agent, approver string, change ports.Approved) (ports.Issue, error) {
	b.do()
	return b.Tracker.Apply(agent, approver, change)
}

// An owner may take a project from an agent while what it proposed there waits. Nothing it
// proposed can then be written. A person still sees it, and rejecting is what is left.
func TestAProposalOfAnAgentThatLostTheProjectWaitsToBeRejected(t *testing.T) {
	d, _, _, hidden, open := limited(t)
	before := d.tracker.Snapshot()
	d.tracker.Limit(d.id("planner"), "CHK")
	inbox, err := d.people().Waiting(d.ana, "team")
	if err != nil {
		t.Fatal(err)
	}
	// The blocker in PAY is one the agent no longer reads. It is still there.
	if len(inbox.Proposals) != len(hidden)+1 {
		t.Errorf("%d proposals are listed, want %d", len(inbox.Proposals), len(hidden)+1)
	}
	for what, id := range hidden {
		_, err := d.people().Approve(d.ana, "team", id)
		if said := deskRefused(t, err, "conflict").Message; !strings.Contains(said, "planner can no longer open every project") {
			t.Errorf("%s: approving says %q", what, said)
		}
		if got := d.stored(id); got.ApprovedBy != nil || got.Outcome != nil {
			t.Errorf("%s: the refused approval used it up", what)
		}
	}
	if v, err := d.people().Reject(d.ana, "team", hidden["a close"], "Frozen until May."); err != nil || v.Status != domain.ProposalRejected {
		t.Errorf("rejecting: %+v %v", v, err)
	}
	// Given the project again, the rest can be approved.
	d.tracker.Limit(d.id("planner"), "CHK", "PAY")
	if v, err := d.people().Approve(d.ana, "team", hidden["an update"]); err != nil || v.Status != domain.ProposalApplied {
		t.Errorf("approving, with the project given back: %+v %v", v, err)
	}
	// An agent whose access ended has everything it proposed in the same place.
	d.tracker.Change(d.id("planner"), func(m *ports.Member) { m.Ended = true })
	_, err = d.people().Approve(d.ana, "team", open)
	if said := deskRefused(t, err, "conflict").Message; !strings.Contains(said, "planner's access has ended") {
		t.Errorf("approving says %q", said)
	}
	if d.tracker.Applies != 1 || d.tracker.Snapshot() == before {
		t.Errorf("written %d times, want once", d.tracker.Applies)
	}
}

// What an agent reads of its own proposals follows its access too: a note is new text, and
// says what became of an issue it can no longer open.
func TestAnAgentIsToldOnlyHowItStandsOfAProposalInAProjectItLost(t *testing.T) {
	d, _, _, hidden, open := limited(t)
	if _, err := d.people().Reject(d.ana, "team", hidden["an update"], "Salaries are frozen until May."); err != nil {
		t.Fatal(err)
	}
	if _, err := d.people().Approve(d.ana, "team", hidden["a new issue"]); err != nil {
		t.Fatal(err)
	}
	planner := d.agent("planner")
	read := func(id string) (domain.Object, string) {
		t.Helper()
		out, err := planner.CheckChange(id)
		if err != nil {
			t.Fatal(err)
		}
		return out, (domain.Format{}).Encode(out)
	}
	if _, raw := read(hidden["an update"]); !strings.Contains(raw, "frozen") {
		t.Fatalf("while it opens the project it reads %s", raw)
	}
	d.tracker.Limit(d.id("planner"), "CHK")
	for what, want := range map[string]string{"an update": domain.ProposalRejected, "a new issue": domain.ProposalApplied,
		"a blocker in it": domain.ProposalWaiting, "a blocker from it": domain.ProposalWaiting} {
		out, raw := read(hidden[what])
		if field(t, out, "status") != want || len(out) != 3 || strings.Contains(raw, "PAY") || strings.Contains(raw, "frozen") || strings.Contains(raw, "Ana") {
			t.Errorf("%s: it reads %s", what, raw)
		}
	}
	if _, raw := read(open); !strings.Contains(raw, d.two) {
		t.Errorf("of one in a project it opens it reads %s", raw)
	}
}

// An approval whose answer was lost is finished by approving again, whatever has happened
// to the agent since. One that cannot be finished is not called failed: it may be written.
func TestAnUnfinishedApprovalIsNeverCalledFailedBecauseTheAgentLostTheProject(t *testing.T) {
	d, _, _, hidden, _ := limited(t)
	people := &service.Desk{State: d.state, Clock: d.clock, Tracker: &flaky{Tracker: d.tracker, loseAnswer: 1}}
	if _, err := people.Approve(d.ana, "team", hidden["a close"]); err == nil {
		t.Fatal("a lost answer was reported as done")
	}
	people.Tracker = &flaky{Tracker: d.tracker, failApply: 1}
	if _, err := people.Approve(d.ana, "team", hidden["a new issue"]); err == nil {
		t.Fatal("a write that did not happen was reported as done")
	}
	d.tracker.Limit(d.id("planner"), "CHK")
	if v, err := people.Approve(d.ana, "team", hidden["a close"]); err != nil || v.Status != domain.ProposalApplied || v.Issue != "PAY-3" || v.By != "Ana" {
		t.Errorf("one that was written: %+v %v", v, err)
	}
	_, err := people.Approve(d.ana, "team", hidden["a new issue"])
	if said := deskRefused(t, err, "conflict").Message; !strings.Contains(said, "did not finish") {
		t.Errorf("said %q", said)
	}
	if got := d.stored(hidden["a new issue"]); got.Outcome != nil {
		t.Errorf("one that cannot be finished was settled as %s", *got.Outcome)
	}
	d.tracker.Limit(d.id("planner"), "CHK", "PAY")
	if v, err := people.Approve(d.ana, "team", hidden["a new issue"]); err != nil || v.Status != domain.ProposalApplied {
		t.Errorf("with the project given back: %+v %v", v, err)
	}
	if d.tracker.Applies != 2 {
		t.Errorf("written %d times, want 2", d.tracker.Applies)
	}
}

// Access can change in the moment between this server's question and the tracker's. The
// tracker decides, and one person's lost access does not use up what others can approve.
func TestAccessLostWhileApprovingSettlesNothingForTheOthers(t *testing.T) {
	d, cam, camID, hidden, _ := limited(t)
	d.tracker.Limit(camID, "CHK", "PAY")
	people := &service.Desk{State: d.state, Clock: d.clock, Tracker: between{d.tracker, func() { d.tracker.Limit(camID, "CHK") }}}
	_, err := people.Approve(cam, "team", hidden["a close"])
	deskRefused(t, err, "forbidden")
	if d.tracker.Applies != 0 || d.stored(hidden["a close"]).Outcome != nil {
		t.Fatalf("written %d times, and settled: %v", d.tracker.Applies, d.stored(hidden["a close"]).Outcome)
	}
	if v, err := d.people().Approve(d.ana, "team", hidden["a close"]); err != nil || v.Status != domain.ProposalApplied || v.By != "Ana" {
		t.Errorf("Ana finishes it: %+v %v", v, err)
	}
}

func TestAnApprovalThatCannotHandTheIssueOnIsNotSpentAndTellsTheAgentNothing(t *testing.T) {
	d, _, camID, _, _ := limited(t)
	hand := func() string {
		return d.propose("planner", service.Proposed{Kind: "update", Issue: &d.two, Assign: str("Cam")})
	}
	id := hand()
	d.tracker.Limit(camID)
	_, err := d.people().Approve(d.ana, "team", id)
	if said := deskRefused(t, err, "conflict").Message; !strings.Contains(said, "can no longer work on it") {
		t.Errorf("said %q", said)
	}
	if d.stored(id).ApprovedBy != nil {
		t.Error("the refused approval used it up")
	}
	// Lost in the moment before the write, the tracker refuses. The approver is told its
	// reason and the agent is not: it says what became of Cam.
	d.tracker.Limit(camID, "CHK")
	people := &service.Desk{State: d.state, Clock: d.clock, Tracker: between{d.tracker, func() { d.tracker.Limit(camID) }}}
	v, err := people.Approve(d.ana, "team", id)
	if err != nil || v.Status != domain.ProposalFailed || !strings.Contains(v.Note, "cannot work on issues") {
		t.Errorf("the approver is told %+v %v", v, err)
	}
	out, err := d.agent("planner").CheckChange(id)
	if err != nil {
		t.Fatal(err)
	}
	if got := field(t, out, "note"); got != "The tracker refused to write this. Nothing was changed." {
		t.Errorf("the agent is told %q", got)
	}
}

// Who may see a proposal is read from its stored text, so text that was altered, or that
// names no project it can be held to, is shown to nobody.
func TestAStoredProposalThatWasAlteredOrNamesNoProjectIsShownToNobody(t *testing.T) {
	d, cam, _, hidden, open := limited(t)
	put := func(id string, honest bool, change func(*domain.Proposal)) {
		t.Helper()
		pending := d.stored(hidden["a blocker in it"])
		p, _ := domain.DecodeProposal(pending.Change.WorkNote)
		change(&p)
		text := p.Encode()
		pending.ChangeID, pending.Change = id, domain.Change{WorkNote: &text}
		if honest {
			pending.Fingerprint = domain.ProposalFingerprint(text)
		}
		if err := d.state.AddPending(pending); err != nil {
			t.Fatal(err)
		}
	}
	put("chg_AAAAAAAAAAAA", false, func(p *domain.Proposal) { p.Blocker = d.one })
	put("chg_AAAAAAAAAAAB", true, func(p *domain.Proposal) { p.Blocker = "-PAY-3" })
	put("chg_AAAAAAAAAAAC", true, func(p *domain.Proposal) { p.Blocker = "chk-1" })
	put("chg_AAAAAAAAAAAE", true, func(p *domain.Proposal) { p.Blocker = "CHK" })
	put("chg_AAAAAAAAAAAD", true, func(p *domain.Proposal) { p.Issue, p.Blocker = "", "" })
	for who, token := range map[string]string{"Cam": cam, "Ana": d.ana} {
		inbox, err := d.people().Waiting(token, "team")
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range inbox.Proposals {
			if strings.HasPrefix(w.ID, "chg_AAAAAAAAAAA") {
				t.Errorf("%s is shown %+v", who, w)
			}
		}
		if len(inbox.Proposals) == 0 {
			t.Errorf("%s is shown nothing, not even %s", who, open)
		}
	}
}

func TestTryingToDecideAHiddenProposalIsWrittenDown(t *testing.T) {
	d, cam, _, hidden, _ := limited(t)
	id := hidden["a close"]
	_, approve := d.people().Approve(cam, "team", id)
	_, reject := d.people().Reject(cam, "team", id, "No.")
	deskRefused(t, approve, "not_found")
	deskRefused(t, reject, "not_found")
	entries, err := d.state.AuditEntries("desk")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.User == "person:Cam" && e.Outcome == "denied" && strings.Contains(e.Detail, id) {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d of 2 tries are in the audit: %+v", n, entries)
	}
}

// A person looking is not the agent working. Every request in an agent's name renews its
// claim, so one that stopped would keep its issue for as long as somebody had the list open.
func TestPeopleLookingAndDecidingAskNothingInTheAgentsName(t *testing.T) {
	d, _, _, hidden, _ := limited(t)
	before := d.tracker.Asked("agent-planner")
	for range 3 {
		if _, err := d.people().Waiting(d.ana, "team"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.people().Reject(d.ana, "team", hidden["a close"], "No."); err != nil {
		t.Fatal(err)
	}
	if got := d.tracker.Asked("agent-planner"); got != before {
		t.Errorf("%d requests were made as the agent", got-before)
	}
}
