package service

// The desk is where people decide what agents proposed. It is the only code that can
// have a proposal written, and it cannot do so alone: the tracker writes a risky change
// only when the request carries the approving person's own sign-in token, which the
// tracker checks itself. This server never learns who a token is for except by asking
// the tracker, and never keeps one.
//
// What a person is shown is built here from the stored proposal: each field's old value
// beside the new. The agent's reason is passed along as its own words and nothing more.
//
// There is no way to decide several at once: each decision names one proposal.

import (
	"errors"
	"fmt"
	"slices"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// Desk decides proposals.
type Desk struct {
	State   ports.StateStore
	Tracker ports.Tracker
	Clock   Clock
	// ReadOnly is the deployment's own switch: nothing is approved, whatever the store says.
	ReadOnly bool
}

// DeskRefusal is a request the desk refused. Code is one of the tracker's own codes.
type DeskRefusal struct{ Code, Field, Message string }

func (e *DeskRefusal) Error() string { return e.Message }

func refusal(code, field, format string, args ...any) error {
	return &DeskRefusal{Code: code, Field: field, Message: fmt.Sprintf(format, args...)}
}

// switchedOff refuses while an operator has the server paused, and refuses an approval
// while it is read-only. It is the same switch the agents' tools obey: pausing the server
// stops what people approve from being written too.
func (d *Desk) switchedOff(writes bool) error {
	mode, err := d.State.Mode()
	switch {
	case err != nil:
		return err
	case !domain.KnownMode(mode) || mode == "paused":
		return refusal("paused", "", "The server is paused by an operator. Nothing can be decided until it is resumed.")
	case writes && (mode == "read-only" || d.ReadOnly):
		return refusal("paused", "", "The server is read-only, so nothing can be approved. A proposal can still be rejected.")
	}
	return nil
}

// Waiting is one proposal as a person is shown it.
type Waiting struct {
	ID           string               `json:"id"`
	Agent        string               `json:"agent"` // the agent's name
	Kind         string               `json:"kind"`
	Project      string               `json:"project,omitempty"`
	Issue        string               `json:"issue,omitempty"`
	IssueTitle   string               `json:"issue_title,omitempty"`
	Blocker      string               `json:"blocker,omitempty"`
	BlockerTitle string               `json:"blocker_title,omitempty"`
	Changes      []domain.FieldChange `json:"changes"`
	// Reason is what the agent said. Nothing checked it.
	Reason     string  `json:"reason"`
	ProposedAt float64 `json:"proposed_at"`
	ExpiresAt  float64 `json:"expires_at"`
	// Unfinished is "approval" or "rejection" for a decision that was taken and never
	// settled: the server stopped, or the tracker could not be reached. The same decision
	// can be made again to finish it, and no other.
	Unfinished string `json:"unfinished,omitempty"`
}

// Inbox is the proposals waiting in one workspace, in the projects the person asking can
// open. MayDecide says whether they are one of its approvers; anyone there may look.
type Inbox struct {
	MayDecide bool      `json:"may_decide"`
	Proposals []Waiting `json:"proposals"`
}

// person asks the tracker who a sign-in token is, in this workspace.
func (d *Desk) person(token, workspace string) (ports.Team, error) {
	team, err := d.Tracker.Person(token, workspace)
	var refused *ports.TrackerRefusal
	switch {
	case errors.As(err, &refused):
		return team, &DeskRefusal{Code: refused.Code, Field: refused.Field, Message: refused.Message}
	case err != nil:
		return team, err
	case team.Me.Kind != "person":
		return team, refusal("forbidden", "", "Only people can look at what agents proposed.")
	}
	return team, nil
}

// opens reports whether a person can open every project a proposal touches: the one it
// makes an issue in, the issue's, and the blocker's. A proposal holds titles and text of
// those issues, so one that touches any other project is not theirs to see, let alone to
// decide. The tracker says which projects those are, on every request.
//
// A key that is not one names no project, so a proposal that holds one is nobody's to see.
func opens(team ports.Team, p domain.Proposal) bool {
	touched := []string{}
	if p.Project != "" {
		touched = append(touched, p.Project)
	}
	for _, key := range []string{p.Issue, p.Blocker} {
		if key == "" {
			continue
		}
		if _, err := domain.IssueKey(key); err != nil {
			return false
		}
		touched = append(touched, ports.ProjectOf(key))
	}
	return len(touched) > 0 && !slices.ContainsFunc(touched, func(project string) bool { return !team.Opens(project) })
}

// unaltered reports whether a proposal reads as it did when it was made. Its text also
// decides who may see it, so one that was altered is shown to nobody.
func unaltered(pending domain.PendingChange) bool {
	return pending.Change.WorkNote != nil && domain.ProposalFingerprint(*pending.Change.WorkNote) == pending.Fingerprint
}

// agentOut says why the agent that proposed a change can no longer have it written, or "".
// Its access is an owner's to change while a proposal waits. It is read from what the person
// asking is told of the agent, who opens every project the proposal touches.
func agentOut(team ports.Team, p domain.Proposal) string {
	at := slices.IndexFunc(team.Members, func(m ports.Member) bool { return m.Kind == "agent" && m.Name == p.AgentName })
	if at < 0 || team.Members[at].Ended {
		return p.AgentName + "'s access has ended"
	}
	seen := ports.Team{}
	for _, key := range team.Members[at].Projects {
		seen.Projects = append(seen.Projects, ports.Project{Key: key})
	}
	if !opens(seen, p) {
		return p.AgentName + " can no longer open every project this is in"
	}
	return ""
}

func approves(team ports.Team) bool { return team.Me.Kind == "person" && team.Me.Approver }

// moved names the first field of a proposal that no longer reads as it did, or "".
func moved(p domain.Proposal, now ports.Issue) string {
	text := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	blocked := slices.Contains(now.BlockedBy, p.Blocker) ||
		slices.ContainsFunc(now.Blockers, func(b ports.Blocker) bool { return b.Key == p.Blocker })
	switch {
	case p.Kind == domain.ProposeClose && text(p.Was.Status) != now.Status:
		return "status"
	case p.Kind == domain.ProposeAddBlocker && blocked, p.Kind == domain.ProposeRemoveBlocker && !blocked:
		return "blockers"
	case p.Kind != domain.ProposeUpdate:
		return ""
	case p.Set.Description != nil && text(p.Was.Description) != now.Description:
		return "description"
	case p.Set.Criteria != nil && (p.Was.Criteria == nil || !slices.Equal(*p.Was.Criteria, now.Criteria)):
		return "criteria"
	case p.Set.Priority != nil && text(p.Was.Priority) != text(now.Priority):
		return "priority"
	case p.Set.AssigneeID != nil && text(p.Was.AssigneeID) != text(now.AssigneeID):
		return "assignee"
	}
	return ""
}

func voidNote(field string) string {
	return "The " + field + " changed after this was proposed, so the proposal no longer describes the " +
		"change it would make. Nothing was written."
}

// settle records how a claimed proposal ended, and audits it. Only here does a proposal
// leave the list of those open: until then a decision cut off half way stays where
// people can see it and finish it.
//
// A proposal has one outcome. Two approvals of an unfinished proposal can both get as far
// as this; the first to arrive stores its verdict, and the second is given that stored
// verdict to report, and audits nothing more. Nobody is told an outcome other than the
// one on record.
func (d *Desk) settle(pending domain.PendingChange, who string, verdict domain.Verdict) (domain.Verdict, error) {
	verdict.At = d.Clock()
	if _, err := d.State.MarkUsed(pending.ChangeID, verdict.At); err != nil {
		return verdict, err
	}
	stored, err := d.State.RecordOutcome(pending.ChangeID, verdict.Encode())
	if err != nil {
		return verdict, err
	}
	if !stored {
		now, err := d.State.Pending(pending.ChangeID)
		if err != nil {
			return verdict, err
		}
		if now != nil {
			if on, decided := domain.DecodeVerdict(now.Outcome); decided {
				return on, nil
			}
		}
		return verdict, fmt.Errorf("the outcome of %s could not be recorded or read back", pending.ChangeID)
	}
	return verdict, d.audit(pending, who, verdict.Status, verdict.Note)
}

func (d *Desk) audit(pending domain.PendingChange, who, outcome, note string) error {
	detail := fmt.Sprintf("%s on %s: %s", pending.ChangeID, pending.TicketNumber, outcome)
	if note != "" {
		detail += ": " + domain.Truncate(domain.Visible(note), 200)
	}
	recorded := "refused"
	switch outcome {
	case "approved", "denied":
		recorded = outcome
	case domain.ProposalApplied:
		recorded = "committed"
	}
	_, err := d.State.AppendAudit(d.Clock(), "desk", who, domain.ProposeChange,
		domain.HashArguments(domain.Object{{Key: "change_id", Value: pending.ChangeID}}), recorded, detail)
	return err
}

// Waiting lists the proposals waiting in a workspace, oldest first, for one of its people.
// A proposal whose issue has moved under it is void: it is closed as such here and left
// out, so nobody is asked to approve a change that is no longer the one described.
//
// A decision that was taken and never settled stays listed, marked as unfinished, until
// someone finishes it or it expires. An unfinished approval is not compared with the
// issue: the write may have happened, and then the issue reads differently because of it.
// Trying it again asks the tracker, which knows.
func (d *Desk) Waiting(token, workspace string) (Inbox, error) {
	team, err := d.person(token, workspace)
	if err != nil {
		return Inbox{}, err
	}
	if err := d.switchedOff(false); err != nil {
		return Inbox{}, err
	}
	now := d.Clock()
	open, err := d.State.OpenChanges(now)
	if err != nil {
		return Inbox{}, err
	}
	inbox := Inbox{MayDecide: approves(team), Proposals: []Waiting{}}
	for _, pending := range open {
		p, is := domain.DecodeProposal(pending.Change.WorkNote)
		// One they cannot open is passed over whole: not listed, not closed as void, and
		// not counted.
		if !is || p.Workspace != team.Workspace.Slug || !unaltered(pending) || !opens(team, p) {
			continue
		}
		half := ""
		switch status, _ := domain.Standing(pending, now); {
		case status == domain.ProposalWaiting:
		case unfinished(pending, toApprove):
			half = "approval"
		case unfinished(pending, toReject):
			half = "rejection"
		case unfinished(pending, toVoid):
			// Found void, and the server stopped before saying so.
			if _, err := d.settle(pending, "tracker", domain.Verdict{Status: domain.ProposalVoid, Note: voidNote("issue")}); err != nil {
				return Inbox{}, err
			}
			continue
		default:
			continue
		}
		if p.Issue != "" && half == "" {
			// Read as the person looking, who can open all of it. Read as the agent, it would
			// leave out what the agent has lost since, and would count as a request of the
			// agent's: an agent that stopped would keep its issue while people had this open.
			if issue, err := d.Tracker.IssueFor(token, workspace, p.Issue); err == nil {
				if field := moved(p, issue); field != "" {
					if err := d.close(pending, "tracker", domain.Verdict{Status: domain.ProposalVoid, Note: voidNote(field)}); err != nil {
						return Inbox{}, err
					}
					continue
				}
			}
		}
		inbox.Proposals = append(inbox.Proposals, Waiting{
			ID: pending.ChangeID, Agent: p.AgentName, Kind: p.Kind, Project: p.Project, Issue: p.Issue,
			IssueTitle: p.IssueName, Blocker: p.Blocker, BlockerTitle: p.BlockerIs, Changes: p.Changes(),
			Reason: p.Reason, ProposedAt: pending.CreatedAt, ExpiresAt: pending.ExpiresAt, Unfinished: half,
		})
	}
	return inbox, nil
}

// What a proposal was taken for. It is stored with the claim, so that a decision cut off
// half way can be finished as the same decision and as no other.
const (
	toApprove = "approve:"
	toReject  = "reject:"
	toVoid    = "void:"
)

// claim takes a waiting proposal for one decision, in one step in the store: of any
// number of approvals and rejections at once, one gets it. No token comes of it: the
// hash kept is of random text that is thrown away.
func (d *Desk) claim(pending domain.PendingChange, mark string) (bool, error) {
	return d.State.Approve(pending.ChangeID, pending.Fingerprint,
		domain.HashToken(domain.Random(32), pending.Fingerprint), d.Clock(), mark)
}

// unfinished reports a proposal that was taken for this kind of decision, by anyone,
// and never settled: the server stopped, or the tracker could not be reached.
func unfinished(pending domain.PendingChange, mark string) bool {
	return pending.Outcome == nil && pending.ApprovedBy != nil && len(*pending.ApprovedBy) >= len(mark) &&
		(*pending.ApprovedBy)[:len(mark)] == mark
}

// close settles a waiting proposal without writing anything. Losing the claim to
// someone's decision is not an error.
func (d *Desk) close(pending domain.PendingChange, who string, verdict domain.Verdict) error {
	claimed, err := d.claim(pending, toVoid+who)
	if err != nil || !claimed {
		return err
	}
	_, err = d.settle(pending, who, verdict)
	return err
}

// find is a proposal of this workspace in projects the person can open, whatever its
// standing. Any other is answered as one that does not exist.
//
// Whoever asks for one they cannot open is told nothing, and it is written down: the ids are
// random, so they had it from somewhere.
func (d *Desk) find(team ports.Team, id string) (domain.PendingChange, domain.Proposal, error) {
	var none domain.PendingChange
	missing := refusal("not_found", "", "No proposal has that id. It may have expired.")
	if _, err := domain.ChangeID(id); err != nil {
		return none, domain.Proposal{}, missing
	}
	pending, err := d.State.Pending(id)
	if err != nil {
		return none, domain.Proposal{}, err
	}
	if pending == nil {
		return none, domain.Proposal{}, missing
	}
	p, is := domain.DecodeProposal(pending.Change.WorkNote)
	if !is || p.Workspace != team.Workspace.Slug || !opens(team, p) {
		if err := d.audit(*pending, "person:"+team.Me.Name, "denied", "not in a project they can open"); err != nil {
			return none, domain.Proposal{}, err
		}
		return none, domain.Proposal{}, missing
	}
	// The stored text is what was proposed, or nothing is decided.
	if !unaltered(*pending) {
		return none, domain.Proposal{}, refusal("conflict", "", "This proposal was altered after it was made. It cannot be decided.")
	}
	return *pending, p, nil
}

func decided(pending domain.PendingChange, status string, verdict domain.Verdict) error {
	switch {
	case unfinished(pending, toApprove):
		return refusal("conflict", "", "This was approved, and the write did not finish. Approve it again to finish it. "+
			"It cannot be rejected now, because it may have been written.")
	case unfinished(pending, toReject):
		return refusal("conflict", "", "This was rejected, and the rejection did not finish. Reject it again with a note.")
	}
	said := map[string]string{
		domain.ProposalApplied:  "This was already approved",
		domain.ProposalRejected: "This was already rejected",
		domain.ProposalVoid:     "This proposal is void: the issue changed after it was made",
		domain.ProposalExpired:  "This proposal expired before anyone decided",
		domain.ProposalFailed:   "This was approved, and the tracker refused to write it",
		domain.ProposalApplying: "Someone else is deciding this right now",
	}[status]
	if verdict.By != "" && (status == domain.ProposalApplied || status == domain.ProposalRejected) {
		said += " by " + verdict.By
	}
	return refusal("conflict", "", "%s.", said)
}

func mayDecide(team ports.Team) error {
	if !approves(team) {
		return refusal("forbidden", "", "Only the people named as approvers in this workspace can decide what an agent proposed.")
	}
	return nil
}

// Approve has one proposal written, as approved by the person whose token this is. The
// proposal is claimed for approval first, so that a rejection at the same moment cannot
// also count, and it is written at most once however many people press at once.
func (d *Desk) Approve(token, workspace, id string) (domain.Verdict, error) {
	var none domain.Verdict
	team, err := d.person(token, workspace)
	if err != nil {
		return none, err
	}
	if err := mayDecide(team); err != nil {
		return none, err
	}
	if err := d.switchedOff(true); err != nil {
		return none, err
	}
	pending, p, err := d.find(team, id)
	if err != nil {
		return none, err
	}
	who := "person:" + team.Me.Name
	status, verdict := domain.Standing(pending, d.Clock())
	finishing := unfinished(pending, toApprove)
	switch {
	case status == domain.ProposalWaiting:
		// What can be seen to fail is not started: a refused approval is spent.
		if err := canBeWritten(team, p); err != nil {
			return none, err
		}
		claimed, err := d.claim(pending, toApprove+who)
		if err != nil {
			return none, err
		}
		if !claimed {
			return none, decided(domain.PendingChange{}, domain.ProposalApplying, verdict)
		}
	case finishing:
		// An approval whose write never finished. Trying it again is safe: the tracker
		// writes a proposal once, whatever it is sent.
	default:
		return none, decided(pending, status, verdict)
	}
	if err := d.audit(pending, who, "approved", ""); err != nil {
		return none, err
	}
	issue, err := d.Tracker.Apply(p.Agent, token, ports.Approved{
		ProposalID: id, Kind: p.Kind, Project: p.Project, Issue: p.Issue, Blocker: p.Blocker, Set: p.Set, Expect: p.Was,
	})
	verdict = domain.Verdict{Status: domain.ProposalApplied, By: team.Me.Name, Issue: issue.Key}
	var refused *ports.TrackerRefusal
	switch {
	case err == nil:
	case !errors.As(err, &refused):
		// Not known to be written or not. Nothing is settled, so it can be tried again.
		return none, err
	case refused.Code == "conflict" && refused.Field == "proposal_id":
		// Written by an earlier try, or by another approver a moment ago. The tracker
		// says which issue and whose approval is on record, which may not be this
		// person's; without its word the approver is left unnamed, not guessed.
		verdict.Issue, verdict.By = p.Issue, refused.ApprovedBy
		if refused.Issue != "" {
			verdict.Issue = refused.Issue
		}
	case refused.Code == "forbidden":
		// The approver's own access ended between this server's question and the tracker's.
		// Nothing was written for them, and that settles nothing for the other approvers.
		return none, refusal("forbidden", "", "You can no longer approve this. Another approver can still finish it.")
	case refused.Code == "not_found" && finishing:
		// It was sent before and its answer was lost. The tracker finds no record of it, and
		// cannot write it now. That is not proof that nothing was written.
		return none, refusal("conflict", "", "This was approved before, and the write did not finish. It cannot be "+
			"finished now: the tracker cannot find what it is about for %s. Give the agent its access back and approve "+
			"again, or look at the issue's history.", p.AgentName)
	case refused.Code == "void":
		verdict = domain.Verdict{Status: domain.ProposalVoid, By: team.Me.Name, Note: refused.Message}
	default:
		// The agent reads what is stored, and the tracker's words are to the approver: they
		// can say what somebody else may no longer open.
		verdict = domain.Verdict{Status: domain.ProposalFailed, By: team.Me.Name, Note: notWritten}
		if err := d.audit(pending, who, "refused by the tracker", refused.Message); err != nil {
			return none, err
		}
		settled, err := d.settle(pending, who, verdict)
		if err == nil && settled.Note == notWritten {
			settled.Note = refused.Message
		}
		return settled, err
	}
	return d.settle(pending, who, verdict)
}

const notWritten = "The tracker refused to write this. Nothing was changed."

// canBeWritten refuses an approval that the tracker would refuse because somebody's access
// changed while the proposal waited. The proposal stays: it can be rejected, or approved
// once an owner has given the access back.
func canBeWritten(team ports.Team, p domain.Proposal) error {
	if out := agentOut(team, p); out != "" {
		return refusal("conflict", "", "%s, so it cannot be written. Reject it, or have an owner give the access back first.", out)
	}
	if id := p.Set.AssigneeID; id != nil && *id != "" {
		project := p.Project + ports.ProjectOf(p.Issue) // one of them is empty
		if !slices.ContainsFunc(team.Members, func(m ports.Member) bool { return m.ID == *id && m.MayHold(project) }) {
			return refusal("conflict", "", "The person this would hand the issue to can no longer work on it, so it "+
				"cannot be written. Reject it, or have an owner give them access first.")
		}
	}
	return nil
}

// Reject closes one proposal, with the note that says why. The note is required: the
// agent reads it, and so does whoever looks back at what was decided.
func (d *Desk) Reject(token, workspace, id, note string) (domain.Verdict, error) {
	var none domain.Verdict
	team, err := d.person(token, workspace)
	if err != nil {
		return none, err
	}
	if err := mayDecide(team); err != nil {
		return none, err
	}
	if err := d.switchedOff(false); err != nil {
		return none, err
	}
	why, err := domain.Prose("the note", note, domain.MaxRejectionNote, false)
	if err != nil {
		if domain.Strip(note) == "" {
			return none, refusal("invalid", "note", "Say why in a note. The agent reads it before it tries again.")
		}
		return none, refusal("invalid", "note", "That note cannot be kept: %s.", err)
	}
	pending, _, err := d.find(team, id)
	if err != nil {
		return none, err
	}
	who := "person:" + team.Me.Name
	status, standing := domain.Standing(pending, d.Clock())
	switch {
	case status == domain.ProposalWaiting:
		claimed, err := d.claim(pending, toReject+who)
		if err != nil {
			return none, err
		}
		if !claimed {
			return none, decided(domain.PendingChange{}, domain.ProposalApplying, none)
		}
	case unfinished(pending, toReject): // a rejection that never settled: nothing was written
	default:
		return none, decided(pending, status, standing)
	}
	verdict := domain.Verdict{Status: domain.ProposalRejected, By: team.Me.Name, Note: why}
	return d.settle(pending, who, verdict)
}
