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
}

// DeskRefusal is a request the desk refused. Code is one of the tracker's own codes.
type DeskRefusal struct{ Code, Field, Message string }

func (e *DeskRefusal) Error() string { return e.Message }

func refusal(code, field, format string, args ...any) error {
	return &DeskRefusal{Code: code, Field: field, Message: fmt.Sprintf(format, args...)}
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
}

// Inbox is the proposals waiting in one workspace. MayDecide says whether the person
// asking is one of its approvers; anyone in the workspace may look.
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

// settle records how a claimed proposal ended, and audits it.
func (d *Desk) settle(pending domain.PendingChange, who string, verdict domain.Verdict) error {
	verdict.At = d.Clock()
	if _, err := d.State.RecordOutcome(pending.ChangeID, verdict.Encode()); err != nil {
		return err
	}
	return d.audit(pending, who, verdict.Status, verdict.Note)
}

func (d *Desk) audit(pending domain.PendingChange, who, outcome, note string) error {
	detail := fmt.Sprintf("%s on %s: %s", pending.ChangeID, pending.TicketNumber, outcome)
	if note != "" {
		detail += ": " + domain.Truncate(domain.Visible(note), 200)
	}
	recorded := "refused"
	switch outcome {
	case "approved":
		recorded = "approved"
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
func (d *Desk) Waiting(token, workspace string) (Inbox, error) {
	team, err := d.person(token, workspace)
	if err != nil {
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
		if !is || p.Workspace != team.Workspace.Slug {
			continue
		}
		if p.Issue != "" {
			// Read as the agent that proposed: the server has no sight of its own.
			if issue, err := d.Tracker.Issue(p.Agent, p.Issue); err == nil {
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
			Reason: p.Reason, ProposedAt: pending.CreatedAt, ExpiresAt: pending.ExpiresAt,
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
	now := d.Clock()
	taken, err := d.State.Approve(pending.ChangeID, domain.HashToken(domain.Random(32), pending.Fingerprint), now, mark)
	if err != nil || !taken {
		return false, err
	}
	_, err = d.State.MarkUsed(pending.ChangeID, now)
	return true, err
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
	return d.settle(pending, who, verdict)
}

// find is a proposal of this workspace, whatever its standing.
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
	if !is || p.Workspace != team.Workspace.Slug {
		return none, domain.Proposal{}, missing
	}
	// The stored text is what was proposed, or nothing is decided.
	if domain.ProposalFingerprint(*pending.Change.WorkNote) != pending.Fingerprint {
		return none, domain.Proposal{}, refusal("conflict", "", "This proposal was altered after it was made. It cannot be decided.")
	}
	return *pending, p, nil
}

func decided(status string, verdict domain.Verdict) error {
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
	pending, p, err := d.find(team, id)
	if err != nil {
		return none, err
	}
	who := "person:" + team.Me.Name
	status, verdict := domain.Standing(pending, d.Clock())
	switch {
	case status == domain.ProposalWaiting:
		claimed, err := d.claim(pending, toApprove+who)
		if err != nil {
			return none, err
		}
		if !claimed {
			return none, decided(domain.ProposalApplying, verdict)
		}
	case unfinished(pending, toApprove):
		// An approval whose write never finished. Trying it again is safe: the tracker
		// writes a proposal once, whatever it is sent.
		if _, err := d.State.MarkUsed(id, d.Clock()); err != nil {
			return none, err
		}
	default:
		return none, decided(status, verdict)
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
		verdict.Issue = p.Issue // written by an earlier try
	case refused.Code == "void":
		verdict = domain.Verdict{Status: domain.ProposalVoid, By: team.Me.Name, Note: refused.Message}
	default:
		verdict = domain.Verdict{Status: domain.ProposalFailed, By: team.Me.Name, Note: refused.Message}
	}
	if err := d.settle(pending, who, verdict); err != nil {
		return none, err
	}
	return verdict, nil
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
			return none, decided(domain.ProposalApplying, none)
		}
	case unfinished(pending, toReject): // a rejection that never settled: nothing was written
		if _, err := d.State.MarkUsed(id, d.Clock()); err != nil {
			return none, err
		}
	default:
		return none, decided(status, standing)
	}
	verdict := domain.Verdict{Status: domain.ProposalRejected, By: team.Me.Name, Note: why}
	if err := d.settle(pending, who, verdict); err != nil {
		return none, err
	}
	return verdict, nil
}
