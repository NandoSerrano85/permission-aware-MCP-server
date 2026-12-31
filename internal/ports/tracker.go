package ports

import (
	"slices"
	"strings"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// TrackerRefusal means the tracker understood the request and refused it. Code is the
// tracker's own: not_found, conflict, invalid, forbidden, void, stale. Message is written
// for whoever asked and holds no credential.
//
// Issue and ApprovedBy are set only when the tracker refuses a proposal because it was
// already applied: the issue that was written, and the name of the person on record as
// having approved it.
type TrackerRefusal struct{ Code, Field, Message, Issue, ApprovedBy string }

func (e *TrackerRefusal) Error() string { return e.Message }

// Member is a person or an agent in a workspace.
type Member struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // "person" or "agent"
	Approver bool   `json:"approver"`
	Role     string `json:"role"` // viewer, member, approver or owner; "" for an agent
	// Ended is somebody whose access was ended. History still names them.
	Ended bool `json:"ended"`
	// Projects are the ones both this member and whoever asked can open, by key. There are
	// none once access has ended.
	Projects []string `json:"projects"`
}

// MayHold reports whether an issue in a project can be this member's to do. An agent
// takes an issue by claiming it, so it is a person's, and only of a role known to edit: one
// this server has not heard of holds nothing.
func (m Member) MayHold(project string) bool {
	return m.Kind == "person" && !m.Ended && slices.Contains([]string{"member", "approver", "owner"}, m.Role) &&
		slices.Contains(m.Projects, project)
}

// Project is one project of a workspace.
type Project struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// Team is a workspace as one of its members sees it. Projects are only those they can
// open: the tracker names no other to them.
type Team struct {
	Workspace struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"workspace"`
	Me       Member    `json:"me"`
	Members  []Member  `json:"members"`
	Projects []Project `json:"projects"`
}

// Missing reports a tracker from before roles and project access: it does not say which
// projects a member can open, which is not the same as none.
func (t Team) Missing() bool {
	return len(t.Members) == 0 || t.Me.Projects == nil || slices.ContainsFunc(t.Members, func(m Member) bool { return m.Projects == nil })
}

// Opens reports whether Me can open a project.
func (t Team) Opens(project string) bool {
	return slices.ContainsFunc(t.Projects, func(p Project) bool { return p.Key == project })
}

// ProjectOf is the project of an issue, from its key.
func ProjectOf(issue string) string {
	project, _, _ := strings.Cut(issue, "-")
	return project
}

// IssueRow is an issue in a list.
type IssueRow struct {
	Key        string   `json:"key"`
	Title      string   `json:"title"`
	Status     string   `json:"status"`
	Priority   *string  `json:"priority"`
	AssigneeID *string  `json:"assignee_id"`
	BlockedBy  []string `json:"blocked_by"`
	ClaimedBy  *string  `json:"claimed_by"`
	// HiddenBlockers counts open issues this one waits on that whoever asked cannot open.
	HiddenBlockers int  `json:"hidden_blockers"`
	Waiting        bool `json:"waiting"`
}

// Blocker is an issue another waits on.
type Blocker struct {
	Key    string `json:"key"`
	Title  string `json:"title"`
	Status string `json:"status"`
}

// HistoryEntry is one comment or event on an issue, oldest first.
type HistoryEntry struct {
	Type    string `json:"type"` // "event" or "comment"
	ActorID string `json:"actor_id"`
	Kind    string `json:"kind"`
	Text    string `json:"text"`
	At      string `json:"at"`
	Changes []struct {
		Field string `json:"field"`
		New   any    `json:"new"`
	} `json:"changes"`
}

// PullRequest is a pull request linked to an issue.
type PullRequest struct {
	Repository string `json:"repository"`
	Number     int    `json:"number"`
	State      string `json:"state"`
	Checks     string `json:"checks"`
}

// Issue is one issue in full.
type Issue struct {
	IssueRow
	Description string             `json:"description"`
	Criteria    []domain.Criterion `json:"criteria"`
	Blockers    []Blocker          `json:"blockers"`
	Claim       *struct {
		AgentID  string  `json:"agent_id"`
		Question *string `json:"question"`
	} `json:"claim"`
	PullRequests []PullRequest  `json:"pull_requests"`
	History      []HistoryEntry `json:"history"`
}

// Approved is a proposal as it is handed to the tracker to be written.
type Approved struct {
	ProposalID string             `json:"proposal_id"`
	Kind       string             `json:"kind"`
	Project    string             `json:"project,omitempty"`
	Issue      string             `json:"issue,omitempty"`
	Blocker    string             `json:"blocker,omitempty"`
	Set        domain.IssueFields `json:"set"`
	Expect     domain.IssueFields `json:"expect"`
}

// OldTracker is what is said of a tracker from before roles and project access. It was
// reached, so nobody is told that it was not.
const OldTracker = BackendError("the tracker is older than this server needs: it does not say which projects each member can open. Update the tracker first")

// Written is what the tracker has on record of a proposal: whether it was written, and then
// in which issue and by whose approval.
type Written struct {
	Written    bool   `json:"written"`
	Issue      string `json:"issue"`
	ApprovedBy string `json:"approved_by"`
}

// Tracker is the Zentik tracker. agent is always the agent's subject, as the tracker
// knows it. Its methods return a *TrackerRefusal when the tracker refuses, a BackendError
// when it cannot be asked, and a *RateLimitedError when it says to slow down.
type Tracker interface {
	// Team is the agent's one workspace.
	Team(agent string) (Team, error)
	// Ready lists issues open to agents: Ready, held by nobody and waiting on nothing.
	Ready(agent, project string, limit int) ([]IssueRow, error)
	Search(agent, text string, limit int) ([]IssueRow, error)
	Issue(agent, key string) (Issue, error)

	// The automatic tier: written at once, on an issue the agent holds or takes.
	Claim(agent, key string) (Issue, error)
	Release(agent, key string) (Issue, error)
	Comment(agent, key, text string) (Issue, error)
	Submit(agent, key, pullRequest string) (Issue, error)
	Ask(agent, key, question string) (Issue, error)

	// Apply writes a change a person approved. approver is that person's own sign-in
	// token, which the tracker checks itself; this server never reads it.
	Apply(agent, approver string, change Approved) (Issue, error)
	// IssueFor is one issue as that person reads it. It is nobody else's request: an agent's
	// claim runs on while people look.
	IssueFor(token, workspace, key string) (Issue, error)
	// Look asks, as that person, whether a proposal was written. It writes nothing. A
	// proposal in a project they cannot open reads as not written.
	Look(token, workspace, proposalID string) (Written, error)
	// Person is a workspace as the person whose sign-in token this is sees it. The tracker
	// refuses a token that is not a member's.
	Person(token, workspace string) (Team, error)
}
