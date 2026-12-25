package ports

import (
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
}

// Project is one project of a workspace.
type Project struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// Team is a workspace as one of its members sees it.
type Team struct {
	Workspace struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"workspace"`
	Me       Member    `json:"me"`
	Members  []Member  `json:"members"`
	Projects []Project `json:"projects"`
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
	Waiting    bool     `json:"waiting"`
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
	// Person is a workspace as the person whose sign-in token this is sees it. The tracker
	// refuses a token that is not a member's.
	Person(token, workspace string) (Team, error)
}
