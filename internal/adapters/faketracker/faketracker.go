// Package faketracker is an in-memory stand-in for the Zentik tracker, for tests. It
// keeps the tracker's rules that this server relies on: one holder per issue, routine
// writes only by the holder, an approved change only with an approver's token, and a
// change refused as void when a field it expects has moved. Passing against it says
// nothing about the real tracker, which has its own tests for each of these.
package faketracker

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// Tracker is one workspace.
type Tracker struct {
	mu       sync.Mutex
	Slug     string
	members  []ports.Member
	subjects map[string]string // an agent's subject, or a person's token, to a member id
	projects []ports.Project
	issues   map[string]*ports.Issue
	order    []string
	limited  map[string][]string  // member id: the projects they can open, if not all
	applied  map[string][2]string // proposal id: the issue written, who approved
	// Applies counts changes written by Apply; Writes counts every write.
	Applies, Writes int
	// FailWith makes every call fail as if the tracker could not be reached.
	FailWith string
}

var _ ports.Tracker = (*Tracker)(nil)

// New makes a workspace with one project, CHK.
func New(slug string) *Tracker {
	return &Tracker{Slug: slug, subjects: map[string]string{}, issues: map[string]*ports.Issue{},
		limited: map[string][]string{}, applied: map[string][2]string{}, projects: []ports.Project{{Key: "CHK", Name: "Checkout"}}}
}

// AddMember adds a person (signIn is their token) or an agent (signIn is its subject).
func (t *Tracker) AddMember(name, kind, signIn string, approver bool) string {
	id := fmt.Sprintf("m-%d", len(t.members)+1)
	role := ""
	if kind == "person" {
		role = map[bool]string{true: "approver", false: "member"}[approver]
	}
	t.members = append(t.members, ports.Member{ID: id, Name: name, Kind: kind, Approver: approver, Role: role})
	t.subjects[kind+":"+signIn] = id
	return id
}

// AddProject adds a project, which everybody not limited can open.
func (t *Tracker) AddProject(key, name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.projects = append(t.projects, ports.Project{Key: key, Name: name})
}

// Limit is an owner's change to somebody's access: from now on they can open only these
// projects.
func (t *Tracker) Limit(id string, projects ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.limited[id] = append([]string{}, projects...)
}

// Change alters a member as an owner would.
func (t *Tracker) Change(id string, change func(*ports.Member)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	change(&t.members[slices.IndexFunc(t.members, func(m ports.Member) bool { return m.ID == id })])
}

func (t *Tracker) opens(id, issue string) bool {
	projects, limited := t.limited[id]
	return !limited || slices.Contains(projects, ports.ProjectOf(issue))
}

// AddIssue adds an issue to CHK and returns its key.
func (t *Tracker) AddIssue(title, status, description string) string {
	return t.AddIssueIn("CHK", title, status, description)
}

// AddIssueIn adds an issue to a project and returns its key.
func (t *Tracker) AddIssueIn(project, title, status, description string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.add(project, title, status, description).Key
}

func (t *Tracker) add(project, title, status, description string) *ports.Issue {
	key := fmt.Sprintf("%s-%d", project, len(t.order)+1)
	issue := &ports.Issue{IssueRow: ports.IssueRow{Key: key, Title: title, Status: status, BlockedBy: []string{}},
		Description: description, Criteria: []domain.Criterion{}}
	t.issues[key], t.order = issue, append(t.order, key)
	return issue
}

// Edit changes an issue as a person would, behind the server's back.
func (t *Tracker) Edit(key string, change func(*ports.Issue)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	change(t.issues[key])
}

// Snapshot is every issue as text, to compare before and after.
func (t *Tracker) Snapshot() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out strings.Builder
	for _, key := range t.order {
		fmt.Fprintf(&out, "%+v\n", *t.issues[key])
	}
	return out.String()
}

func refuse(code, field, message string) error {
	return &ports.TrackerRefusal{Code: code, Field: field, Message: message}
}

func (t *Tracker) member(kind, signIn string) (ports.Member, error) {
	if t.FailWith != "" {
		return ports.Member{}, ports.BackendError(t.FailWith)
	}
	id, known := t.subjects[kind+":"+signIn]
	at := slices.IndexFunc(t.members, func(m ports.Member) bool { return m.ID == id })
	if known && t.members[at].Ended {
		return ports.Member{}, refuse("not_found", "", "No workspace has that address, or you are not in it.")
	}
	if !known {
		if kind == "person" {
			return ports.Member{}, refuse("unauthenticated", "", "Sign in first.")
		}
		return ports.Member{}, refuse("not_found", "", "No agent has that sign-in.")
	}
	return t.members[at], nil
}

func (t *Tracker) team(me ports.Member) ports.Team {
	team := ports.Team{Me: me, Projects: []ports.Project{}}
	for _, p := range t.projects {
		if t.opens(me.ID, p.Key) {
			team.Projects = append(team.Projects, p)
		}
	}
	for _, m := range t.members {
		m.Projects = []string{}
		for _, p := range team.Projects {
			if !m.Ended && t.opens(m.ID, p.Key) {
				m.Projects = append(m.Projects, p.Key)
			}
		}
		team.Members = append(team.Members, m)
	}
	team.Workspace.Slug, team.Workspace.Name = t.Slug, "Team"
	return team
}

func (t *Tracker) Team(agent string) (ports.Team, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	me, err := t.member("agent", agent)
	return t.team(me), err
}

func (t *Tracker) Person(token, workspace string) (ports.Team, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	me, err := t.member("person", token)
	if err == nil && workspace != t.Slug {
		err = refuse("not_found", "", "No workspace has that address, or you are not in it.")
	}
	return t.team(me), err
}

func (t *Tracker) open(issue *ports.Issue) bool {
	for _, key := range issue.BlockedBy {
		if t.issues[key].Status != "done" {
			return false
		}
	}
	return issue.Status == "ready" && issue.AssigneeID == nil && issue.ClaimedBy == nil
}

func (t *Tracker) rows(agent string, limit int, keep func(*ports.Issue) bool) ([]ports.IssueRow, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	me, err := t.member("agent", agent)
	if err != nil {
		return nil, err
	}
	out := []ports.IssueRow{}
	for _, key := range t.order {
		if issue := t.issues[key]; t.opens(me.ID, key) && keep(issue) && len(out) < limit {
			out = append(out, issue.IssueRow)
		}
	}
	return out, nil
}

func (t *Tracker) Ready(agent, project string, limit int) ([]ports.IssueRow, error) {
	return t.rows(agent, limit, t.open)
}

func (t *Tracker) Search(agent, text string, limit int) ([]ports.IssueRow, error) {
	return t.rows(agent, limit, func(issue *ports.Issue) bool {
		return strings.Contains(strings.ToLower(issue.Title), strings.ToLower(text))
	})
}

// on runs one call on an issue. held requires the agent to hold it.
func (t *Tracker) on(agent, key string, held bool, do func(me ports.Member, issue *ports.Issue) error) (ports.Issue, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	me, err := t.member("agent", agent)
	if err != nil {
		return ports.Issue{}, err
	}
	issue, found := t.issues[key]
	if !found || !t.opens(me.ID, key) {
		return ports.Issue{}, refuse("not_found", "", "No issue has that key.")
	}
	if held && (issue.ClaimedBy == nil || *issue.ClaimedBy != me.ID) {
		return ports.Issue{}, refuse("forbidden", "", "You do not hold "+key+". Claim an issue before you work on it.")
	}
	if do != nil {
		if err := do(me, issue); err != nil {
			return ports.Issue{}, err
		}
		t.Writes++
	}
	return *issue, nil
}

func (t *Tracker) Issue(agent, key string) (ports.Issue, error) { return t.on(agent, key, false, nil) }

func (t *Tracker) Claim(agent, key string) (ports.Issue, error) {
	return t.on(agent, key, false, func(me ports.Member, issue *ports.Issue) error {
		if !t.open(issue) {
			return refuse("conflict", "", key+" is not open to agents.")
		}
		for _, other := range t.issues {
			if other.ClaimedBy != nil && *other.ClaimedBy == me.ID {
				return refuse("conflict", "", "You already hold "+other.Key+".")
			}
		}
		issue.ClaimedBy, issue.Status = &me.ID, "in_progress"
		return nil
	})
}

func (t *Tracker) Release(agent, key string) (ports.Issue, error) {
	return t.on(agent, key, true, func(_ ports.Member, issue *ports.Issue) error {
		issue.ClaimedBy, issue.Status, issue.Waiting = nil, "ready", false
		return nil
	})
}

func (t *Tracker) Comment(agent, key, text string) (ports.Issue, error) {
	return t.on(agent, key, true, func(me ports.Member, issue *ports.Issue) error {
		issue.History = append(issue.History, ports.HistoryEntry{Type: "comment", ActorID: me.ID, Text: text})
		return nil
	})
}

func (t *Tracker) Submit(agent, key, pullRequest string) (ports.Issue, error) {
	return t.on(agent, key, true, func(_ ports.Member, issue *ports.Issue) error {
		issue.PullRequests = append(issue.PullRequests, ports.PullRequest{Repository: pullRequest, State: "open"})
		issue.ClaimedBy, issue.Status = nil, "in_review"
		return nil
	})
}

func (t *Tracker) Ask(agent, key, question string) (ports.Issue, error) {
	return t.on(agent, key, true, func(_ ports.Member, issue *ports.Issue) error {
		issue.Waiting = true
		return nil
	})
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func void(field string) error {
	return refuse("void", field, "The "+field+" changed after this was proposed. Nothing was written.")
}

func (t *Tracker) Apply(agent, approver string, change ports.Approved) (ports.Issue, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.member("agent", agent); err != nil {
		return ports.Issue{}, err
	}
	by, err := t.member("person", approver)
	if _, down := err.(ports.BackendError); down {
		return ports.Issue{}, err
	}
	if err != nil || by.Kind != "person" || !by.Approver ||
		!t.opens(by.ID, change.Project+change.Issue) || change.Blocker != "" && !t.opens(by.ID, change.Blocker) {
		return ports.Issue{}, refuse("forbidden", "", "A change like this needs the approval of a person named as an approver.")
	}
	if was, applied := t.applied[change.ProposalID]; applied {
		return ports.Issue{}, &ports.TrackerRefusal{Code: "conflict", Field: "proposal_id",
			Message: "That proposal has already been applied.", Issue: was[0], ApprovedBy: was[1]}
	}
	var issue *ports.Issue
	if change.Kind == domain.ProposeCreate {
		issue = t.add(change.Project, text(change.Set.Title), "backlog", text(change.Set.Description))
		if change.Set.Criteria != nil {
			issue.Criteria = *change.Set.Criteria
		}
		issue.Priority = change.Set.Priority
	} else {
		found := false
		if issue, found = t.issues[change.Issue]; !found {
			return ports.Issue{}, refuse("not_found", "", "No issue has that key.")
		}
		set, was := change.Set, change.Expect
		blocked := slices.Contains(issue.BlockedBy, change.Blocker)
		switch {
		case change.Kind == domain.ProposeClose && text(was.Status) != issue.Status:
			return ports.Issue{}, void("status")
		case change.Kind == domain.ProposeAddBlocker && blocked, change.Kind == domain.ProposeRemoveBlocker && !blocked:
			return ports.Issue{}, void("blockers")
		case set.Description != nil && text(was.Description) != issue.Description:
			return ports.Issue{}, void("description")
		case set.Criteria != nil && (was.Criteria == nil || !slices.Equal(*was.Criteria, issue.Criteria)):
			return ports.Issue{}, void("criteria")
		case set.Priority != nil && (was.Priority == nil || *was.Priority != text(issue.Priority)):
			return ports.Issue{}, void("priority")
		case set.AssigneeID != nil && (was.AssigneeID == nil || *was.AssigneeID != text(issue.AssigneeID)):
			return ports.Issue{}, void("assignee")
		}
		switch change.Kind {
		case domain.ProposeClose:
			issue.Status = "done"
		case domain.ProposeAddBlocker:
			issue.BlockedBy = append(issue.BlockedBy, change.Blocker)
		case domain.ProposeRemoveBlocker:
			issue.BlockedBy = slices.DeleteFunc(issue.BlockedBy, func(k string) bool { return k == change.Blocker })
		}
		if set.Description != nil {
			issue.Description = *set.Description
		}
		if set.Criteria != nil {
			issue.Criteria = *set.Criteria
		}
		if set.Priority != nil {
			issue.Priority = set.Priority
		}
		if set.AssigneeID != nil {
			issue.AssigneeID = set.AssigneeID
		}
	}
	t.applied[change.ProposalID] = [2]string{issue.Key, by.Name}
	t.Applies++
	t.Writes++
	return *issue, nil
}
