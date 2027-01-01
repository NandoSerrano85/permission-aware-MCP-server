package service

// The tracker's ten tools. Every call passes the same gate as a ticket tool: rate limits,
// the operator's switches, tool scope, and validation, in that order, and every outcome
// is audited.
//
// Three kinds of tool:
//   - reads, which return issue text cleaned and labelled as data;
//   - the automatic tier (domain.AutomaticTier), written at once, which the tracker
//     accepts only on an issue this agent holds or is taking;
//   - propose_change, which writes nothing. It stores the exact change for a person to
//     decide (desk.go). The agent gets an id to ask about, and never a token.

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"encoding/json"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const (
	// A decided or expired proposal is kept this long, so the agent can still ask how it
	// ended, and then deleted.
	proposalRetention = 30 * 24 * 3600
	// How much of a description, and how many comments, a read returns.
	maxDescriptionOut = 20000
	maxCommentsOut    = 30
	// ChangeNotFound is the same words for a change that does not exist and one that is
	// another agent's.
	ChangeNotFound = "change not found"
)

// agent is the subject the tracker knows this user by, or "".
func (s *Service) agent() string { return s.Policy.Users[s.User].Subject }

// enterTracker is enter, for a tracker tool.
func (s *Service) enterTracker(tool string, arguments domain.Object) error {
	if err := s.enter(tool, arguments); err != nil {
		return err
	}
	reason := ""
	switch {
	case s.Tracker == nil:
		reason = "this server is not connected to a tracker"
	case s.agent() == "":
		reason = fmt.Sprintf("user '%s' has no subject, so the tracker cannot tell which agent it is", s.User)
	}
	if reason != "" {
		return s.deny(tool, arguments, "not permitted: "+reason, reason, "denied")
	}
	return nil
}

// guardTracker turns a failed step into an audited refusal. What the tracker says is
// cleaned like any other text from it.
func (s *Service) guardTracker(tool string, arguments domain.Object, err error) error {
	var refused *ports.TrackerRefusal
	if errors.As(err, &refused) {
		said := domain.CleanText(refused.Message)
		return s.deny(tool, arguments, "refused by the tracker: "+said, "tracker: "+refused.Code+": "+said, "denied")
	}
	return s.guard(tool, arguments, err)
}

func clean(text string, most int) string {
	if domain.Length(text) > most {
		return domain.CleanText(domain.Truncate(text, most)) + " [truncated]"
	}
	return domain.CleanText(text)
}

// names maps member ids to names, for what an agent reads.
type names map[string]string

func (n names) of(id *string) any {
	if id == nil || *id == "" {
		return nil
	}
	if name, known := n[*id]; known {
		return domain.CleanText(name)
	}
	return "someone no longer in the workspace"
}

func (s *Service) names(tool string, arguments domain.Object) (names, ports.Team, error) {
	team, err := s.Tracker.Team(s.agent())
	if err != nil {
		return nil, team, s.guardTracker(tool, arguments, err)
	}
	out := names{}
	for _, m := range team.Members {
		out[m.ID] = m.Name
	}
	return out, team, nil
}

func issueRow(row ports.IssueRow, who names) domain.Object {
	blocked := make([]any, len(row.BlockedBy))
	for i, key := range row.BlockedBy {
		blocked[i] = key
	}
	var priority any
	if row.Priority != nil {
		priority = *row.Priority
	}
	return domain.Object{
		{Key: "issue", Value: row.Key},
		{Key: "title", Value: domain.CleanText(row.Title)},
		{Key: "status", Value: row.Status},
		{Key: "priority", Value: priority},
		{Key: "assignee", Value: who.of(row.AssigneeID)},
		{Key: "held_by_agent", Value: who.of(row.ClaimedBy)},
		{Key: "waiting_on_a_person", Value: row.Waiting},
		{Key: "blocked_by", Value: blocked},
		{Key: "blocked_by_issues_you_cannot_open", Value: row.HiddenBlockers},
	}
}

func issueView(issue ports.Issue, who names) domain.Object {
	out := append(issueRow(issue.IssueRow, who), domain.Field{Key: "description", Value: clean(issue.Description, maxDescriptionOut)})
	criteria := []any{}
	for _, c := range issue.Criteria {
		criteria = append(criteria, domain.Object{{Key: "text", Value: domain.CleanText(c.Text)}, {Key: "done", Value: c.Done}})
	}
	blockers := []any{}
	for _, b := range issue.Blockers {
		blockers = append(blockers, domain.Object{{Key: "issue", Value: b.Key},
			{Key: "title", Value: domain.CleanText(b.Title)}, {Key: "status", Value: b.Status}})
	}
	pulls := []any{}
	for _, p := range issue.PullRequests {
		pulls = append(pulls, domain.Object{{Key: "repository", Value: p.Repository},
			{Key: "number", Value: json.Number(fmt.Sprint(p.Number))}, {Key: "state", Value: p.State}, {Key: "checks", Value: p.Checks}})
	}
	// What people and agents said, newest last: comments, questions and their answers.
	said := []any{}
	for _, entry := range issue.History {
		kind, text := "", entry.Text
		switch {
		case entry.Type == "comment":
			kind = "comment"
		case entry.Kind == "asked" || entry.Kind == "answered":
			kind = map[string]string{"asked": "question", "answered": "answer"}[entry.Kind]
			if len(entry.Changes) > 0 {
				text, _ = entry.Changes[0].New.(string)
			}
		default:
			continue
		}
		actor := entry.ActorID
		said = append(said, domain.Object{{Key: "kind", Value: kind}, {Key: "by", Value: who.of(&actor)},
			{Key: "at", Value: entry.At}, {Key: "text", Value: domain.CleanText(text)}})
	}
	if len(said) > maxCommentsOut {
		said = said[len(said)-maxCommentsOut:]
	}
	var question any
	if issue.Claim != nil && issue.Claim.Question != nil {
		question = domain.CleanText(*issue.Claim.Question)
	}
	return append(out,
		domain.Field{Key: "criteria", Value: criteria},
		domain.Field{Key: "blockers", Value: blockers},
		domain.Field{Key: "pull_requests", Value: pulls},
		domain.Field{Key: "open_question", Value: question},
		domain.Field{Key: "said", Value: said},
		domain.Field{Key: "handling", Value: domain.HandlingIssues})
}

func (s *Service) list(tool string, arguments domain.Object, rows []ports.IssueRow, who names) (domain.Object, error) {
	issues := make([]any, len(rows))
	for i, row := range rows {
		issues[i] = issueRow(row, who)
	}
	if err := s.audit(tool, arguments, "allowed", fmt.Sprintf("%d issues", len(rows))); err != nil {
		return nil, err
	}
	return domain.Object{{Key: "issues", Value: issues}, {Key: "handling", Value: domain.HandlingIssues}}, nil
}

// FindReadyIssues lists issues open to agents: Ready, held by nobody, waiting on nothing.
func (s *Service) FindReadyIssues(project *string, size json.Number) (domain.Object, error) {
	const tool = domain.FindReadyIssues
	arguments := domain.Object{{Key: "project", Value: project}, {Key: "limit", Value: size}}
	if err := s.enterTracker(tool, arguments); err != nil {
		return nil, err
	}
	count, err := limit(size)
	key := ""
	if err == nil && project != nil {
		key, err = domain.ProjectKey(*project)
	}
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	who, _, err := s.names(tool, arguments)
	if err != nil {
		return nil, err
	}
	rows, err := s.Tracker.Ready(s.agent(), key, count)
	if err != nil {
		return nil, s.guardTracker(tool, arguments, err)
	}
	return s.list(tool, arguments, rows, who)
}

// SearchIssues searches the agent's workspace by words in the title.
func (s *Service) SearchIssues(text string, size json.Number) (domain.Object, error) {
	const tool = domain.SearchIssues
	arguments := domain.Object{{Key: "text", Value: text}, {Key: "limit", Value: size}}
	if err := s.enterTracker(tool, arguments); err != nil {
		return nil, err
	}
	term, err := domain.SearchTerm(text)
	count := 0
	if err == nil {
		count, err = limit(size)
	}
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	who, _, err := s.names(tool, arguments)
	if err != nil {
		return nil, err
	}
	rows, err := s.Tracker.Search(s.agent(), term, count)
	if err != nil {
		return nil, s.guardTracker(tool, arguments, err)
	}
	return s.list(tool, arguments, rows, who)
}

// onIssue runs one call that names an issue and answers with it.
func (s *Service) onIssue(tool string, arguments domain.Object, issue string, did string,
	call func(key string) (ports.Issue, error)) (domain.Object, error) {
	if err := s.enterTracker(tool, arguments); err != nil {
		return nil, err
	}
	key, err := domain.IssueKey(issue)
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	who, _, err := s.names(tool, arguments)
	if err != nil {
		return nil, err
	}
	got, err := call(key)
	if err != nil {
		return nil, s.guardTracker(tool, arguments, err)
	}
	outcome := "allowed"
	if domain.Writes(tool) {
		outcome = "committed"
	}
	if err := s.audit(tool, arguments, outcome, key+": "+did); err != nil {
		return nil, err
	}
	return issueView(got, who), nil
}

// GetIssue reads one issue.
func (s *Service) GetIssue(issue string) (domain.Object, error) {
	return s.onIssue(domain.GetIssue, domain.Object{{Key: "issue", Value: issue}}, issue, "read",
		func(key string) (ports.Issue, error) { return s.Tracker.Issue(s.agent(), key) })
}

// ClaimIssue takes an issue that is open to agents. Of any number of agents that ask at
// once, the tracker lets one have it.
func (s *Service) ClaimIssue(issue string) (domain.Object, error) {
	return s.onIssue(domain.ClaimIssue, domain.Object{{Key: "issue", Value: issue}}, issue, "claimed",
		func(key string) (ports.Issue, error) { return s.Tracker.Claim(s.agent(), key) })
}

// ReleaseIssue gives back an issue this agent holds.
func (s *Service) ReleaseIssue(issue string) (domain.Object, error) {
	return s.onIssue(domain.ReleaseIssue, domain.Object{{Key: "issue", Value: issue}}, issue, "released",
		func(key string) (ports.Issue, error) { return s.Tracker.Release(s.agent(), key) })
}

// AddComment comments on an issue this agent holds.
func (s *Service) AddComment(issue, text string) (domain.Object, error) {
	return s.onIssue(domain.AddComment, domain.Object{{Key: "issue", Value: issue}, {Key: "text", Value: text}}, issue,
		"comment added", func(key string) (ports.Issue, error) {
			comment, err := domain.Prose("the comment", text, domain.MaxCommentChars, false)
			if err != nil {
				return ports.Issue{}, err
			}
			return s.Tracker.Comment(s.agent(), key, comment)
		})
}

// SubmitForReview links a pull request to an issue this agent holds and moves the issue
// to In review, which ends the agent's hold on it.
func (s *Service) SubmitForReview(issue, pullRequest string) (domain.Object, error) {
	arguments := domain.Object{{Key: "issue", Value: issue}, {Key: "pull_request", Value: pullRequest}}
	return s.onIssue(domain.SubmitForReview, arguments, issue, "submitted for review",
		func(key string) (ports.Issue, error) {
			link, err := domain.OneLine("the pull request", pullRequest, domain.MaxPullRequest)
			if err != nil {
				return ports.Issue{}, err
			}
			return s.Tracker.Submit(s.agent(), key, link)
		})
}

// AskPerson asks the people on an issue this agent holds a question, and marks the issue
// as waiting on them.
func (s *Service) AskPerson(issue, question string) (domain.Object, error) {
	arguments := domain.Object{{Key: "issue", Value: issue}, {Key: "question", Value: question}}
	return s.onIssue(domain.AskPerson, arguments, issue, "question asked", func(key string) (ports.Issue, error) {
		asked, err := domain.Prose("the question", question, domain.MaxQuestionChars, false)
		if err != nil {
			return ports.Issue{}, err
		}
		return s.Tracker.Ask(s.agent(), key, asked)
	})
}

// Proposed is what propose_change was called with. Nil means not given.
type Proposed struct {
	Kind, Reason                                   string
	Issue, Project, Blocker                        *string
	Title, Description, Criteria, Priority, Assign *string
}

func (p Proposed) arguments() domain.Object {
	return domain.Object{{Key: "kind", Value: p.Kind}, {Key: "reason", Value: p.Reason},
		{Key: "issue", Value: p.Issue}, {Key: "project", Value: p.Project}, {Key: "blocker", Value: p.Blocker},
		{Key: "title", Value: p.Title}, {Key: "description", Value: p.Description}, {Key: "criteria", Value: p.Criteria},
		{Key: "priority", Value: p.Priority}, {Key: "assignee", Value: p.Assign}}
}

// only refuses arguments that a kind of proposal does not take, so that a proposal is
// never wider than it reads.
func only(kind string, given map[string]*string, allowed ...string) error {
	var extra []string
	for name, value := range given {
		if value != nil && !slices.Contains(allowed, name) {
			extra = append(extra, name)
		}
	}
	if len(extra) > 0 {
		slices.Sort(extra)
		return domain.InvalidInput(fmt.Sprintf("a proposal of kind %s does not take: %s", kind, strings.Join(extra, ", ")))
	}
	return nil
}

func need(kind, name string, value *string) (string, error) {
	if value == nil {
		return "", domain.InvalidInput(fmt.Sprintf("a proposal of kind %s needs %s", kind, name))
	}
	return *value, nil
}

func textOr(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// build validates a proposal and reads from the tracker what each field involved is now.
func (s *Service) build(in Proposed, team ports.Team) (domain.Proposal, error) {
	p := domain.Proposal{Workspace: team.Workspace.Slug, Agent: s.agent(), AgentName: team.Me.Name, Kind: in.Kind}
	var err error
	if p.Reason, err = domain.Prose("the reason", in.Reason, domain.MaxReasonChars, false); err != nil {
		return p, err
	}
	given := map[string]*string{"issue": in.Issue, "project": in.Project, "blocker": in.Blocker, "title": in.Title,
		"description": in.Description, "criteria": in.Criteria, "priority": in.Priority, "assignee": in.Assign}
	fields := func(current []domain.Criterion) error {
		if in.Description != nil {
			text, err := domain.Prose("the description", *in.Description, domain.MaxDescription, true)
			if err != nil {
				return err
			}
			p.Set.Description = &text
		}
		if in.Criteria != nil {
			criteria, err := domain.CriteriaFromLines(*in.Criteria, current)
			if err != nil {
				return err
			}
			p.Set.Criteria = &criteria
		}
		if in.Priority != nil {
			priority := domain.Lower(domain.Strip(*in.Priority))
			if priority == "none" {
				priority = ""
			}
			if !slices.Contains(domain.Priorities, priority) {
				return domain.InvalidInput("priority must be urgent, high, medium, low or none")
			}
			p.Set.Priority = &priority
		}
		return nil
	}
	switch in.Kind {
	case domain.ProposeCreate:
		if err := only(in.Kind, given, "project", "title", "description", "criteria", "priority"); err != nil {
			return p, err
		}
		project, err := need(in.Kind, "project", in.Project)
		if err != nil {
			return p, err
		}
		if p.Project, err = domain.ProjectKey(project); err != nil {
			return p, err
		}
		if !team.Opens(p.Project) {
			return p, domain.InvalidInput("no project has that key")
		}
		title, err := need(in.Kind, "title", in.Title)
		if err != nil {
			return p, err
		}
		if title, err = domain.OneLine("the title", title, domain.MaxIssueTitle); err != nil {
			return p, err
		}
		p.Set.Title = &title
		return p, fields(nil)
	case domain.ProposeClose, domain.ProposeUpdate, domain.ProposeAddBlocker, domain.ProposeRemoveBlocker:
	default:
		return p, domain.InvalidInput("kind must be create, close, update, add_blocker or remove_blocker")
	}
	issue, err := need(in.Kind, "issue", in.Issue)
	if err != nil {
		return p, err
	}
	if p.Issue, err = domain.IssueKey(issue); err != nil {
		return p, err
	}
	switch in.Kind {
	case domain.ProposeClose:
		err = only(in.Kind, given, "issue")
	case domain.ProposeUpdate:
		err = only(in.Kind, given, "issue", "description", "criteria", "priority", "assignee")
	default:
		if err = only(in.Kind, given, "issue", "blocker"); err == nil {
			var blocker string
			if blocker, err = need(in.Kind, "blocker", in.Blocker); err == nil {
				p.Blocker, err = domain.IssueKey(blocker)
			}
		}
	}
	if err != nil {
		return p, err
	}
	now, err := s.Tracker.Issue(s.agent(), p.Issue)
	if err != nil {
		return p, err
	}
	p.IssueName = now.Title
	blocked := slices.Contains(now.BlockedBy, p.Blocker) ||
		slices.ContainsFunc(now.Blockers, func(b ports.Blocker) bool { return b.Key == p.Blocker })
	switch in.Kind {
	case domain.ProposeClose:
		if now.Status == "done" {
			return p, domain.InvalidInput(p.Issue + " is already done")
		}
		p.Was.Status = &now.Status
	case domain.ProposeAddBlocker, domain.ProposeRemoveBlocker:
		if p.Blocker == p.Issue {
			return p, domain.InvalidInput("an issue cannot wait on itself")
		}
		if blocked == (in.Kind == domain.ProposeAddBlocker) {
			return p, domain.InvalidInput(map[bool]string{true: p.Issue + " already waits on " + p.Blocker,
				false: p.Issue + " does not wait on " + p.Blocker}[blocked])
		}
		other, err := s.Tracker.Issue(s.agent(), p.Blocker)
		if err != nil {
			return p, err
		}
		p.BlockerIs = other.Title
	case domain.ProposeUpdate:
		if err := fields(now.Criteria); err != nil {
			return p, err
		}
		if in.Assign != nil {
			id, err := member(team, ports.ProjectOf(p.Issue), *in.Assign)
			if err != nil {
				return p, err
			}
			p.Set.AssigneeID = &id
		}
		// Each field the proposal sets, as it reads now. A field that would not change is
		// left out, so the person is shown only what would.
		if p.Set.Description != nil {
			if *p.Set.Description == now.Description {
				p.Set.Description = nil
			} else {
				p.Was.Description = &now.Description
			}
		}
		if p.Set.Criteria != nil {
			if slices.Equal(*p.Set.Criteria, now.Criteria) {
				p.Set.Criteria = nil
			} else {
				was := slices.Clone(now.Criteria)
				if was == nil {
					was = []domain.Criterion{}
				}
				p.Was.Criteria = &was
			}
		}
		if p.Set.Priority != nil {
			if was := textOr(now.Priority); *p.Set.Priority == was {
				p.Set.Priority = nil
			} else {
				p.Was.Priority = &was
			}
		}
		if p.Set.AssigneeID != nil {
			if was := textOr(now.AssigneeID); *p.Set.AssigneeID == was {
				p.Set.AssigneeID = nil
			} else {
				p.Was.AssigneeID = &was
			}
		}
		if p.Set == (domain.IssueFields{}) {
			return p, domain.InvalidInput("this would change nothing: " + p.Issue + " already reads that way")
		}
	}
	return p, nil
}

// member finds who an agent means by a name, among those who can hold an issue in this
// project. "nobody" is nobody.
func member(team ports.Team, project, name string) (id string, err error) {
	name = domain.Strip(name)
	if domain.Fold(name) == "nobody" {
		return "", nil
	}
	found := 0
	for _, m := range team.Members {
		if domain.Fold(m.Name) == domain.Fold(name) && m.MayHold(project) {
			id = m.ID
			found++
		}
	}
	if found != 1 {
		return "", domain.InvalidInput("assignee must be the name of one member who can work on issues in this project, or nobody")
	}
	return id, nil
}

// ProposeChange stores one exact change for a person to decide. Nothing is written to
// the tracker, and nothing this returns can be used to write it.
func (s *Service) ProposeChange(in Proposed) (domain.Object, error) {
	const tool = domain.ProposeChange
	arguments := in.arguments()
	if err := s.enterTracker(tool, arguments); err != nil {
		return nil, err
	}
	_, team, err := s.names(tool, arguments)
	if err != nil {
		return nil, err
	}
	proposal, err := s.build(in, team)
	if err != nil {
		return nil, s.guardTracker(tool, arguments, err)
	}
	now := s.Clock()
	open, err := s.State.OpenChanges(now)
	if err != nil {
		return nil, err
	}
	waiting := 0
	for _, pending := range open {
		if other, is := domain.DecodeProposal(pending.Change.WorkNote); is && other.Agent == proposal.Agent {
			waiting++
		}
	}
	if waiting >= domain.MaxOpenProposals {
		reason := fmt.Sprintf("%d of your proposals are waiting for a person already; wait for some to be decided", waiting)
		return nil, s.deny(tool, arguments, "refused: "+reason, reason, "refused")
	}
	stored := proposal.Encode()
	pending := domain.PendingChange{
		ChangeID:        "chg_" + domain.Random(12),
		User:            s.User,
		TicketNumber:    proposal.Issue + proposal.Project, // one of them is empty
		TicketSysID:     proposal.Workspace,
		Change:          domain.Change{WorkNote: &stored},
		Fingerprint:     domain.ProposalFingerprint(stored),
		CreatedAt:       now,
		ExpiresAt:       now + domain.ProposalHours*3600,
		Risk:            domain.High,
		ApprovalsNeeded: 1,
	}
	if err := s.State.PurgePending(now - proposalRetention); err != nil {
		return nil, err
	}
	if err := s.State.AddPending(pending); err != nil {
		return nil, err
	}
	// Counted again now that it is stored. Calls that arrive together each pass the
	// count above; here each sees the others' proposals, and one that finds the agent
	// over the limit withdraws its own. So the limit is never exceeded, at the price
	// that calls racing at the limit may all be refused.
	if open, err = s.State.OpenChanges(now); err != nil {
		return nil, err
	}
	waiting = 0
	for _, other := range open {
		if stored, is := domain.DecodeProposal(other.Change.WorkNote); is && stored.Agent == proposal.Agent {
			waiting++
		}
	}
	if waiting > domain.MaxOpenProposals {
		if err := s.withdraw(pending); err != nil {
			return nil, err
		}
		reason := fmt.Sprintf("%d of your proposals are waiting for a person already; wait for some to be decided", domain.MaxOpenProposals)
		return nil, s.deny(tool, arguments, "refused: "+reason, reason, "refused")
	}
	if err := s.audit(tool, arguments, "previewed",
		fmt.Sprintf("%s: %s on %s proposed: nothing written", pending.ChangeID, proposal.Kind, pending.TicketNumber)); err != nil {
		return nil, err
	}
	return domain.Object{
		{Key: "change_id", Value: pending.ChangeID},
		{Key: "status", Value: domain.ProposalWaiting},
		{Key: "expires_in_hours", Value: json.Number(fmt.Sprint(domain.ProposalHours))},
		{Key: "next", Value: "Nothing was written. A person will be shown this exact change and will approve or " +
			"reject it; you cannot. If it is approved the server writes it. Carry on with other work and ask " +
			"check_change how it stands."},
	}, nil
}

// CheckChange says how one of this agent's proposals stands.
func (s *Service) CheckChange(id string) (domain.Object, error) {
	const tool = domain.CheckChange
	arguments := domain.Object{{Key: "change_id", Value: id}}
	if err := s.enterTracker(tool, arguments); err != nil {
		return nil, err
	}
	if _, err := domain.ChangeID(id); err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	pending, err := s.State.Pending(id)
	if err != nil {
		return nil, err
	}
	var proposal domain.Proposal
	mine := false
	if pending != nil {
		proposal, mine = domain.DecodeProposal(pending.Change.WorkNote)
		mine = mine && proposal.Agent == s.agent()
	}
	if !mine {
		detail := id + " does not exist"
		if pending != nil {
			detail = id + " is not this agent's proposal"
		}
		return nil, s.deny(tool, arguments, ChangeNotFound, detail, "denied")
	}
	// What was decided says something about the project it is in, and a note is new text. An
	// agent that has lost the project is told how its proposal stands and no more.
	// So is one whose access cannot be asked about, and one whose stored text was altered.
	team, asked := s.Tracker.Team(s.agent())
	withheld := ""
	var backend ports.BackendError
	var limited *ports.RateLimitedError
	switch {
	case errors.As(asked, &backend), errors.As(asked, &limited):
		withheld = "The tracker could not be asked which projects you can open, so only the status is given. Ask again later."
	case asked != nil:
		return nil, s.guardTracker(tool, arguments, asked)
	case !opens(team, proposal):
		withheld = "You can no longer open every project this is about, so only its status is given."
	case !unaltered(*pending):
		withheld = "What is stored is not what you proposed, so only its status is given. Nobody can approve it."
	}
	status, verdict := domain.Standing(*pending, s.Clock())
	if err := s.audit(tool, arguments, "allowed", id+": "+status); err != nil {
		return nil, err
	}
	if withheld != "" {
		return domain.Object{{Key: "change_id", Value: id}, {Key: "status", Value: status},
			{Key: "withheld", Value: withheld}}, nil
	}
	out := domain.Object{{Key: "change_id", Value: id}, {Key: "status", Value: status},
		{Key: "kind", Value: proposal.Kind}}
	if issue := proposal.Issue + verdict.Issue; issue != "" {
		if verdict.Issue != "" {
			issue = verdict.Issue
		}
		out = append(out, domain.Field{Key: "issue", Value: issue})
	}
	if verdict.By != "" {
		out = append(out, domain.Field{Key: "decided_by", Value: domain.CleanText(verdict.By)})
	}
	if verdict.Note != "" {
		// A person wrote it, or the tracker: data like any other.
		out = append(out, domain.Field{Key: "note", Value: domain.CleanText(verdict.Note)},
			domain.Field{Key: "handling", Value: domain.HandlingIssues})
	}
	return out, nil
}

// withdraw closes a proposal this call stored a moment ago and will not return: nobody
// was given its id, and no person is asked about it.
func (s *Service) withdraw(pending domain.PendingChange) error {
	now := s.Clock()
	taken, err := s.State.Approve(pending.ChangeID, pending.Fingerprint,
		domain.HashToken(domain.Random(32), pending.Fingerprint), now, "void:limit")
	if err != nil || !taken {
		return err
	}
	if _, err := s.State.MarkUsed(pending.ChangeID, now); err != nil {
		return err
	}
	verdict := domain.Verdict{Status: domain.ProposalVoid, Note: "Withdrawn: the agent had too many proposals waiting.", At: now}
	_, err = s.State.RecordOutcome(pending.ChangeID, verdict.Encode())
	return err
}
