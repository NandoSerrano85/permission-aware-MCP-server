package domain

// The scope allowlist. Default deny: anything not listed for a user is refused.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// ScopeError means the scope file is malformed or names an unknown tool.
type ScopeError string

func (e ScopeError) Error() string { return string(e) }

func scopeError(format string, args ...any) error { return ScopeError(fmt.Sprintf(format, args...)) }

// A Slack member id: U or W, then upper-case letters and digits.
var slackMember = regexp.MustCompile(`^[UW][A-Z0-9]{2,20}$`)

// UserScope is what one user may do.
type UserScope struct {
	Tools            []string
	AssignmentGroups []string
	MayAddWorkNotes  bool
	MaySetStates     []string
	Subject          string // empty when the user has none
	ServiceNowUser   string
	MayApprove       bool
	SlackUser        string
	Service          bool // a program, not a person: it approves nothing
	PushApprovals    bool
	PushLoginHint    string
}

// Limits are the rate and lifetime limits.
type Limits struct {
	CallsPerMinute         int
	AllUsersCallsPerMinute int
	PendingChangeMinutes   int
	ApprovalTokenMinutes   int
	SearchCursorMinutes    int
}

// ScopePolicy is every user's scope. Each check returns "" when allowed, else the reason.
type ScopePolicy struct {
	Users     map[string]UserScope
	Limits    Limits
	Approvals RiskRules
}

// IsService reports whether the user is a program.
func (p *ScopePolicy) IsService(user string) bool { return p.Users[user].Service }

// HasSubjects reports whether any user can be named by a token.
func (p *ScopePolicy) HasSubjects() bool {
	for _, scope := range p.Users {
		if scope.Subject != "" {
			return true
		}
	}
	return false
}

// UserForSubject is the user a token's subject names. Never a name match: a token whose
// subject happens to be "alice" is not alice.
func (p *ScopePolicy) UserForSubject(subject string) (user string, found bool) {
	for name, scope := range p.Users {
		if subject != "" && scope.Subject == subject { // no two users have the same
			return name, true
		}
	}
	return "", false
}

// UserForSlack is the user whose slack_user is this Slack member id. Never a name match,
// and the id as it is written: a member id in other letters is nobody's.
func (p *ScopePolicy) UserForSlack(member string) (user string, found bool) {
	for name, scope := range p.Users {
		if member != "" && scope.SlackUser == member { // no two users have the same
			return name, true
		}
	}
	return "", false
}

// CheckTool says whether this user may call this tool at all.
func (p *ScopePolicy) CheckTool(user, tool string) string {
	scope, ok := p.Users[user]
	if !ok {
		return fmt.Sprintf("user '%s' has no scope", user)
	}
	if !slices.Contains(scope.Tools, tool) {
		return fmt.Sprintf("tool '%s' is not in the scope of user '%s'", tool, user)
	}
	return ""
}

// Groups are the assignment groups this user may read, sorted, for the backend to filter on.
func (p *ScopePolicy) Groups(user string) []string {
	groups := slices.Clone(p.Users[user].AssignmentGroups)
	slices.Sort(groups)
	return slices.Compact(groups)
}

// CheckTicket says whether this user may see this ticket.
func (p *ScopePolicy) CheckTicket(user string, ticket Ticket) string {
	scope, ok := p.Users[user]
	if !ok {
		return fmt.Sprintf("user '%s' has no scope", user)
	}
	if !slices.Contains(scope.AssignmentGroups, ticket.AssignmentGroup) {
		return fmt.Sprintf("ticket %s belongs to group '%s', outside the scope of user '%s'",
			ticket.Number, ticket.AssignmentGroup, user)
	}
	return ""
}

// CheckChange says whether this user may request this change. The scope file's rules do
// not depend on the ticket.
func (p *ScopePolicy) CheckChange(user string, change Change, _ *Ticket) string {
	scope, ok := p.Users[user]
	if !ok {
		return fmt.Sprintf("user '%s' has no scope", user)
	}
	if change.WorkNote != nil && !scope.MayAddWorkNotes {
		return fmt.Sprintf("user '%s' may not add work notes", user)
	}
	if change.State != nil && !slices.Contains(scope.MaySetStates, *change.State) {
		return fmt.Sprintf("user '%s' may not set state '%s'", user, *change.State)
	}
	return ""
}

// Names are names a ticketing system has. Nil means each site defines its own, so there is
// nothing to check against; an empty set means it has none.
type Names map[string]struct{}

// NamesOf is the set of these names.
func NamesOf(names ...string) Names {
	set := Names{}
	for _, name := range names {
		set[name] = struct{}{}
	}
	return set
}

func (n Names) sorted() []string {
	names := make([]string, 0, len(n))
	for name := range n {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Site is what a live ticketing system says about what a scope file can name. States and
// Priorities hold case-folded names. BadGroups maps a group the scope file names to why it
// cannot be used.
type Site struct {
	States     Names
	Priorities Names
	BadGroups  map[string]string
}

// Fit is what a ticketing system understands of what a scope file can name. States and
// Priorities hold case-folded names.
type Fit struct {
	States         Names // every state a ticket can be in
	SettableStates Names // those a change may set
	Priorities     Names
	// GroupFormat is what an assignment group's name looks like, or nil for any.
	GroupFormat *regexp.Regexp
	// BadGroups maps a group to why the live system cannot use it.
	BadGroups map[string]string
	// AnyCase says the system matches state names whatever their case.
	AnyCase bool
}

// distinct is the sorted names, each once.
func distinct(names []string) []string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}

// Unfit is what the scope file names that the ticketing system does not have, one line
// each. A misspelled state or priority in a risk rule would otherwise never match, and the
// changes it was written for would need one approval.
func (p *ScopePolicy) Unfit(fit Fit) []string {
	problems := []string{}
	users := make([]string, 0, len(p.Users))
	for name := range p.Users {
		users = append(users, name)
	}
	slices.Sort(users)
	for _, name := range users {
		scope := p.Users[name]
		groups := distinct(scope.AssignmentGroups)
		if fit.GroupFormat != nil {
			var other []string
			for _, group := range groups {
				if !fit.GroupFormat.MatchString(group) {
					other = append(other, group)
				}
			}
			if len(other) > 0 {
				problems = append(problems, fmt.Sprintf("users.%s.assignment_groups: not project keys: %s",
					name, ReprList(other)))
			}
		}
		for _, group := range groups {
			if why, bad := fit.BadGroups[group]; bad {
				problems = append(problems, fmt.Sprintf("users.%s.assignment_groups: %s %s", name, Repr(group), why))
			}
		}
		if fit.SettableStates != nil {
			fold := func(state string) string { return state }
			if fit.AnyCase {
				fold = Fold
			}
			have := Names{}
			for state := range fit.SettableStates {
				have[fold(state)] = struct{}{}
			}
			var other []string
			for _, state := range distinct(scope.MaySetStates) {
				if _, known := have[fold(state)]; !known {
					other = append(other, state)
				}
			}
			if len(other) > 0 {
				problems = append(problems, fmt.Sprintf("users.%s.may_set_states: %s (use %s)",
					name, ReprList(other), strings.Join(fit.SettableStates.sorted(), ", ")))
			}
		}
	}
	for _, rule := range []struct {
		label  string
		values []string
		known  Names
	}{
		{"high_risk_states", p.Approvals.HighRiskStates, fit.States},
		{"high_risk_priorities", p.Approvals.HighRiskPriorities, fit.Priorities},
		{"low_risk_priorities", p.Approvals.LowRiskPriorities, fit.Priorities},
	} {
		if rule.known == nil {
			continue
		}
		var other []string
		for _, value := range rule.values {
			if _, known := rule.known[Fold(value)]; !known {
				other = append(other, value)
			}
		}
		if len(other) > 0 {
			slices.Sort(other)
			problems = append(problems, fmt.Sprintf("approvals.%s: %s (there are %s)",
				rule.label, ReprList(other), strings.Join(rule.known.sorted(), ", ")))
		}
	}
	return problems
}

func stringList(value any) ([]string, bool) {
	if value == nil {
		return nil, true
	}
	list, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(list))
	for i, item := range list {
		if out[i], ok = item.(string); !ok {
			return nil, false
		}
	}
	return out, true
}

func flag(section map[string]any, user, key string) (bool, error) {
	value, present := section[key]
	if !present {
		return false, nil
	}
	set, ok := value.(bool)
	if !ok {
		return false, scopeError("users.%s.%s must be true or false", user, key)
	}
	return set, nil
}

// optional returns a string setting and whether it is present; ok is false when it is
// present and not a string.
func optional(section map[string]any, key string) (text string, present, ok bool) {
	value, present := section[key]
	if !present {
		return "", false, true
	}
	text, ok = value.(string)
	return text, true, ok
}

// ParsePolicy reads a scope file.
func ParsePolicy(data []byte) (*ScopePolicy, error) {
	var raw map[string]any
	meta, err := toml.Decode(string(data), &raw)
	if err != nil {
		return nil, ScopeError(err.Error())
	}
	// A misspelled name would otherwise turn off what was written under it.
	if other := unknownKeys(raw, "users", "limits", "approvals"); len(other) > 0 {
		return nil, scopeError("unknown sections: %s (there are users, limits and approvals)", ReprList(other))
	}
	policy := &ScopePolicy{Users: map[string]UserScope{}}
	users := map[string]any{}
	if value, present := raw["users"]; present {
		table, ok := value.(map[string]any)
		if !ok {
			return nil, scopeError("users must be a table")
		}
		users = table
	}
	// In the order the file names them, so that "already another user's" names the second.
	var names []string
	for _, key := range meta.Keys() {
		if len(key) >= 2 && key[0] == "users" && !slices.Contains(names, key[1]) {
			names = append(names, key[1])
		}
	}
	for _, name := range names {
		section, ok := users[name].(map[string]any)
		if !ok {
			return nil, scopeError("users.%s must be a table", name)
		}
		scope, err := parseUser(name, section, policy.Users)
		if err != nil {
			return nil, err
		}
		policy.Users[name] = scope
	}
	if policy.Limits, err = parseLimits(raw["limits"], meta); err != nil {
		return nil, err
	}
	if policy.Approvals, err = parseRisk(raw); err != nil {
		return nil, err
	}
	return policy, nil
}

// unknownKeys are the keys of a table that are not among those it may have, sorted.
func unknownKeys(table map[string]any, known ...string) []string {
	var unknown []string
	for key := range table {
		if !slices.Contains(known, key) {
			unknown = append(unknown, key)
		}
	}
	slices.Sort(unknown)
	return unknown
}

func parseUser(name string, section map[string]any, others map[string]UserScope) (UserScope, error) {
	var scope UserScope
	if other := unknownKeys(section, "tools", "assignment_groups", "may_set_states", "may_add_work_notes", "subject",
		"servicenow_user", "may_approve", "slack_user", "service", "push_approvals", "push_login_hint"); len(other) > 0 {
		return scope, scopeError("users.%s has unknown keys: %s", name, ReprList(other))
	}
	for _, list := range []struct {
		key string
		to  *[]string
	}{
		{"tools", &scope.Tools},
		{"assignment_groups", &scope.AssignmentGroups},
		{"may_set_states", &scope.MaySetStates},
	} {
		values, ok := stringList(section[list.key])
		if !ok {
			return scope, scopeError("users.%s.%s must be a list of strings", name, list.key)
		}
		*list.to = values
	}
	// "^" separates conditions in a ServiceNow query, and group names go into one.
	for _, group := range scope.AssignmentGroups {
		if group == "" || strings.Contains(group, "^") {
			return scope, scopeError("users.%s.assignment_groups has an invalid group name", name)
		}
	}
	var unknown []string
	for _, tool := range scope.Tools {
		if !KnownTool(tool) && !slices.Contains(unknown, tool) {
			unknown = append(unknown, tool)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return scope, scopeError("users.%s.tools names unknown tools: %s", name, ReprList(unknown))
	}
	var err error
	if scope.MayAddWorkNotes, err = flag(section, name, "may_add_work_notes"); err != nil {
		return scope, err
	}
	used := func(match func(UserScope) bool) bool {
		for _, other := range others {
			if match(other) {
				return true
			}
		}
		return false
	}
	subject, present, ok := optional(section, "subject")
	if present {
		if !ok || Strip(subject) == "" {
			return scope, scopeError("users.%s.subject must be a non-empty string", name)
		}
		if used(func(o UserScope) bool { return o.Subject == subject }) {
			return scope, scopeError("users.%s.subject is already another user's subject", name)
		}
		scope.Subject = subject
	}
	account, present, ok := optional(section, "servicenow_user")
	if present {
		if !ok || Strip(account) == "" || !Printable(account) {
			return scope, scopeError("users.%s.servicenow_user must be a non-empty string", name)
		}
		if used(func(o UserScope) bool { return o.ServiceNowUser == account }) {
			return scope, scopeError("users.%s.servicenow_user is already another user's ServiceNow account", name)
		}
		scope.ServiceNowUser = account
	}
	if scope.MayApprove, err = flag(section, name, "may_approve"); err != nil {
		return scope, err
	}
	member, present, ok := optional(section, "slack_user")
	if present {
		if !ok || !slackMember.MatchString(member) {
			return scope, scopeError("users.%s.slack_user must be a Slack member id, such as U0123ABCD", name)
		}
		if used(func(o UserScope) bool { return o.SlackUser == member }) {
			return scope, scopeError("users.%s.slack_user is already another user's", name)
		}
		scope.SlackUser = member
	}
	if scope.Service, err = flag(section, name, "service"); err != nil {
		return scope, err
	}
	if scope.Service && (scope.MayApprove || scope.SlackUser != "") {
		return scope, scopeError("users.%s is a service, which approves nothing: remove may_approve and slack_user", name)
	}
	if scope.PushApprovals, err = flag(section, name, "push_approvals"); err != nil {
		return scope, err
	}
	if scope.PushApprovals && (!scope.MayApprove || scope.Subject == "") {
		return scope, scopeError("users.%s.push_approvals needs may_approve and a subject", name)
	}
	hint, present, ok := optional(section, "push_login_hint")
	if present {
		if !ok || Strip(hint) == "" || !Printable(hint) || !scope.PushApprovals {
			return scope, scopeError("users.%s.push_login_hint must be a non-empty string, with push_approvals", name)
		}
		scope.PushLoginHint = hint
	}
	return scope, nil
}

func parseLimits(value any, meta toml.MetaData) (Limits, error) {
	limits := Limits{60, 600, 10, 5, 10}
	if value == nil {
		return limits, nil
	}
	table, ok := value.(map[string]any)
	if !ok {
		return limits, scopeError("limits must be a table")
	}
	fields := map[string]*int{
		"calls_per_minute":           &limits.CallsPerMinute,
		"all_users_calls_per_minute": &limits.AllUsersCallsPerMinute,
		"pending_change_minutes":     &limits.PendingChangeMinutes,
		"approval_token_minutes":     &limits.ApprovalTokenMinutes,
		"search_cursor_minutes":      &limits.SearchCursorMinutes,
	}
	for _, key := range meta.Keys() {
		if len(key) != 2 || key[0] != "limits" {
			continue
		}
		name := key[1]
		number, whole := table[name].(int64)
		field, known := fields[name]
		if !known || !whole {
			return limits, scopeError("limits.%s is not a known whole-number limit", name)
		}
		if number <= 0 {
			return limits, scopeError("limits.%s must be positive", name)
		}
		*field = int(number)
	}
	return limits, nil
}

func parseRisk(raw map[string]any) (RiskRules, error) {
	rules := RiskRules{HighRiskApprovers: 2}
	value, present := raw["approvals"]
	if !present {
		return rules, nil
	}
	section, ok := value.(map[string]any)
	if !ok {
		return rules, scopeError("approvals must be a table")
	}
	lists := []struct {
		key string
		to  *[]string
	}{
		{"high_risk_states", &rules.HighRiskStates},
		{"high_risk_priorities", &rules.HighRiskPriorities},
		{"low_risk_priorities", &rules.LowRiskPriorities},
	}
	known := []string{"high_risk_approvers"}
	for _, list := range lists {
		known = append(known, list.key)
	}
	if unknown := unknownKeys(section, known...); len(unknown) > 0 {
		return rules, scopeError("approvals has unknown keys: %s", ReprList(unknown))
	}
	for _, list := range lists {
		values, ok := stringList(section[list.key])
		if ok {
			ok = !slices.ContainsFunc(values, func(v string) bool { return Strip(v) == "" })
		}
		if !ok {
			return rules, scopeError("approvals.%s must be a list of non-empty strings", list.key)
		}
		*list.to = values
	}
	if value, present := section["high_risk_approvers"]; present {
		number, whole := value.(int64)
		if !whole || number < 2 || number > MaxApprovers {
			return rules, scopeError("approvals.high_risk_approvers must be a whole number from 2 to %d", MaxApprovers)
		}
		rules.HighRiskApprovers = int(number)
	}
	var both []string
	for _, priority := range rules.HighRiskPriorities {
		folded := Fold(priority)
		if among(folded, rules.LowRiskPriorities) && !slices.Contains(both, folded) {
			both = append(both, folded)
		}
	}
	if len(both) > 0 {
		slices.Sort(both)
		return rules, scopeError("approvals: a priority cannot be both high and low risk: %s", ReprList(both))
	}
	return rules, nil
}
