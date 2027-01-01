package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// serviceNowNotes heads every entry of the one string in which ServiceNow returns a
// ticket's work notes, where the account's language is English.
const serviceNowNotes = "(Work notes)"

// liveCheck reads from the ticketing system the settings name, and writes nothing. The
// adapters were built from the vendors' references and tested against stand-ins: this is how
// to find out what a real system returns. It prints counts, the names of fields and of the
// scope file's states, and for Jira the names of transitions and fields that would stop a
// change; never the text of a ticket. What it did not check it says, too.
func (a *App) liveCheck() error {
	a, err := a.selected()
	if err != nil {
		return err
	}
	if err := a.settled(); err != nil { // a tenant's settings that are refused are not read either
		return err
	}
	switch a.backendKind() {
	case "servicenow", "jira", "zendesk":
	default:
		return problem("live-check reads from a real ticketing system: set TICKET_MCP_BACKEND to 'servicenow', 'jira' or 'zendesk'")
	}
	policy, err := a.policy()
	if err != nil {
		return err
	}
	user := a.Getenv("TICKET_MCP_USER")
	backend, everyone, check, err := a.backend(policy, slices.DeleteFunc([]string{user}, func(name string) bool { return name == "" }))
	if err != nil {
		return err
	}
	if everyone != nil {
		defer func() { _ = everyone.Close() }()
		if _, listed := policy.Users[user]; !listed {
			return problem("with SERVICENOW_AUTH=per-user, TICKET_MCP_USER must name the user in the scope file to read as")
		}
		backend = everyone.For(user)
	} else if closer, closes := backend.(io.Closer); closes {
		defer func() { _ = closer.Close() }()
	}
	if check != nil { // as the server does when it starts
		if err := check(); err != nil {
			return err
		}
	}
	word := a.Getenv("LIVE_CHECK_WORD")
	if word == "" {
		word = "e"
	}
	if word, err = domain.SearchTerm(word); err != nil {
		return problem("LIVE_CHECK_WORD: %v", err)
	}
	live := &live{backend: backend, policy: policy, out: a.Stdout, kind: a.backendKind()}
	if err := live.read(word); err != nil {
		return problem("the check stopped: %v", err)
	}
	if live.failures > 0 {
		fmt.Fprintf(a.Stdout, "%d check(s) need attention\n", live.failures)
		return errBroken
	}
	fmt.Fprintln(a.Stdout, "live read checks passed")
	return nil
}

type live struct {
	backend  ports.TicketBackend
	policy   *domain.ScopePolicy
	out      io.Writer
	kind     string
	failures int
}

// say prints one line, and counts it as a failure if it is not as it should be.
func (l *live) say(fine bool, format string, args ...any) {
	fmt.Fprintf(l.out, format+"\n", args...)
	if !fine {
		l.failures++
	}
}

func yes(is bool) string {
	if is {
		return "yes"
	}
	return "no"
}

func matches(same bool) string {
	if same {
		return "matches the search result"
	}
	return "MISMATCH"
}

func (l *live) read(word string) error {
	ctx := context.Background()
	var groups, states []string
	for _, scope := range l.policy.Users {
		groups, states = append(groups, scope.AssignmentGroups...), append(states, scope.MaySetStates...)
	}
	slices.Sort(groups)
	slices.Sort(states)
	groups, states = slices.Compact(groups), slices.Compact(states)

	tickets, err := l.backend.SearchTickets(ctx, word, 5, groups, 0)
	if err != nil {
		return err
	}
	l.say(true, "search_tickets: %d returned", len(tickets))
	if len(tickets) == 0 {
		why := "nothing found; set LIVE_CHECK_WORD to a word\n  in the title of a ticket in one of your scope file's groups"
		if len(groups) == 0 {
			why = "the scope file names no assignment group"
		}
		l.say(false, "  group filter: NOT CHECKED, %s", why)
	} else {
		// A system can ignore a condition it does not understand, so see that the filter held.
		outside := 0
		for _, ticket := range tickets {
			if !slices.Contains(groups, ticket.AssignmentGroup) {
				outside++
			}
		}
		l.say(outside == 0, "  group filter: %d of %d outside the scope file's groups", outside, len(tickets))
		if err := l.one(ctx, tickets, states); err != nil {
			return err
		}
	}
	return l.knowledge(ctx, word)
}

func (l *live) knowledge(ctx context.Context, word string) error {
	wanted := false
	for _, scope := range l.policy.Users {
		wanted = wanted || slices.Contains(scope.Tools, "search_knowledge")
	}
	if !wanted { // and a site need not have a knowledge base
		l.say(true, "search_knowledge: NOT CHECKED, no user of the scope file has it")
		return nil
	}
	articles, err := l.backend.SearchKnowledge(ctx, word, 5)
	if err != nil {
		return err
	}
	l.say(true, "search_knowledge: %d returned", len(articles))
	if len(articles) == 0 {
		l.say(false, "  its articles: NOT CHECKED, nothing found; set LIVE_CHECK_WORD to a word in one's title")
		return nil
	}
	filled := 0
	for _, article := range articles {
		if article.Title != "" {
			filled++
		}
	}
	l.say(filled > 0, "  title: filled in %d of %d", filled, len(articles))
	return nil
}

// one looks closer at the first ticket found.
func (l *live) one(ctx context.Context, tickets []domain.Ticket, states []string) error {
	for _, field := range []struct {
		name string
		of   func(domain.Ticket) string
	}{
		{"number", func(t domain.Ticket) string { return t.Number }},
		{"sys_id", func(t domain.Ticket) string { return t.SysID }},
		{"state", func(t domain.Ticket) string { return t.State }},
		{"assignment_group", func(t domain.Ticket) string { return t.AssignmentGroup }},
		{"priority", func(t domain.Ticket) string { return t.Priority }},
		{"version", func(t domain.Ticket) string { return t.Version }},
	} {
		filled := 0
		for _, ticket := range tickets {
			if field.of(ticket) != "" {
				filled++
			}
		}
		// A ticket can be without a priority. No other rule here can do without its field.
		l.say(filled > 0 || field.name == "priority", "  %s: filled in %d of %d", field.name, filled, len(tickets))
	}
	first := tickets[0]
	again, err := l.backend.GetTicket(ctx, first.Number)
	if err != nil {
		return err
	}
	same := again != nil && again.SysID == first.SysID
	l.say(same, "get_ticket: %s", matches(same))
	// After every write the server looks for its note among the ticket's. Nothing is written
	// here, so this only shows whether the notes that are there come back. Every Jira and
	// Zendesk comment holds the empty string.
	marker := ""
	if l.kind == "servicenow" {
		marker = serviceNowNotes
	}
	after, err := l.backend.ReadBack(ctx, first, marker)
	if err != nil {
		return err
	}
	same = after != nil && after.Ticket.SysID == first.SysID
	l.say(same, "read_back: %s", matches(same))
	l.say(true, "  internal notes returned: %s (no is expected only if it has none)", yes(after != nil && after.NoteFound))
	if l.kind == "servicenow" {
		l.say(true, "  the scope file's states and priorities: NOT CHECKED. A risk rule with a name the instance does\n"+
			"  not have never applies, so compare them with the instance's own, letter for letter")
		return nil
	}
	l.say(true, "  customer-visible comments returned: %s", yes(after != nil && after.Exposed))
	if l.kind == "zendesk" {
		l.say(true, "  whether a ticket could take the scope file's states: NOT CHECKED, Zendesk says so only when\n"+
			"  a change is written (it refuses any on a closed ticket, and \"hold\" where that is not switched on)")
		return nil
	}
	for _, state := range states {
		err := l.backend.CheckChange(ctx, first, domain.Change{State: &state})
		var refused ports.ChangeRefused
		switch {
		case err == nil:
			l.say(true, "  to %s: possible", domain.Repr(state))
		case errors.As(err, &refused):
			l.say(true, "  to %s: %s", domain.Repr(state), domain.Visible(refused.Error()))
		default:
			l.say(false, "  to %s: FAILED, %s", domain.Repr(state), domain.Visible(err.Error()))
		}
	}
	return nil
}
