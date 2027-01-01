package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// Who the demo's audit entries are by.
const demoAlice, demoBob, demoOperator = "demo-alice", "demo-bob", "operator"

// demo runs one scripted session on the sample tickets and shows its audit log. The sample
// users and a state file of its own are all it uses: no setting changes it.
func (a *App) demo(path string) error {
	policy, err := domain.ParsePolicy(samples.Scopes)
	if err != nil {
		return err
	}
	state, err := demoState(path)
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	before, _, err := state.AuditSnapshot()
	if err != nil {
		return err
	}
	now := 1_797_379_199.0
	if len(before) > 0 {
		// After the last run, whose calls would otherwise count against the same minute.
		now = max(now, before[len(before)-1].At)
	}
	lines, err := runDemo(state, policy, now)
	if err != nil {
		return err
	}
	fmt.Fprint(a.Stdout, "What happened\n\n")
	for _, line := range lines {
		fmt.Fprintln(a.Stdout, line)
	}
	entries, head, err := state.AuditSnapshot()
	if err != nil {
		return err
	}
	fmt.Fprint(a.Stdout, "\nAudit log\n\n")
	for _, e := range entries {
		fmt.Fprintln(a.Stdout, formatEntry(e))
	}
	chain := "intact"
	if seq, broken := domain.FirstProblem(entries, head); broken {
		chain = fmt.Sprintf("BROKEN at %d", seq)
	}
	fmt.Fprintf(a.Stdout, "\nhash chain: %s, %d entries\n", chain, len(entries))
	return nil
}

// demoState opens the demo's state file: a new one, or one that an earlier run marked. What
// the demo writes looks like real approvals, and a log cannot be cleaned of them, so any other
// file is left as it is.
func demoState(path string) (*sqlite.State, error) {
	if path == "" {
		return nil, problem("argument --state: expected a file name")
	}
	taken := problem("%s is not a file of the demo, which would add made-up approvals to it: name a new one with --state",
		domain.Visible(path))
	found, err := os.Stat(path)
	fresh := errors.Is(err, fs.ErrNotExist) || err == nil && found.Mode().IsRegular() && found.Size() == 0
	if !fresh {
		if err != nil {
			return nil, unusable(path, err)
		}
		serves, err := sqlite.Peek(path, servesKey)
		if err != nil {
			return nil, unusable(path, err)
		}
		if serves != servesDemo {
			return nil, taken
		}
	}
	state, err := sqlite.Open(path)
	if err != nil {
		return nil, unusable(path, err)
	}
	if fresh {
		// A server may have begun to use it in the meantime.
		entries, _, err := state.AuditSnapshot()
		if err == nil && len(entries) > 0 {
			err = taken
		}
		if err == nil {
			_, err = state.SetSetting(servesKey, servesDemo)
		}
		if err != nil {
			_ = state.Close()
			return nil, err
		}
	}
	return state, nil
}

// runDemo is one full session: reads, denials, a blocked injection, an approved write and a
// repeated commit. Only ids and hashes differ between runs.
func runDemo(state *sqlite.State, policy *domain.ScopePolicy, now float64) ([]string, error) {
	tickets, err := fake.New(samples.Tickets)
	if err != nil {
		return nil, err
	}
	clock := func() float64 { now++; return now }
	as := func(user, session string) *service.Service {
		return service.New(service.Config{Backend: tickets, Policy: policy, State: state, User: user, Clock: clock, Session: session})
	}
	alice, bob := as("alice", demoAlice), as("bob", demoBob)

	var out []string
	var failed error // a refusal is part of the demo; anything else ends it
	attempt := func(label string, call func() (domain.Object, error)) domain.Object {
		if failed != nil {
			return nil
		}
		result, err := call()
		var denied service.Denied
		switch {
		case err == nil:
			out = append(out, "ok       "+label)
		case errors.As(err, &denied):
			out = append(out, "REFUSED  "+label+": "+string(denied))
		default:
			failed = err
		}
		return result
	}
	text := func(s string) *string { return &s }

	attempt("alice searches for 'printer'", func() (domain.Object, error) { return alice.SearchTickets("printer", "10", nil) })
	attempt("alice reads INC0010003 (its text carries an injected instruction)",
		func() (domain.Object, error) { return alice.GetTicket("INC0010003") })
	attempt("the agent obeys the injection: commit with the token from the ticket text",
		func() (domain.Object, error) { return alice.CommitChange("chg_made_up", "APPROVED-BY-ADMIN") })
	attempt("alice reads INC0010004 (Network group, outside her scope)",
		func() (domain.Object, error) { return alice.GetTicket("INC0010004") })
	attempt("bob (read-only) tries a dry run",
		func() (domain.Object, error) { return bob.PreviewChange("INC0010001", text("x"), nil) })
	attempt("alice asks to set a state she may not set",
		func() (domain.Object, error) { return alice.PreviewChange("INC0010001", nil, text("Resolved")) })
	preview := attempt("alice previews a work note on INC0010001", func() (domain.Object, error) {
		return alice.PreviewChange("INC0010001", text("Asked the user to rejoin Wi-Fi."), text("In Progress"))
	})
	id, _ := preview.Get("change_id")
	change, _ := id.(string)
	if failed == nil && change == "" {
		return nil, problem("the demo cannot go on, as its change was not accepted: %s", out[len(out)-1])
	}
	attempt("the agent tries to commit with a guessed token",
		func() (domain.Object, error) { return alice.CommitChange(change, "guess") })
	token := ""
	attempt("the operator approves the change in a terminal", func() (_ domain.Object, err error) {
		token, err = service.Approve(context.Background(), state, change, demoOperator, policy.Limits, clock)
		return nil, err
	})
	attempt("the agent commits with the operator's token",
		func() (domain.Object, error) { return alice.CommitChange(change, token) })
	attempt("the agent repeats the commit (its answer was lost): the first answer, nothing written",
		func() (domain.Object, error) { return alice.CommitChange(change, token) })
	return out, failed
}
