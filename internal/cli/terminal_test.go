package cli

// What a person at the terminal is asked and told, and what a server over stdio takes from
// its settings.

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// waiting is a state with one change of alice's in it, chg_x, and the command line's settings.
func waiting(t *testing.T, risk string, needed int) (*sqlite.State, map[string]string) {
	t.Helper()
	path, env := stateFile(t)
	state, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	note := "Rebooted the AP."
	change := domain.Change{WorkNote: &note}
	if err := state.AddPending(domain.PendingChange{ChangeID: "chg_x", User: "alice", TicketNumber: "INC0010001", Change: change,
		Fingerprint: domain.Fingerprint("alice", "INC0010001", "", change, needed),
		CreatedAt:   900, ExpiresAt: 1_600, Risk: risk, ApprovalsNeeded: needed}); err != nil {
		t.Fatal(err)
	}
	return state, env
}

func TestOnlyYesApprovesInTheTerminal(t *testing.T) {
	for answer, approves := range map[string]bool{"yes\n": true, " YES \n": true, "yes": true,
		"no\n": false, "": false, "\n": false, "y\n": false, "yes please\n": false, "no\nyes\n": false} {
		state, env := waiting(t, domain.Normal, 1)
		app, out, said := tenantApp(env)
		app.Stdin = strings.NewReader(answer)
		if code := app.Run([]string{"approve", "chg_x"}); code != exitOK || said.String() != "" {
			t.Errorf("%q: %d %s", answer, code, said)
		}
		// Approved or not, it is known since when the change could be read.
		reviews, err := state.Reviews(0, "dana")
		if err != nil || len(reviews) != 1 || reviews[0].ShownAt == nil || *reviews[0].ShownAt != 1_000 {
			t.Fatalf("%q: %+v %v", answer, reviews, err)
		}
		pending, err := state.Pending("chg_x")
		if err != nil || pending == nil {
			t.Fatal(err)
		}
		shown := out.String()
		if !strings.Contains(shown, "Rebooted the AP.") || !strings.Contains(shown, "Type 'yes' to approve: ") {
			t.Errorf("%q: %s", answer, shown)
		}
		if got := pending.TokenHash != nil; got != approves || (reviews[0].DecidedAt != nil) != approves ||
			strings.Contains(shown, "One-time token") != approves ||
			strings.Contains(shown, "Not approved. Nothing was written.\n") == approves {
			t.Errorf("%q approves: %v\n%s", answer, got, shown)
		}
	}
}

func TestTheFirstOfTwoOperatorsIsGivenNoToken(t *testing.T) {
	state, env := waiting(t, domain.High, 2)
	approve := func(operator string) string {
		env["LOGNAME"] = operator
		app, out, said := tenantApp(env)
		if code := app.Run([]string{"approve", "chg_x", "--yes"}); code != exitOK {
			t.Fatalf("%s: %d %s", operator, code, said)
		}
		return out.String()
	}
	first := approve("bob")
	if !strings.Contains(first, "Your approval is recorded (1 of 2). 1 more operator(s) must approve it with: ticket-mcp approve chg_x\n") ||
		strings.Contains(first, "One-time token") {
		t.Error(first)
	}
	if pending, err := state.Pending("chg_x"); err != nil || pending.TokenHash != nil {
		t.Error(pending, err)
	}
	if last := approve("carol"); !strings.Contains(last, "Approved. One-time token, valid") {
		t.Error(last)
	}
}

// answersOf is everything a server over stdio answers to these calls.
func answersOf(t *testing.T, env map[string]string, calls ...string) (code int, answers map[string]string, said string) {
	t.Helper()
	app, out, stderr := tenantApp(env)
	app.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":"open","method":"initialize","params":{"protocolVersion":"2025-06-18",` +
		`"capabilities":{},"clientInfo":{"name":"test","version":"0"}}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" + strings.Join(calls, "\n") + "\n")
	code = app.Run([]string{"serve"})
	answers = map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var message struct {
			ID any
		}
		if line != "" {
			if err := json.Unmarshal([]byte(line), &message); err != nil {
				t.Fatal(line)
			}
			name, _ := message.ID.(string)
			answers[name] = line
		}
	}
	return code, answers, stderr.String()
}

func overStdio(t *testing.T, settings map[string]string) map[string]string {
	return with(map[string]string{"TICKET_MCP_STATE": filepath.Join(t.TempDir(), "state.sqlite"),
		"TICKET_MCP_SCOPES": "../../config/scopes.toml", "TICKET_MCP_USER": "alice"}, pairs(settings)...)
}

func pairs(settings map[string]string) (all []string) {
	for name, value := range settings {
		all = append(all, name, value)
	}
	return all
}

func TestAServerOverStdioNeedsAUserOfTheScopeFile(t *testing.T) {
	for _, user := range []string{"", "mallory", "Alice", "alice "} {
		env := overStdio(t, map[string]string{"TICKET_MCP_USER": user})
		code, answers, said := answersOf(t, env)
		if code != exitError || len(answers) != 0 || said != "error: TICKET_MCP_USER must name a user in the scope file\n" {
			t.Errorf("%q: %d %v %q", user, code, answers, said)
		}
	}
}

// What an operator narrows for a whole server holds in the server that starts.
func TestTheSettingsThatNarrowAServerReachIt(t *testing.T) {
	const list = `{"jsonrpc":"2.0","id":"list","method":"tools/list"}`
	const write = `{"jsonrpc":"2.0","id":"write","method":"tools/call","params":{"name":"update_ticket",` +
		`"arguments":{"mode":"dry_run","number":"INC0010001","work_note":"x"}}}`
	all := []string{"get_ticket", "search_knowledge", "search_tickets", "update_ticket"}
	for _, c := range []struct {
		settings map[string]string
		offered  []string
		previews bool
	}{
		{nil, all, true},
		{map[string]string{"TICKET_MCP_READ_ONLY": "0"}, all, true},
		{map[string]string{"TICKET_MCP_READ_ONLY": "1"}, all[:3], false},
		{map[string]string{"TICKET_MCP_TOOLS": "get_ticket,search_tickets"}, []string{"get_ticket", "search_tickets"}, false},
	} {
		code, answers, said := answersOf(t, overStdio(t, c.settings), list, write)
		if code != exitOK {
			t.Fatalf("%v: %d %s", c.settings, code, said)
		}
		var listed struct {
			Result struct{ Tools []struct{ Name string } }
		}
		if err := json.Unmarshal([]byte(answers["list"]), &listed); err != nil {
			t.Fatal(answers)
		}
		var names []string
		for _, tool := range listed.Result.Tools {
			names = append(names, tool.Name)
		}
		if slices.Sort(names); !slices.Equal(names, c.offered) {
			t.Errorf("%v offers %v", c.settings, names)
		}
		if previewed := strings.Contains(answers["write"], "chg_"); previewed != c.previews {
			t.Errorf("%v previews: %v\n%s", c.settings, previewed, answers["write"])
		}
	}
}

// Somebody whose rules were in Cedar must not be left with fewer of them and not know it.
func TestAServerDoesNotStartWithCedarsSettings(t *testing.T) {
	for _, c := range []struct{ name, value, says string }{
		{"TICKET_MCP_CEDAR_POLICIES", "rules.cedar", "TICKET_MCP_CEDAR_POLICIES is set"},
		{"TICKET_MCP_POLICY_ENGINE", "cedar", "TICKET_MCP_POLICY_ENGINE is set"},
		{"TICKET_MCP_POLICY_ENGINE", "both", "TICKET_MCP_POLICY_ENGINE is set"},
	} {
		env := overStdio(t, map[string]string{c.name: c.value})
		for _, command := range [][]string{{"serve"}, {"serve", "--http"}} {
			app, _, said := tenantApp(env)
			if command[len(command)-1] == "--http" {
				delete(env, "TICKET_MCP_USER")
			}
			if code := app.Run(command); code != exitError || !strings.Contains(said.String(), c.says) {
				t.Errorf("%v with %s=%s: %d %s", command, c.name, c.value, code, said)
			}
		}
	}
	if code, _, said := answersOf(t, overStdio(t, map[string]string{"TICKET_MCP_POLICY_ENGINE": "scopes"})); code != exitOK {
		t.Errorf("the scope file's own engine: %d %s", code, said)
	}
}

func TestAStateCommandNeedsADatabaseAndTakesTheOwnersFirst(t *testing.T) {
	for _, command := range [][]string{{"state", "migrate"}, {"state", "add-tenant", "acme"}} {
		app, _, said := tenantApp(map[string]string{})
		if code := app.Run(command); code != exitError ||
			said.String() != "error: set TICKET_MCP_STATE_OWNER_URL (or TICKET_MCP_STATE_URL) to migrate\n" {
			t.Errorf("%v: %d %s", command, code, said)
		}
	}
	env := map[string]string{}
	onDatabase(t, env, "acme") // its TICKET_MCP_STATE_URL is a role's that may not migrate
	for _, command := range [][]string{{"state", "migrate"}, {"state", "add-tenant", "umbrella"}} {
		env["TICKET_MCP_STATE_OWNER_URL"] = ""
		app, _, said := tenantApp(env)
		if code := app.Run(command); code != exitError || !strings.Contains(said.String(), "42501") {
			t.Errorf("%v as the server's role: %d %s", command, code, said)
		}
	}
}

func TestTheLogIsShownAndExportedFromTheCommandLine(t *testing.T) {
	r := newAuditRig(t)
	state, err := sqlite.Open(r.env["TICKET_MCP_STATE"])
	if err != nil {
		t.Fatal(err)
	}
	for _, session := range []string{"s-one", "s-two", "s-one"} {
		if _, err := state.AppendAudit(2_000, session, "alice", "get_ticket", "h", "allowed", "of "+session); err != nil {
			t.Fatal(err)
		}
	}
	_ = state.Close()
	if shown := r.ok("audit", "show", "--session", "s-one"); strings.Count(shown, "\n") != 2 || strings.Count(shown, "of s-one") != 2 {
		t.Error(shown)
	}
	if shown := r.ok("audit", "show"); strings.Count(shown, "\n") != 6 {
		t.Error(shown)
	}
	lines := strings.Split(strings.TrimSpace(r.ok("audit", "export", "--format", "ocsf")), "\n")
	if len(lines) != 6 {
		t.Fatal(lines)
	}
	for _, line := range lines {
		var event struct {
			Class int `json:"class_uid"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil || event.Class == 0 {
			t.Errorf("%v %s", err, line)
		}
	}
	for _, head := range []string{"0:abc", "+3:abc", "3:", "3", ":abc", "x:abc"} {
		r.says(exitError, "--expect-head must look like", "audit", "verify", "--expect-head", head)
	}
}
