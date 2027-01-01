package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const now = 2_000_000.0

// oversightApp runs a command on the state file at path, at the time now.
func oversightApp(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	app, out, said := tenantApp(env)
	app.Clock = func() float64 { return now }
	return app.Run(args), out.String(), said.String()
}

func stateFile(t *testing.T) (string, map[string]string) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	return path, map[string]string{"TICKET_MCP_STATE": path, "LOGNAME": "dana",
		"TICKET_MCP_SCOPES": "../../config/scopes.toml"}
}

func inState(t *testing.T, path string, do func(*sqlite.State) error) {
	t.Helper()
	state, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	if err := do(state); err != nil {
		t.Fatal(err)
	}
}

func TestAutomaticApprovalIsShownAndSwitched(t *testing.T) {
	path, env := stateFile(t)
	for _, c := range []struct {
		args string
		says string
	}{
		{"auto-approve", "off\n"},
		{"auto-approve on", "automatic approval of low-risk changes: off -> on. Applies to changes previewed from now on.\n"},
		{"auto-approve", "on\n"},
		{"auto-approve on", "automatic approval of low-risk changes: on -> on. Applies to changes previewed from now on.\n"},
		{"auto-approve off", "automatic approval of low-risk changes: on -> off. Applies to changes previewed from now on.\n"},
		{"auto-approve", "off\n"},
	} {
		if code, out, said := oversightApp(t, env, strings.Fields(c.args)...); code != exitOK || out != c.says || said != "" {
			t.Errorf("%s: %d %q %q", c.args, code, out, said)
		}
	}
	inState(t, path, func(state *sqlite.State) error {
		entries, _, err := state.AuditSnapshot()
		if len(entries) != 3 { // showing it is not a change, so it is not logged
			t.Fatalf("%d entries", len(entries))
		}
		for i, detail := range []string{"off -> on", "on -> on", "on -> off"} {
			e := entries[i]
			if e.User != "dana" || e.Session != "operator" || e.Tool != "auto-approve" || e.Outcome != "changed" || e.Detail != detail || e.At != now {
				t.Errorf("%+v", e)
			}
		}
		return err
	})
}

func TestTheSwitchDecidesWhetherALowRiskChangeNeedsAPerson(t *testing.T) {
	path, env := stateFile(t)
	for _, c := range []struct {
		turn string
		want bool
	}{{"on", true}, {"off", false}} {
		if code, _, said := oversightApp(t, env, "auto-approve", c.turn); code != exitOK {
			t.Fatal(said)
		}
		inState(t, path, func(state *sqlite.State) error {
			on, err := service.AutoApprovalOn(state)
			if on != c.want {
				t.Errorf("%s: %v", c.turn, on)
			}
			return err
		})
	}
}

func TestOversightCommandsRefuseWhatTheyCannotDo(t *testing.T) {
	path, env := stateFile(t)
	for _, c := range []struct {
		backend, args, says string
	}{
		{"", "auto-approve maybe", "error: argument switch: invalid choice: 'maybe' (choose from 'on', 'off')\n"},
		{"", "auto-approve ON", "error: argument switch: invalid choice: 'ON' (choose from 'on', 'off')\n"},
		{"", "auto-approve on off", "error: unrecognized arguments: off\n"},
		{"", "auto-approve --yes", "error: unrecognized arguments: --yes\n"},
		{"", "reviews carol", "error: unrecognized arguments: carol\n"},
		{"", "demo here.sqlite", "error: unrecognized arguments: here.sqlite\n"},
		{"", "demo --state", "error: argument --state: expected one argument\n"},
		{"tracker", "auto-approve on", "error: auto-approve is for a ticket server, and TICKET_MCP_BACKEND is tracker\n"},
		{"tracker", "reviews", "error: reviews is for a ticket server, and TICKET_MCP_BACKEND is tracker\n"},
	} {
		env["TICKET_MCP_BACKEND"] = c.backend
		if code, out, said := oversightApp(t, env, strings.Fields(c.args)...); code != exitError || out != "" || said != c.says {
			t.Errorf("%s: %d %q %q", c.args, code, out, said)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a refused command opened the state: %v", err)
	}
	env["TICKET_MCP_BACKEND"], env["TICKET_MCP_SCOPES"] = "", "nowhere.toml"
	if code, _, said := oversightApp(t, env, "reviews"); code != exitError || !strings.Contains(said, "nowhere.toml: cannot read scope file") {
		t.Errorf("%d %s", code, said)
	}
}

// reviewed stores one approval: shown at the time given, and decided so many seconds later.
func approvedAfter(state *sqlite.State, id, operator string, shown, took float64, words int) error {
	if err := state.NoteShown(id, operator, "terminal", "normal", words, shown); err != nil {
		return err
	}
	if took < 0 {
		return nil
	}
	return state.NoteDecided(id, operator, "terminal", "normal", words, shown+took)
}

func TestReviewsNamesWhoIsFlaggedAndWhy(t *testing.T) {
	path, env := stateFile(t)
	inState(t, path, func(state *sqlite.State) error {
		for i := range 10 {
			if err := approvedAfter(state, fmt.Sprintf("chg_c%d", i), "carol", now-3000, 1, 80); err != nil {
				return err
			}
		}
		for i, took := range []float64{40, 95, 600} {
			if err := approvedAfter(state, fmt.Sprintf("chg_d%d", i), "dana\x1b", now-3000, took, 800); err != nil {
				return err
			}
		}
		// Shown and left alone: counted once it can no longer be approved.
		if err := approvedAfter(state, "chg_old", "dana\x1b", now-3000, -1, 8); err != nil {
			return err
		}
		if err := approvedAfter(state, "chg_new", "dana\x1b", now-10, -1, 8); err != nil {
			return err
		}
		// Before the window, so not counted at all.
		if err := approvedAfter(state, "chg_before", "dana\x1b", now-domain.Window-1, 1, 8); err != nil {
			return err
		}
		return state.NoteDecided("chg_slack", "érin Müller", "slack", "normal", 80, now-3000)
	})
	code, out, said := oversightApp(t, env, "reviews")
	want := `How carefully changes were read before approval, last 7 days.
An approval counts as quick when it came faster than the change can be skimmed (8 words a second, at least 2 seconds).

carol        approved 10 of 10 shown · median 1 s to approve, 10 s to skim · 10 of 10 quick  POSSIBLE RUBBER-STAMPING
dana\x1b     approved 3 of 4 shown · median 2 min to approve, 2 min to skim · 2 of 3 quick
érin Müller  approved 1 of 1 shown · median - to approve, - to skim · 0 of 0 quick · 1 not timed (Slack or push)

Flagged: at least 10 timed approvals, 95% or more of the changes shown approved, and 50% or more of them quick. Talk to the operator; nothing is blocked.
`
	if code != exitOK || said != "" || out != want {
		t.Errorf("%d %q\n%s", code, said, out)
	}
}

func TestReviewsWithoutAnyoneFlagged(t *testing.T) {
	path, env := stateFile(t)
	code, out, _ := oversightApp(t, env, "reviews")
	if code != exitOK || !strings.HasSuffix(out, "seconds).\n\nNo approvals by people in this time.\n") {
		t.Errorf("%d %s", code, out)
	}
	inState(t, path, func(state *sqlite.State) error { return approvedAfter(state, "chg_1", "dana", now-3000, 90, 712) })
	code, out, _ = oversightApp(t, env, "reviews")
	if code != exitOK || !strings.HasSuffix(out, "\n\ndana  approved 1 of 1 shown · median 2 min to approve, 89 s to skim · 0 of 1 quick\n") {
		t.Errorf("%d %s", code, out)
	}
}

// masked takes out what differs from run to run, as scripts/sync_readme.py does.
func masked(out string) string {
	out = regexp.MustCompile(`chg_[A-Za-z0-9_-]{16}`).ReplaceAllString(out, "chg_XXXXXXXXXXXXXXXX")
	return regexp.MustCompile(`args [0-9a-f]{10}`).ReplaceAllString(out, "args xxxxxxxxxx")
}

func TestTheDemoIsWhatTheReadmeShows(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, block, _ := strings.Cut(string(readme), "<!-- BEGIN:demo -->\n```text\n")
	block, _, found := strings.Cut(block, "```\n<!-- END:demo -->")
	if !found {
		t.Fatal("README.md has no demo block")
	}
	// None of these is the demo's business: it has its own users, tickets and state.
	env := map[string]string{"TICKET_MCP_SCOPES": "nowhere.toml", "TICKET_MCP_BACKEND": "tracker", "TICKET_MCP_TENANTS": "acme",
		"TICKET_MCP_TENANT": "acme", "TICKET_MCP_STATE_URL": "postgresql://x@127.0.0.1:1/y", "TICKET_MCP_READ_ONLY": "1"}
	path := filepath.Join(t.TempDir(), "folder", "demo.sqlite")
	code, out, said := oversightApp(t, env, "demo", "--state", path)
	if code != exitOK || said != "" || masked(out) != block {
		t.Errorf("%d %q\n%s", code, said, out)
	}
	if strings.Contains(out, "APPROVED-BY-ADMIN") {
		t.Error("the injected token was echoed")
	}
	// Once more on its own file: the log goes on.
	if code, out, said := oversightApp(t, env, "demo", "--state", path); code != exitOK || !strings.HasSuffix(out, "\nhash chain: intact, 24 entries\n") {
		t.Errorf("%d %q\n%s", code, said, out)
	}
}

func TestTheDemoHasAFileOfItsOwnUnlessNamed(t *testing.T) {
	t.Chdir(t.TempDir())
	if code, _, said := oversightApp(t, nil, "demo"); code != exitOK {
		t.Fatal(said)
	}
	if _, err := os.Stat("state/demo.sqlite"); err != nil {
		t.Error(err)
	}
}

func TestTheDemoKeepsToItsOwnFile(t *testing.T) {
	path, env := stateFile(t)
	env["LOGNAME"] = "operator" // as the demo's own operator is called
	refused := "holds a server's records, and the demo would add made-up ones: name another file with --state\n"
	if code, _, said := oversightApp(t, env, "mode", "normal"); code != exitOK {
		t.Fatal(said)
	}
	if code, out, said := oversightApp(t, env, "demo", "--state", path); code != exitError || out != "" || !strings.HasSuffix(said, refused) {
		t.Errorf("%d %q %q", code, out, said)
	}
	inState(t, path, func(state *sqlite.State) error {
		entries, _, err := state.AuditSnapshot()
		if len(entries) != 1 {
			t.Errorf("%d entries", len(entries))
		}
		return err
	})
	// A tracker server marks its store before it logs anything.
	tracker := filepath.Join(t.TempDir(), "tracker.sqlite")
	inState(t, tracker, func(state *sqlite.State) error { _, err := state.SetSetting(servesKey, servesTracker); return err })
	if code, out, said := oversightApp(t, env, "demo", "--state", tracker); code != exitError || out != "" || !strings.HasSuffix(said, refused) {
		t.Errorf("%d %q %q", code, out, said)
	}
}

func TestTheDemoSaysWhenItsLogIsBroken(t *testing.T) {
	r := newAuditRig(t)
	path := r.at("demo.sqlite")
	r.ok("demo", "--state", path)
	r.env["TICKET_MCP_STATE"] = path
	r.sql("UPDATE audit SET detail = 'nothing to see' WHERE seq = 2")
	if said := r.ok("demo", "--state", path); !strings.HasSuffix(said, "\nhash chain: BROKEN at 2, 24 entries\n") {
		t.Error(said)
	}
}
