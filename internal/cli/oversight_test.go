package cli

import (
	databaseSQL "database/sql"
	"errors"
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

const oversightNow = 2_000_000.0

// oversightApp runs a command on the state file at path, at the time now.
func oversightApp(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	app, out, said := tenantApp(env)
	app.Clock = func() float64 { return oversightNow }
	return app.Run(args), out.String(), said.String()
}

func stateFile(t *testing.T) (string, map[string]string) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	return path, map[string]string{"TICKET_MCP_STATE": path, "LOGNAME": "dana",
		"TICKET_MCP_SCOPES": "../../config/scopes.toml"}
}

// started is the state file as a server leaves it that has not been asked anything.
func started(t *testing.T, path string) {
	t.Helper()
	inState(t, path, func(*sqlite.State) error { return nil })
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
	started(t, path)
	if code, out, said := oversightApp(t, env, "auto-approve"); code != exitOK || out != "off\n" || said != "" {
		t.Errorf("%d %q %q", code, out, said)
	}
	for _, c := range []struct {
		args string
		says string
	}{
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
			if e.User != "dana" || e.Session != "operator" || e.Tool != "auto-approve" || e.Outcome != "changed" || e.Detail != detail || e.At != oversightNow {
				t.Errorf("%+v", e)
			}
		}
		return err
	})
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

// approvedAfter stores one approval: shown at the time given, and decided so many seconds later.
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
			if err := approvedAfter(state, fmt.Sprintf("chg_c%d", i), "carol", oversightNow-3000, 1, 80); err != nil {
				return err
			}
		}
		for i, took := range []float64{40, 95, 600} {
			if err := approvedAfter(state, fmt.Sprintf("chg_d%d", i), "dana\x1b", oversightNow-3000, took, 800); err != nil {
				return err
			}
		}
		// Shown and left alone: counted once it can no longer be approved.
		if err := approvedAfter(state, "chg_old", "dana\x1b", oversightNow-3000, -1, 8); err != nil {
			return err
		}
		if err := approvedAfter(state, "chg_new", "dana\x1b", oversightNow-10, -1, 8); err != nil {
			return err
		}
		// Before the window, so not counted at all.
		if err := approvedAfter(state, "chg_before", "dana\x1b", oversightNow-domain.Window-1, 1, 8); err != nil {
			return err
		}
		return state.NoteDecided("chg_slack", "érin Müller", "slack", "normal", 80, oversightNow-3000)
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

// The widest name is so for how it is printed.
func TestReviewsLinesUpNamesAsTheyArePrinted(t *testing.T) {
	path, env := stateFile(t)
	inState(t, path, func(state *sqlite.State) error {
		return errors.Join(approvedAfter(state, "chg_1", "carol", oversightNow-3000, 90, 8),
			approvedAfter(state, "chg_2", "dana\x1b", oversightNow-3000, 90, 8))
	})
	code, out, said := oversightApp(t, env, "reviews")
	if code != exitOK || !strings.Contains(out, "\ncarol     approved") || !strings.Contains(out, `dana\x1b  approved`) {
		t.Errorf("%d %s%s", code, out, said)
	}
}

func TestReviewsWithoutAnyoneFlagged(t *testing.T) {
	path, env := stateFile(t)
	started(t, path)
	code, out, _ := oversightApp(t, env, "reviews")
	if code != exitOK || !strings.HasSuffix(out, "seconds).\n\nNo approvals by people in this time.\n") {
		t.Errorf("%d %s", code, out)
	}
	inState(t, path, func(state *sqlite.State) error {
		return approvedAfter(state, "chg_1", "dana", oversightNow-3000, 90, 712)
	})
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
	// Again and again on its own file: the same story each time, and the log goes on. The
	// calls of a minute are limited, and the demo's clock does not wait for a new one.
	story, _, _ := strings.Cut(masked(out), "Audit log")
	for run := 2; run <= 12; run++ {
		code, out, said := oversightApp(t, env, "demo", "--state", path)
		again, _, _ := strings.Cut(masked(out), "Audit log")
		if code != exitOK || said != "" || again != story || !strings.HasSuffix(out, fmt.Sprintf("\nhash chain: intact, %d entries\n", 12*run)) {
			t.Fatalf("run %d: %d %q\n%s", run, code, said, out)
		}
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

// contents is every byte of a file, to see that it was left alone.
func contents(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestTheDemoKeepsToItsOwnFile(t *testing.T) {
	sql := func(t *testing.T, path, statement string) {
		t.Helper()
		db, err := databaseSQL.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	for name, prepare := range map[string]func(t *testing.T, path string){
		"a server that has logged nothing yet": started,
		"a log emptied of its entries": func(t *testing.T, path string) {
			inState(t, path, func(state *sqlite.State) error {
				_, err := service.SetMode(state, "normal", demoOperator, func() float64 { return 1 })
				return err
			})
			sql(t, path, "DELETE FROM audit")
		},
		"another operator's approval": func(t *testing.T, path string) {
			inState(t, path, func(state *sqlite.State) error {
				_, err := state.AppendAudit(1, "operator", "dana", "approve", "h", "approved", "")
				return err
			})
		},
		"a tracker's": func(t *testing.T, path string) {
			inState(t, path, func(state *sqlite.State) error { _, err := state.SetSetting(servesKey, servesTracker); return err })
		},
		"a store of an older version": func(t *testing.T, path string) {
			started(t, path)
			sql(t, path, "PRAGMA user_version = 2")
			sql(t, path, "PRAGMA journal_mode = DELETE")
		},
		"another program's database": func(t *testing.T, path string) { sql(t, path, "CREATE TABLE other (x)") },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a\x1b[31m.sqlite")
			prepare(t, path)
			before := contents(t, path)
			code, out, said := oversightApp(t, nil, "demo", "--state", path)
			if code != exitError || out != "" || strings.Contains(said, "\x1b") ||
				!strings.HasSuffix(said, `a\x1b[31m.sqlite is not a file of the demo, which would add made-up approvals to it: name a new one with --state`+"\n") {
				t.Errorf("%d %q %q", code, out, said)
			}
			if contents(t, path) != before {
				t.Error("the refused file was changed")
			}
		})
	}
	// An empty file, as mktemp makes, is nobody's.
	path := filepath.Join(t.TempDir(), "made")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, said := oversightApp(t, nil, "demo", "--state", path); code != exitOK {
		t.Error(said)
	}
}

func TestNoServerUsesTheDemosFile(t *testing.T) {
	path, env := stateFile(t)
	if code, _, said := oversightApp(t, env, "demo", "--state", path); code != exitOK {
		t.Fatal(said)
	}
	env["TICKET_MCP_USER"] = "alice"
	for _, command := range []string{"serve", "mode", "mode paused", "auto-approve", "reviews", "approve chg_1"} {
		code, out, said := oversightApp(t, env, strings.Fields(command)...)
		if code != exitError || out != "" || !strings.Contains(said, "this state store is the demo's, with made-up approvals in it") {
			t.Errorf("%s: %d %q %q", command, code, out, said)
		}
	}
	// Its log is there to be looked at.
	if code, out, said := oversightApp(t, env, "audit", "verify"); code != exitOK || !strings.Contains(out, "12 entries") {
		t.Errorf("%d %q %q", code, out, said)
	}
}

func TestTheAuditLogOfATrackersStoreIsNotReadAsATicketServers(t *testing.T) {
	path, env := stateFile(t)
	inState(t, path, func(state *sqlite.State) error { _, err := state.SetSetting(servesKey, servesTracker); return err })
	for _, action := range []string{"show", "verify", "export"} {
		if code, out, said := oversightApp(t, env, "audit", action); code != exitError || out != "" || !strings.Contains(said, "belongs to a tracker server") {
			t.Errorf("%s: %d %q %q", action, code, out, said)
		}
	}
}

func TestAStateFileThatCannotBeUsedIsNamed(t *testing.T) {
	folder := t.TempDir()
	text, locked := filepath.Join(folder, "text"), filepath.Join(folder, "locked")
	if err := errors.Join(os.WriteFile(text, []byte(strings.Repeat("not a database\n", 50)), 0o600), os.Mkdir(locked, 0o500)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, says string }{
		{"", "error: argument --state: expected a file name\n"},
		{folder, "error: cannot use the state file " + folder + ": it is a folder\n"},
		{text, "error: cannot use the state file " + text + ": file is not a database"},
		{filepath.Join(locked, "a\x1b[31m"), "error: cannot use the state file " + locked + `/a\x1b[31m: permission denied` + "\n"},
	} {
		if code, out, said := oversightApp(t, nil, "demo", "--state", c.path); code != exitError || out != "" || !strings.HasPrefix(said, c.says) {
			t.Errorf("%q: %d %q %q", c.path, code, out, said)
		}
		if c.path == "" {
			continue // TICKET_MCP_STATE set to nothing is not set
		}
		env := map[string]string{"TICKET_MCP_STATE": c.path, "LOGNAME": "dana"}
		if code, out, said := oversightApp(t, env, "mode", "paused"); code != exitError || out != "" || !strings.HasPrefix(said, c.says) {
			t.Errorf("%q: %d %q %q", c.path, code, out, said)
		}
	}
}

// A switch shown from a file that no server uses would say off while it is on.
func TestNothingIsShownFromAStateFileThatIsNotThere(t *testing.T) {
	path, env := stateFile(t)
	for _, c := range []struct{ command, says string }{
		{"mode", "nothing is set in it"}, {"auto-approve", "nothing is set in it"},
		{"reviews", "nobody approved anything in it"}, {"approve chg_1", "no change waits in it"},
	} {
		code, out, said := oversightApp(t, env, strings.Fields(c.command)...)
		if code != exitError || out != "" || said != "error: there is no state file state.sqlite, so "+c.says+"\n" {
			t.Errorf("%s: %d %q %q", c.command, code, out, said)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("it was made:", err)
	}
	inState(t, path, func(state *sqlite.State) error { _, err := state.SetSetting("mode", "a\x1b[2J"); return err })
	if code, out, said := oversightApp(t, env, "mode"); code != exitOK || out != `a\x1b[2J`+"\n" {
		t.Errorf("%d %q %q", code, out, said)
	}
	for _, command := range []string{"mode paused", "auto-approve on"} {
		_ = os.Remove(path)
		code, out, said := oversightApp(t, env, strings.Fields(command)...)
		if code != exitOK || out == "" || said != "note: there was no state file "+path+", so it was made; if a server is running, it uses another one\n" {
			t.Errorf("%s: %d %q %q", command, code, out, said)
		}
	}
}

// What is done under a name that is not text could not be logged as it was done.
func TestASwitchNeedsANameToLogAndShowingItNeedsNone(t *testing.T) {
	path, env := stateFile(t)
	started(t, path)
	env["LOGNAME"] = "da\xffna"
	for command, want := range map[string]string{"mode": "normal\n", "auto-approve": "off\n"} {
		if code, out, said := oversightApp(t, env, command); code != exitOK || out != want {
			t.Errorf("%s: %d %q %q", command, code, out, said)
		}
	}
	for _, command := range []string{"mode paused", "auto-approve on"} {
		code, out, said := oversightApp(t, env, strings.Fields(command)...)
		if code != exitError || out != "" || said != "error: the account name in LOGNAME is not UTF-8, so what it does could not be logged\n" {
			t.Errorf("%s: %d %q %q", command, code, out, said)
		}
	}
}

func TestASwitchThatCannotBeReadOrLoggedIsAnError(t *testing.T) {
	r := newAuditRig(t)
	r.env["LOGNAME"] = "dana"
	r.ok("mode", "normal")
	fails := func(command ...string) {
		t.Helper()
		if code, said := r.run(command...); code != exitError || !strings.HasPrefix(said, "error: ") {
			t.Errorf("%v: %d %q", command, code, said)
		}
	}
	r.sql("ALTER TABLE reviews RENAME COLUMN words TO other")
	fails("reviews")
	r.sql("DROP TABLE settings")
	r.sql("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)")
	r.sql("INSERT INTO settings VALUES ('auto_approve', NULL), ('mode', NULL)")
	fails("auto-approve")
	fails("mode")
	r.sql("DELETE FROM settings")
	r.sql("DELETE FROM audit_head")
	fails("auto-approve", "on")
	fails("mode", "paused")
	if said := r.ok("auto-approve") + r.ok("mode"); said != "off\nnormal\n" {
		t.Error("a switch that was not logged was made:", said)
	}
}

func TestReviewsGoesByTheScopeFilesTimeToApprove(t *testing.T) {
	path, env := stateFile(t)
	scopes, err := os.ReadFile("../../config/scopes.toml")
	if err != nil {
		t.Fatal(err)
	}
	text := regexp.MustCompile(`(?m)^pending_change_minutes = .*$`).ReplaceAllString(string(scopes), "pending_change_minutes = 30")
	env["TICKET_MCP_SCOPES"] = filepath.Join(t.TempDir(), "scopes.toml")
	if err := os.WriteFile(env["TICKET_MCP_SCOPES"], []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	inState(t, path, func(state *sqlite.State) error {
		return errors.Join(approvedAfter(state, "chg_1", "dana", oversightNow-3000, 90, 8),
			approvedAfter(state, "chg_2", "dana", oversightNow-1801, -1, 8),
			approvedAfter(state, "chg_3", "dana", oversightNow-1200, -1, 8)) // it can still be approved
	})
	if code, out, said := oversightApp(t, env, "reviews"); code != exitOK || !strings.Contains(out, "approved 1 of 2 shown") {
		t.Errorf("%d %s%s", code, out, said)
	}
}

func TestTheDemoStopsAtAnErrorOrARefusedChange(t *testing.T) {
	for _, c := range []struct{ break_, says string }{
		{"CREATE TRIGGER stop BEFORE INSERT ON pending BEGIN SELECT RAISE(ABORT, 'no room'); END", "no room"},
		{"INSERT INTO settings VALUES ('mode', 'paused')", "error: the demo cannot go on, as its change was not accepted: REFUSED  alice previews"},
	} {
		r := newAuditRig(t)
		path := r.at("demo.sqlite")
		r.ok("demo", "--state", path)
		r.env["TICKET_MCP_STATE"] = path
		r.sql(c.break_)
		if code, said := r.run("demo", "--state", path); code != exitError || !strings.HasPrefix(said, "error: ") || !strings.Contains(said, c.says) {
			t.Errorf("%d %q", code, said)
		}
	}
}

func TestThePolicyCommandSaysItIsGone(t *testing.T) {
	if code, _, said := oversightApp(t, nil, "policy", "check"); code != exitError ||
		said != "error: this server has no policy command: it has no Cedar policies, and the scope file alone decides\n" {
		t.Errorf("%d %q", code, said)
	}
}

func TestEveryColumnOfALogIsPrintedVisibly(t *testing.T) {
	line := formatEntry(domain.AuditEntry{Session: "\x1b", User: "\x1b", Tool: "\x1b", Outcome: "\x1b", ArgsHash: "\x1b", Detail: "\x1b"})
	if strings.Contains(line, "\x1b") || strings.Count(line, `\x1b`) != 6 {
		t.Errorf("%q", line)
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
