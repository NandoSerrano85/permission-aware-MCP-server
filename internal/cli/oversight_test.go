package cli

import (
	databaseSQL "database/sql"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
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

// masked takes out what differs from run to run.
func masked(out string) string {
	out = regexp.MustCompile(`chg_[A-Za-z0-9_-]{16}`).ReplaceAllString(out, "chg_XXXXXXXXXXXXXXXX")
	return regexp.MustCompile(`args [0-9a-f]{10}`).ReplaceAllString(out, "args xxxxxxxxxx")
}

// updateReadme makes the test below write what it finds into the README: see `make readme`.
var updateReadme = flag.Bool("update-readme", false, "write the demo's output into README.md")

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
	if *updateReadme && code == exitOK && masked(out) != block {
		if err := os.WriteFile("../../README.md", []byte(strings.Replace(string(readme), block, masked(out), 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		block = masked(out)
	}
	if code != exitOK || said != "" || masked(out) != block {
		t.Errorf("run make readme if this is as it should be: %d %q\n%s", code, said, out)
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
	// The Python server's demo uses the same name.
	t.Chdir(t.TempDir())
	started(t, "state/demo.sqlite")
	if code, _, said := oversightApp(t, nil, "demo"); code != exitError || !strings.HasSuffix(said,
		"state/demo.sqlite is not a file that this demo made, and it would add made-up approvals to it: "+
			"if an earlier version's demo made it, delete it; or name a new one with --state\n") {
		t.Errorf("%d %q", code, said)
	}
}

// contents is every byte of every file beside a file, to see that they were left alone.
func contents(t *testing.T, path string) map[string]string {
	t.Helper()
	all := map[string]string{}
	files, err := os.ReadDir(filepath.Dir(path))
	for _, file := range files {
		if !file.Type().IsRegular() {
			continue
		}
		data, unread := os.ReadFile(filepath.Join(filepath.Dir(path), file.Name()))
		err = errors.Join(err, unread)
		all[file.Name()] = string(data)
	}
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// killed is a server's file as it is left when the server is killed: what it did last is in
// the log beside the file, and not yet in the file.
func killed(t *testing.T, path string) {
	t.Helper()
	live := filepath.Join(t.TempDir(), "live")
	inState(t, live, func(state *sqlite.State) error {
		_, err := state.AppendAudit(1, "s", "alice", "get_ticket", "h", "allowed", "")
		for _, end := range []string{"", "-wal"} {
			data, unread := os.ReadFile(live + end)
			err = errors.Join(err, unread, os.WriteFile(path+end, data, 0o600))
		}
		return err
	})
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
		"a server that was killed":               killed,
		"a server that has made its first table": func(t *testing.T, path string) { sql(t, path, "CREATE TABLE pending (x)") },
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
				!strings.HasSuffix(said, `a\x1b[31m.sqlite is not a file that this demo made, and it would add made-up approvals to it: name a new one with --state`+"\n") {
				t.Errorf("%d %q %q", code, out, said)
			}
			after := contents(t, path)
			delete(after, filepath.Base(path)+"-shm") // where the log beside it had to be read, which takes this
			if !maps.Equal(after, before) {
				t.Errorf("the refused file was changed: %v, not %v", slices.Collect(maps.Keys(after)), slices.Collect(maps.Keys(before)))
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
	// So is a database that a demo left empty when it was killed.
	path = filepath.Join(t.TempDir(), "begun")
	sql(t, path, "PRAGMA journal_mode = WAL")
	if code, _, said := oversightApp(t, nil, "demo", "--state", path); code != exitOK {
		t.Error(said)
	}
	// No character of a name means anything but itself, and its own file is found again.
	path = filepath.Join(t.TempDir(), "a?b%41#c;d é.sqlite")
	for range 2 {
		if code, _, said := oversightApp(t, nil, "demo", "--state", path); code != exitOK {
			t.Error(said)
		}
	}
	if len(contents(t, path)) != 1 || contents(t, path)[filepath.Base(path)] == "" {
		t.Error(contents(t, path))
	}
}

// A server and the demo that start on a new file at once: one of them finds the other.
func TestTheDemoAndAServerNeverShareANewFile(t *testing.T) {
	both := 0
	for range 60 {
		path, env := stateFile(t)
		var demo, server int
		var done sync.WaitGroup
		done.Go(func() { demo, _, _ = oversightApp(t, env, "demo", "--state", path) })
		done.Go(func() { server, _, _ = oversightApp(t, env, "mode", "normal") })
		done.Wait()
		if demo == exitOK && server == exitOK {
			both++
		}
		if demo != exitOK && server != exitOK {
			t.Error("neither of them got the file")
		}
	}
	if both > 0 {
		t.Errorf("both wrote to one log, %d times of 60", both)
	}
}

func TestDemosThatStartAtOnceShareTheirFile(t *testing.T) {
	for range 20 {
		path, env := stateFile(t)
		var done sync.WaitGroup
		for range 3 {
			done.Go(func() {
				if code, _, said := oversightApp(t, env, "demo", "--state", path); code != exitOK {
					t.Error(said)
				}
			})
		}
		done.Wait()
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
	const note = "this is the demo's log, with made-up approvals in it"
	for _, action := range []string{"verify", "show", "export"} {
		if code, out, said := oversightApp(t, env, "audit", action); code != exitOK || out == "" || said != "note: "+note+"\n" {
			t.Errorf("%s: %d %q %q", action, code, out, said)
		}
	}
	// It is not there to be vouched for.
	r := newAuditRig(t)
	r.env["TICKET_MCP_STATE"] = path
	if code, said := r.run("audit", "checkpoint", "--out", r.at("cp.json")); code != exitError || said != "error: "+note+": it is not signed\n" {
		t.Errorf("%d %q", code, said)
	}
	if _, err := os.Stat(r.at("cp.json")); err == nil {
		t.Error("it was signed")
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
	text, locked, pipe, other := filepath.Join(folder, "text"), filepath.Join(folder, "locked"),
		filepath.Join(folder, "pipe"), filepath.Join(folder, "other")
	db, err := databaseSQL.Open("sqlite", other)
	if err == nil {
		_, err = db.Exec("CREATE TABLE other (x)")
		err = errors.Join(err, db.Close(), syscall.Mkfifo(pipe, 0o600))
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(text, []byte(strings.Repeat("not a database\n", 50)), 0o600), os.Mkdir(locked, 0o500)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, says string }{
		{"", "error: argument --state: expected a file name\n"},
		{folder, "error: cannot use the state file " + folder + ": it is a folder\n"},
		{filepath.Join(folder, "new") + "/", "error: cannot use the state file " + folder + "/new/: it is a folder\n"},
		{pipe, "error: cannot use the state file " + pipe + ": it is not a regular file\n"},
		{text, "error: cannot use the state file " + text + ": file is not a database\n"},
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
	if _, err := os.Stat(filepath.Join(folder, "new")); err == nil {
		t.Error("a folder was made")
	}
	// Another program's database is left as it is.
	before := contents(t, text)["other"]
	env := map[string]string{"TICKET_MCP_STATE": other, "LOGNAME": "dana", "TICKET_MCP_SCOPES": "../../config/scopes.toml", "TICKET_MCP_USER": "alice"}
	for _, command := range []string{"mode", "mode paused", "auto-approve", "reviews", "approve chg_1", "audit show", "serve"} {
		if code, out, said := oversightApp(t, env, strings.Fields(command)...); code != exitError || out != "" ||
			said != "error: cannot use the state file "+other+": it is the database of another program\n" {
			t.Errorf("%s: %d %q %q", command, code, out, said)
		}
	}
	if contents(t, text)["other"] != before {
		t.Error("it was changed")
	}
}

// What is wrong with a file may show only once it is used.
func TestAStateFileThatFailsInUseIsNamed(t *testing.T) {
	r := newAuditRig(t)
	path := r.env["TICKET_MCP_STATE"]
	r.sql("CREATE TRIGGER stop BEFORE UPDATE ON settings BEGIN SELECT RAISE(ABORT, 'no \x1b[2Jroom'); END")
	want := "error: cannot use the state file " + path + `: constraint failed: no \x1b[2Jroom` + "\n"
	if code, said := r.run("mode", "paused"); code != exitError || said != want {
		t.Errorf("%d %q, not %q", code, said, want)
	}
	demo := r.at("demo.sqlite")
	r.ok("demo", "--state", demo)
	if err := os.Chmod(demo, 0o400); err != nil {
		t.Fatal(err)
	}
	if code, said := r.run("demo", "--state", demo); code != exitError ||
		said != "error: cannot use the state file "+demo+": attempt to write a readonly database\n" {
		t.Errorf("%d %q", code, said)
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
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"auto-approve", "audit verify"} {
		code, out, said := oversightApp(t, env, strings.Fields(command)...)
		if code != exitError || out != "" || !strings.HasPrefix(said, "error: there is nothing in the state file state.sqlite, so ") {
			t.Errorf("%s: %d %q %q", command, code, out, said)
		}
	}
	if found, err := os.Stat(path); err != nil || found.Size() != 0 {
		t.Error("it was filled")
	}
	inState(t, path, func(state *sqlite.State) error { _, err := state.SetSetting("mode", "a\x1b[2J"); return err })
	if code, out, said := oversightApp(t, env, "mode"); code != exitOK || out != `a\x1b[2J`+"\n" {
		t.Errorf("%d %q %q", code, out, said)
	}
	if code, out, said := oversightApp(t, env, "mode", "paused"); code != exitOK || !strings.HasPrefix(out, `mode: a\x1b[2J -> paused. `) {
		t.Errorf("%d %q %q", code, out, said)
	}
	if code, out, said := oversightApp(t, env, "audit", "export"); code != exitOK || !strings.Contains(out, `a\\x1b[2J -> paused`) {
		t.Errorf("%d %q %q", code, out, said)
	}
	path = filepath.Join(filepath.Dir(path), "b\x1b[2J.sqlite")
	env["TICKET_MCP_STATE"] = path
	for _, command := range []string{"mode paused", "auto-approve on"} {
		_ = os.Remove(path)
		code, out, said := oversightApp(t, env, strings.Fields(command)...)
		if code != exitOK || out == "" || said != "note: there was no state in the file "+domain.Visible(path)+" before; if a server is running, it uses another one\n" {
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
		if code, said := r.run(command...); code != exitError || !strings.HasPrefix(said, "error: ") ||
			strings.Contains(said, "sql") && !strings.HasPrefix(said, "error: cannot use the state file "+r.env["TICKET_MCP_STATE"]+": ") {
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
