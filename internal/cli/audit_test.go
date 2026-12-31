package cli

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/checkpoints"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// auditRig is a state with a log of three entries, and a key.
type auditRig struct {
	*testing.T
	folder string
	env    map[string]string
}

func newAuditRig(t *testing.T) *auditRig {
	folder := t.TempDir()
	r := &auditRig{t, folder, map[string]string{"TICKET_MCP_STATE": filepath.Join(folder, "state.sqlite"), "LOGNAME": "operator"}}
	for _, mode := range []string{"paused", "read-only", "normal"} {
		r.ok("mode", mode)
	}
	r.ok("audit", "keygen", "--private-key", r.at("a.pem"), "--public-key", r.at("a.pub"))
	r.env[checkpoints.KeySetting] = r.at("a.pem")
	return r
}

func (r *auditRig) at(name string) string { return filepath.Join(r.folder, name) }

func (r *auditRig) run(args ...string) (int, string) {
	app, out, said := tenantApp(r.env)
	code := app.Run(args)
	return code, out.String() + said.String()
}

func (r *auditRig) ok(args ...string) string {
	r.Helper()
	code, said := r.run(args...)
	if code != exitOK {
		r.Fatalf("%v: %d %s", args, code, said)
	}
	return said
}

func (r *auditRig) says(want int, words string, args ...string) {
	r.Helper()
	if code, said := r.run(args...); code != want || !strings.Contains(said, words) {
		r.Errorf("%v: %d %s, not %d %q", args, code, said, want, words)
	}
}

func (r *auditRig) write(name, text string) string {
	r.Helper()
	if err := os.WriteFile(r.at(name), []byte(text), 0o600); err != nil {
		r.Fatal(err)
	}
	return r.at(name)
}

func (r *auditRig) sql(statement string) {
	r.Helper()
	db, err := sql.Open("sqlite", r.env["TICKET_MCP_STATE"])
	if err == nil {
		_, err = db.Exec(statement)
		err = errors.Join(err, db.Close())
	}
	if err != nil {
		r.Fatal(err)
	}
}

func TestALogRewrittenFromTheStartFailsItsCheckpoint(t *testing.T) {
	r := newAuditRig(t)
	r.says(exitOK, "checkpoint of entry 3 written to "+r.at("cp.json"), "audit", "checkpoint", "--out", r.at("cp.json"))
	with := []string{"--checkpoint", r.at("cp.json"), "--public-key", r.at("a.pub")}
	r.says(exitOK, "checkpoint cp.json: entry 3 of the log ticket-mcp matches, signed ", append([]string{"audit", "verify"}, with...)...)

	entries, err := domain.ReadExport(strings.NewReader(r.ok("audit", "export")))
	if err != nil || len(entries) != 3 {
		t.Fatal(len(entries), err)
	}
	var forged strings.Builder
	prev := domain.Genesis
	for _, e := range entries {
		e.User, e.PrevHash = "somebody else", prev
		e.EntryHash = domain.ChainHash(prev, e.Seq, e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail)
		prev = e.EntryHash
		forged.WriteString(domain.ExportLine(e) + "\n")
	}
	log := []string{"audit", "verify", "--log", r.write("forged.jsonl", forged.String())}
	r.says(exitOK, "add a checkpoint", log...) // its chain is whole
	r.says(exitBroken, "entry 3 is not the one it signed: the log was rewritten", append(log, with...)...)

	first, _, _ := strings.Cut(r.ok("audit", "export"), "\n")
	log[3] = r.write("short.jsonl", first)
	r.says(exitOK, "add a checkpoint", log...)
	r.says(exitBroken, "the log ends at entry 1, before entry 3", append(log, with...)...)

	log[3] = r.write("part.jsonl", r.ok("audit", "export", "--after-seq", "1"))
	r.says(exitError, "starts at entry 2; verifying needs the whole log", log...)
	r.says(exitError, "error: the export gone cannot be read", "audit", "verify", "--log", r.at("gone"))
}

func TestABrokenLogIsNeverSigned(t *testing.T) {
	r := newAuditRig(t)
	r.sql("UPDATE audit SET detail = 'nothing to see' WHERE seq = 2")
	r.says(exitBroken, "AUDIT LOG BROKEN at entry 2: not signing it", "audit", "checkpoint", "--out", r.at("cp.json"))
	if _, err := os.Stat(r.at("cp.json")); err == nil {
		t.Error("it wrote a checkpoint")
	}
	r = newAuditRig(t)
	r.sql("DELETE FROM audit WHERE seq = 3") // only the head shows that one
	r.says(exitBroken, "AUDIT LOG BROKEN at entry 3: it was edited, removed or reordered", "audit", "verify")
	r.says(exitBroken, "AUDIT LOG BROKEN at entry 3: not signing it", "audit", "checkpoint")
	r = newAuditRig(t)
	r.sql("DELETE FROM audit_head") // the log is whole, and nothing says that it is
	r.says(exitBroken, "AUDIT LOG BROKEN at entry 4: not signing it", "audit", "checkpoint")
}

func TestEveryCheckpointGivenIsChecked(t *testing.T) {
	r := newAuditRig(t)
	good := r.write("good.json", r.ok("audit", "checkpoint"))
	forged := r.write("forged.json", strings.Replace(r.ok("audit", "checkpoint"), `"seq": 3`, `"seq": 2`, 1))
	verify := []string{"audit", "verify", "--public-key", r.at("a.pub")}
	r.says(exitBroken, "CHECKPOINT forged.json IS FORGED", append(verify, "--checkpoint", forged, "--checkpoint", good)...)
	r.says(exitBroken, "CHECKPOINT forged.json IS FORGED", append(verify, "--checkpoint="+good, "--checkpoint="+forged)...)
	r.says(exitError, "--checkpoint needs --public-key", "audit", "verify", "--checkpoint", good)
	r.says(exitError, "the checkpoint gone cannot be read", append(verify, "--checkpoint", r.at("gone"))...)
	// What a checkpoint names itself as is shown before it is proven, so it is made visible.
	odd := r.write("odd.json", strings.Replace(r.ok("audit", "checkpoint"), `"key": "`, `"key": "\u001b[2J`, 1))
	if code, said := r.run(append(verify, "--checkpoint", odd)...); code != exitError || strings.Contains(said, "\x1b") {
		t.Errorf("%d %q", code, said)
	}
}

func TestACheckpointIsNeverReplaced(t *testing.T) {
	r := newAuditRig(t)
	taken := r.write("taken.json", "kept")
	r.says(exitError, "taken.json exists; a checkpoint is never replaced", "audit", "checkpoint", "--out", taken)
	if text, err := os.ReadFile(taken); err != nil || string(text) != "kept" {
		t.Errorf("%s %v", text, err)
	}
	r.says(exitError, "cp.json cannot be written", "audit", "checkpoint", "--out", r.at("no/cp.json"))
}

func TestALogHasTheNameItIsGiven(t *testing.T) {
	name := func(env map[string]string, tenant string, args ...string) string {
		app, _, _ := tenantApp(env)
		if tenant != "" {
			app = app.forTenant(tenant)
		}
		p, err := parse(args, nil, auditOptions)
		if err != nil {
			t.Fatal(err)
		}
		log, err := app.logName(p)
		if err != nil {
			return err.Error()
		}
		return log
	}
	acme := map[string]string{"TENANT_ACME__TICKET_MCP_SCOPES": "a.toml", "TENANT_ACME__TICKET_MCP_BACKEND": "fake"}
	named := map[string]string{"TENANT_ACME__TICKET_MCP_AUDIT_LOG_NAME": "ours", "TENANT_ACME__TICKET_MCP_SCOPES": "a.toml", "TENANT_ACME__TICKET_MCP_BACKEND": "fake"}
	for _, c := range []struct{ got, want string }{
		{name(nil, ""), "ticket-mcp"}, {name(acme, "acme"), "ticket-mcp/acme"}, {name(named, "acme"), "ours"},
		{name(map[string]string{"TICKET_MCP_AUDIT_LOG_NAME": "prod"}, ""), "prod"},
		{name(map[string]string{"TICKET_MCP_AUDIT_LOG_NAME": "prod"}, "", "--log-name", "this"), "this"},
		{name(nil, "initech", "--log-name", "this"), "this"},
	} {
		if c.got != c.want {
			t.Errorf("%q, not %q", c.got, c.want)
		}
	}
	if got := name(nil, "initech"); !strings.Contains(got, "tenant 'initech' needs") {
		t.Errorf("a tenant with no settings: %q", got)
	}
}

func TestAuditArgumentsAreChecked(t *testing.T) {
	r := newAuditRig(t)
	for _, c := range []struct {
		says string
		args []string
	}{
		{"audit needs one of show, verify, export, checkpoint, keygen", nil},
		{"invalid choice: 'sign'", []string{"sign"}},
		{"argument --format: invalid choice: 'csv'", []string{"export", "--format", "csv"}},
		{"argument --after-seq: invalid int value: 'x'", []string{"export", "--after-seq", "x"}},
		{"keygen needs --private-key and --public-key", []string{"keygen", "--private-key", r.at("n")}},
		{"--expect-head must look like", []string{"verify", "--expect-head", "junk"}},
	} {
		r.says(exitError, c.says, append([]string{"audit"}, c.args...)...)
	}
}

// fullDisk takes so many bytes and no more.
type fullDisk struct{ left int }

func (d *fullDisk) Write(data []byte) (int, error) {
	if d.left -= len(data); d.left < 0 {
		return 0, errors.New("no space left on device")
	}
	return len(data), nil
}

func TestNoCommandSucceedsWhenWhatItSaysIsLost(t *testing.T) {
	r := newAuditRig(t)
	for _, c := range []struct{ action, says string }{
		{"export", "the export"}, {"checkpoint", "the checkpoint"}, {"verify", "the answer"}, {"show", "the answer"},
	} {
		args, says := []string{"audit", c.action}, "error: "+c.says+" could not be written\n"
		whole := r.ok(args...)
		for _, room := range []int{0, len(whole) - 1} {
			app, _, said := tenantApp(r.env)
			app.Stdout = &fullDisk{room}
			if code := app.Run(args); code != exitError || said.String() != says {
				t.Errorf("%v with room for %d: %d %q", args, room, code, said)
			}
		}
		app, _, said := tenantApp(r.env)
		app.Stdout = &fullDisk{len(whole)}
		if code := app.Run(args); code != exitOK {
			t.Errorf("%v with room for all: %d %q", args, code, said)
		}
	}
	// What was found still decides, when that is worse.
	r.sql("UPDATE audit SET detail = 'nothing to see' WHERE seq = 2")
	app, _, _ := tenantApp(r.env)
	app.Stdout = &fullDisk{}
	if code := app.Run([]string{"audit", "verify"}); code != exitBroken {
		t.Errorf("a broken log: %d", code)
	}
}

func TestAHeadRecordedEarlierIsLookedForInTheLiveLog(t *testing.T) {
	r := newAuditRig(t)
	_, head, _ := strings.Cut(r.ok("audit", "verify"), "head ")
	head = strings.TrimSpace(head)
	r.says(exitOK, "audit log intact: 3 entries", "audit", "verify", "--expect-head", head)
	// Whoever owns the state rewrites the log and its head together. Its chain is whole.
	r.sql("DELETE FROM audit WHERE seq = 3")
	r.sql("UPDATE audit_head SET seq = 2, entry_hash = (SELECT entry_hash FROM audit WHERE seq = 2)")
	r.says(exitOK, "audit log intact: 2 entries", "audit", "verify")
	r.says(exitBroken, "AUDIT LOG BROKEN: it no longer contains entry 3 as recorded", "audit", "verify", "--expect-head", head)
}

func TestWhatNeedsNoStateNeedsNoTenant(t *testing.T) {
	r := newAuditRig(t)
	export, signed := r.write("log.jsonl", r.ok("audit", "export")), r.write("cp.json", r.ok("audit", "checkpoint"))
	r.env[tenantsVariable] = "acme,globex"
	delete(r.env, "TICKET_MCP_STATE")
	r.says(exitOK, "audit log intact: 3 entries", "audit", "verify", "--log", export, "--checkpoint", signed, "--public-key", r.at("a.pub"))
	r.says(exitOK, "Sign with: ", "audit", "keygen", "--private-key", r.at("b.pem"), "--public-key", r.at("b.pub"))
	for _, action := range []string{"show", "verify", "export", "checkpoint"} {
		r.says(exitError, "set TICKET_MCP_TENANT to the tenant this is for", "audit", action)
	}
	delete(r.env, checkpoints.KeySetting) // which is said first, being everyone's
	r.says(exitError, checkpoints.KeySetting+" must name the checkpoint signing key file", "audit", "checkpoint")
}

func TestALogThatIsNotThereIsNotSigned(t *testing.T) {
	r := newAuditRig(t)
	r.env["TICKET_MCP_STATE"] = r.at("none/typo.sqlite")
	r.says(exitError, "error: there is no state file typo.sqlite, so there is no log to sign", "audit", "checkpoint", "--out", r.at("cp.json"))
	for _, name := range []string{"none", "cp.json"} {
		if _, err := os.Stat(r.at(name)); err == nil {
			t.Errorf("it made %s", name)
		}
	}
	// One that is there and empty is signed, with a word about what that is worth.
	r.env["TICKET_MCP_STATE"] = r.at("new.sqlite")
	r.ok("audit", "show")
	app, out, said := tenantApp(r.env)
	if code := app.Run([]string{"audit", "checkpoint"}); code != exitOK || !strings.HasPrefix(out.String(), "{") ||
		said.String() != "warning: the log is empty, so this checkpoint matches every log\n" {
		t.Errorf("%d %q %q", code, out, said)
	}
}

func TestACheckpointOfAnotherLogSaysWhichItIsOf(t *testing.T) {
	r := newAuditRig(t)
	signed := r.write("cp.json", r.ok("audit", "checkpoint", "--log-name", "ticket-mcp/acme"))
	r.sql("DELETE FROM audit")
	r.sql("UPDATE audit_head SET seq = 0, entry_hash = '" + domain.Genesis + "'")
	r.says(exitBroken, "AUDIT LOG BROKEN: checkpoint cp.json of the log ticket-mcp/acme, made ", "audit", "verify",
		"--checkpoint", signed, "--public-key", r.at("a.pub"))
}

func TestAPathIsShownAsItWasGiven(t *testing.T) {
	for given, want := range map[string]string{
		"a.pem": "a.pem", "./a.pem": "a.pem", "keys//a.pem": "keys/a.pem", "keys/./a.pem": "keys/a.pem", "keys/": "keys",
		// Where "link" is a link, "link/../a.pem" is not "a.pem".
		"link/../a.pem": "link/../a.pem", "../a.pem": "../a.pem", "/x/../a.pem": "/x/../a.pem", "/x//a.pem": "/x/a.pem",
		"": ".", ".": ".", "/": "/",
	} {
		if got := shown(given); got != want {
			t.Errorf("%q: %q, not %q", given, got, want)
		}
	}
}

func TestAnOptionIsNotTheValueOfAnother(t *testing.T) {
	r := newAuditRig(t)
	for _, args := range [][]string{
		{"checkpoint", "--log-name", "--out"}, {"checkpoint", "--out", "--log-name", "x"}, {"export", "--log-name", "-x"},
		{"checkpoint", "--log-name"},
	} {
		r.says(exitError, "expected one argument", append([]string{"audit"}, args...)...)
	}
	r.says(exitOK, `"log": "--out"`, "audit", "checkpoint", "--log-name=--out") // said on purpose
	r.says(exitOK, `"log": "- x"`, "audit", "checkpoint", "--log-name", "- x")
	r.says(exitOK, `"seq":1`, "audit", "export", "--after-seq", "-1")
}
