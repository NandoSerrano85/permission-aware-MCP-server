package cli

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/checkpoints"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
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
	const ran = "the answer could not be written; what the command did stands"
	for _, c := range []struct{ command, says string }{
		{"audit export", "the export could not be written"}, {"audit checkpoint", "the checkpoint could not be written"},
		{"audit verify", ran}, {"audit show", ran}, {"mode", ran}, {"mode normal", ran}, {"tools", ran}, {"tools --json", ran}, {"audit --help", ran},
	} {
		args, says := strings.Fields(c.command), "error: "+c.says+"\n"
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
	r.says(exitError, "error: there is no state file typo.sqlite, so there is no audit log", "audit", "checkpoint", "--out", r.at("cp.json"))
	for _, action := range []string{"show", "verify", "export"} {
		r.says(exitError, "error: there is no state file typo.sqlite, so there is no audit log", "audit", action)
	}
	for _, name := range []string{"none", "cp.json"} {
		if _, err := os.Stat(r.at(name)); err == nil {
			t.Errorf("it made %s", name)
		}
	}
	// One that is there and empty is signed, with a word about what that is worth.
	r.env["TICKET_MCP_STATE"] = r.at("new.sqlite")
	started(t, r.env["TICKET_MCP_STATE"])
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
	for _, value := range []string{"--out=my file.json", "--ou=my file", "--log-name=a b"} {
		r.says(exitError, "argument --log-name: expected one argument", "audit", "checkpoint", "--log-name", value)
	}
	r.says(exitOK, `"log": "--my own log"`, "audit", "checkpoint", "--log-name", "--my own log") // as Python has it
	r.says(exitOK, `"log": "--out"`, "audit", "checkpoint", "--log-name=--out")                  // said on purpose
	r.says(exitOK, `"log": "- x"`, "audit", "checkpoint", "--log-name", "- x")
	r.says(exitOK, `"seq":1`, "audit", "export", "--after-seq", "-1")
}

func TestAnOptionOfAnotherActionIsRefused(t *testing.T) {
	r := newAuditRig(t)
	for action, options := range map[string][]string{
		"show": {"--session"}, "verify": {"--expect-head", "--log", "--checkpoint", "--public-key"}, "export": {"--format", "--after-seq", "--log-name"},
		"checkpoint": {"--log-name", "--out"}, "keygen": {"--private-key", "--public-key"},
	} {
		for _, option := range auditOptions {
			_, said := r.run("audit", action, option, r.at("none/x"))
			refused := "audit " + action + " does not take " + option
			if strings.Contains(said, refused) == slices.Contains(options, option) {
				t.Errorf("%s %s: %s", action, option, said)
			}
		}
	}
}

func TestVerifySaysHowFarACheckpointGoes(t *testing.T) {
	r := newAuditRig(t)
	const caution = "An export alone cannot show"
	early := r.write("early.json", r.ok("audit", "checkpoint"))
	short := r.write("short.jsonl", r.ok("audit", "export"))
	r.ok("mode", "paused")
	late := r.write("late.json", r.ok("audit", "checkpoint"))
	whole := r.write("whole.jsonl", r.ok("audit", "export"))
	verify := func(log string, files ...string) []string {
		args := []string{"audit", "verify", "--log", log, "--public-key", r.at("a.pub")}
		for _, file := range files {
			args = append(args, "--checkpoint", file)
		}
		return args
	}
	const goes = "The newest checkpoint is of entry %s. It cannot show that entries after that one were removed."
	r.says(exitOK, strings.Replace(goes, "%s", "3", 1), verify(short, early)...) // cut after it: all that can be said
	r.says(exitOK, strings.Replace(goes, "%s", "4", 1), verify(whole, late, early)...)
	r.says(exitBroken, "entries were removed", verify(short, late)...)
	if said := r.ok(verify(whole, early)...); strings.Contains(said, caution) {
		t.Error(said)
	}
	// One of an empty log speaks for no entry of any log.
	r.env["TICKET_MCP_STATE"] = r.at("new.sqlite")
	started(t, r.env["TICKET_MCP_STATE"])
	r.ok("audit", "checkpoint", "--out", r.at("none.json"))
	r.says(exitOK, caution, verify(whole, r.at("none.json"))...)
}

func TestWhatACheckpointHoldsIsMadeVisible(t *testing.T) {
	r := newAuditRig(t)
	var entry struct {
		Head string `json:"head"`
		Key  string `json:"key"`
	}
	if err := json.Unmarshal([]byte(r.ok("audit", "checkpoint")), &entry); err != nil {
		t.Fatal(err)
	}
	key, err := checkpoints.PrivateKey(r.at("a.pem"))
	if err != nil {
		t.Fatal(err)
	}
	// Signed by hand, since no server signs such a name or time.
	for head, code := range map[string]int{entry.Head: exitOK, domain.Genesis: exitBroken} {
		body := domain.Object{{Key: "format", Value: "ticket-mcp-audit-checkpoint/1"}, {Key: "head", Value: head}, {Key: "key", Value: entry.Key},
			{Key: "log", Value: "a\x1b[2Jlog"}, {Key: "made_at", Value: "a\x1b[2Jtime"}, {Key: "seq", Value: 3}}
		signature := base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(domain.Canonical.Encode(body))))
		text := domain.Canonical.Encode(append(body, domain.Field{Key: "signature", Value: signature}))
		got, said := r.run("audit", "verify", "--public-key", r.at("a.pub"), "--checkpoint", r.write("a\x1b[2Jname", text))
		for _, seen := range []string{"name", "log", "time"} {
			if !strings.Contains(said, `a\x1b[2J`+seen) {
				t.Errorf("%s is not shown: %q", seen, said)
			}
		}
		if got != code || strings.Contains(said, "\x1b") {
			t.Errorf("%d %q", got, said)
		}
	}
}

func TestSmallThingsAboutTheAuditCommands(t *testing.T) {
	r := newAuditRig(t)
	defer syscall.Umask(syscall.Umask(0o022))
	r.ok("audit", "checkpoint", "--out", r.at("cp.json"))
	if info, err := os.Stat(r.at("cp.json")); err != nil || info.Mode().Perm() != 0o644 {
		t.Error(info.Mode(), err) // others are to keep a copy
	}
	_, head, _ := strings.Cut(strings.TrimSpace(r.ok("audit", "verify")), "head 3:")
	r.says(exitBroken, "it no longer contains entry 2 as recorded", "audit", "verify", "--expect-head", "2:"+head)
	first, _, _ := strings.Cut(r.ok("audit", "export"), "\n")
	for _, seq := range []string{"0", "-1", "2"} {
		log := r.write("odd.jsonl", strings.Replace(first, `"seq":1,`, `"seq":`+seq+`,`, 1))
		r.says(exitError, "starts at entry "+seq, "audit", "verify", "--log", log)
	}
	for _, args := range [][]string{{"audit", "--help"}, {"audit", "verify", "-h"}, {"approve", "chg_x", "--help"}} {
		r.says(exitOK, "usage: ticket-mcp", args...)
	}
}

func TestAChangeThatCouldNotBeShownIsNotApproved(t *testing.T) {
	r := newAuditRig(t)
	r.env["TICKET_MCP_SCOPES"] = "../../config/scopes.toml"
	state, err := sqlite.Open(r.env["TICKET_MCP_STATE"])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	note := "Rebooted the AP."
	change := domain.Change{WorkNote: &note}
	if err := state.AddPending(domain.PendingChange{ChangeID: "chg_x", User: "alice", TicketNumber: "INC0010001", Change: change,
		Fingerprint: domain.Fingerprint("alice", "INC0010001", "", change, 1),
		CreatedAt:   1_000, ExpiresAt: 1_600, Risk: "normal", ApprovalsNeeded: 1}); err != nil {
		t.Fatal(err)
	}
	approve := func(room int) (int, string) {
		app, _, said := tenantApp(r.env)
		app.Stdout = &fullDisk{room}
		return app.Run([]string{"approve", "--yes", "chg_x"}), said.String()
	}
	approvers := func() int {
		names, err := state.Approvals("chg_x")
		if err != nil {
			t.Fatal(err)
		}
		return len(names)
	}
	if code, said := approve(10); code != exitError || said != "error: the change could not be shown, so it was not approved\n" || approvers() != 0 {
		t.Errorf("%d %q, %d approved", code, said, approvers())
	}
	pending, err := state.Pending("chg_x")
	if err != nil || pending == nil {
		t.Fatal(err)
	}
	// Shown, and then the token is lost: the approval stands, and it says so.
	if code, said := approve(len(service.Describe(*pending, nil)) + 1); code != exitError || !strings.Contains(said, "what the command did stands") || approvers() != 1 {
		t.Errorf("%d %q, %d approved", code, said, approvers())
	}
}

func TestExitStatus1MeansBrokenAndNothingElse(t *testing.T) {
	r := newAuditRig(t)
	if err := os.Symlink(r.at("nowhere/x"), r.at("dangling")); err != nil {
		t.Fatal(err)
	}
	r.says(exitError, "cannot be written", "audit", "checkpoint", "--out", r.at("none/cp.json"))
	r.says(exitError, "exists", "audit", "keygen", "--private-key", r.at("dangling"), "--public-key", r.at("n.pub"))
	r.says(exitError, "the log name must be printable text", "audit", "checkpoint", "--log-name=\n")
	r.says(exitOK, "written to "+r.at(`a\x1b[2J`), "audit", "checkpoint", "--out", r.at("a\x1b[2J"))
	r.env["TICKET_MCP_STATE"] = r.write("notes.txt", strings.Repeat("not a database\n", 100))
	for _, action := range []string{"show", "verify", "export", "checkpoint"} {
		r.says(exitError, "error: ", "audit", action)
	}
}
