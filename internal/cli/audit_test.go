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
	r.says(exitOK, "checkpoint cp.json: entry 3 matches", append([]string{"audit", "verify"}, with...)...)

	entries, err := domain.ReadExport([]byte(r.ok("audit", "export")))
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
