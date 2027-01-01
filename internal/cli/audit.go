package cli

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/checkpoints"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/mcpserver"
)

const defaultLogName = "ticket-mcp"

var (
	auditActions = []string{"show", "verify", "export", "checkpoint", "keygen"}
	// What each of them takes. Another's option is refused: "export --out FILE" would write no file.
	auditTakes = map[string][]string{
		"show":       {"--session"},
		"verify":     {"--expect-head", "--log", "--checkpoint", "--public-key"},
		"export":     {"--format", "--after-seq", "--log-name"},
		"checkpoint": {"--log-name", "--out"},
		"keygen":     {"--private-key", "--public-key"},
	}
	auditOptions = []string{"--session", "--expect-head", "--log", "--checkpoint", "--public-key", "--private-key",
		"--format", "--after-seq", "--log-name", "--out"}
)

// audit shows, verifies, exports or signs the audit log.
func (a *App) audit(p parsed) error {
	if len(p.positional) != 1 {
		return problem("audit needs one of %s", strings.Join(auditActions, ", "))
	}
	action := p.positional[0]
	if !slices.Contains(auditActions, action) {
		return problem("argument action: invalid choice: %s (choose from '%s')", domain.Repr(action),
			strings.Join(auditActions, "', '"))
	}
	for _, option := range auditOptions {
		if _, given := p.options[option]; given && !slices.Contains(auditTakes[action], option) {
			return problem("audit %s does not take %s", action, option)
		}
	}
	form, given := p.options["--format"]
	if given && form != "jsonl" && form != "ocsf" {
		return problem("argument --format: invalid choice: %s (choose from 'jsonl', 'ocsf')", domain.Repr(form))
	}
	after := 0
	if text, given := p.options["--after-seq"]; given {
		var err error
		if after, err = strconv.Atoi(text); err != nil {
			return problem("argument --after-seq: invalid int value: %s", domain.Repr(text))
		}
	}
	// These two need no state, so that they can be done away from the server.
	if action == "keygen" {
		return a.keygen(p)
	}
	if file, exported := p.options["--log"]; exported && action == "verify" {
		entries, err := readExport(file)
		if err != nil {
			return err
		}
		return a.verify(p, entries, nil, true)
	}
	if action == "checkpoint" {
		return a.checkpoint(p)
	}
	a, err := a.selected()
	if err != nil {
		return err
	}
	entries, head, err := a.auditLog(false)
	if err != nil {
		return err
	}
	switch action {
	case "verify":
		return a.verify(p, entries, head, false)
	case "export":
		log, err := a.logName(p)
		if err != nil {
			return err
		}
		for _, e := range entries {
			switch {
			case e.Seq <= after:
				continue
			case form == "ocsf":
				event := domain.OCSF(e, log, mcpserver.Version)
				_, err = fmt.Fprintln(a.Stdout, domain.Format{SortKeys: true, Spaced: true}.Encode(event))
			default:
				_, err = fmt.Fprintln(a.Stdout, domain.ExportLine(e))
			}
			if err != nil { // a full disk, say: half an export must not look like a whole one
				return problem("the export could not be written")
			}
		}
		return nil
	}
	session, one := p.options["--session"]
	for _, e := range entries {
		if !one || e.Session == session {
			fmt.Fprintln(a.Stdout, formatEntry(e))
		}
	}
	return nil
}

// auditLog reads the log, to be signed or only to be looked at.
func (a *App) auditLog(toSign bool) ([]domain.AuditEntry, *domain.AuditHead, error) {
	if err := a.hasState("there is no audit log"); err != nil {
		return nil, nil, err
	}
	state, err := a.openStore()
	if err != nil {
		return nil, nil, err
	}
	// The demo's log is there to be looked at, by somebody who knows that it is the demo's.
	const made = "this is the demo's log, with made-up approvals in it"
	if serves, _, err := state.Setting(servesKey); err != nil || serves != servesDemo {
		if state, err = a.ownStore(state); err != nil {
			return nil, nil, err
		}
	} else if toSign {
		_ = state.Close()
		return nil, nil, problem(made + ": it is not signed")
	} else {
		fmt.Fprintln(a.Stderr, "note: "+made)
	}
	defer func() { _ = state.Close() }()
	return state.AuditSnapshot()
}

// logName is what checkpoints and events call this log. Each tenant has its own log, so
// theirs say which.
func (a *App) logName(p parsed) (string, error) {
	if name := p.options["--log-name"]; name != "" {
		return name, nil
	}
	if err := a.settled(); err != nil {
		return "", err
	}
	if name := a.Getenv("TICKET_MCP_AUDIT_LOG_NAME"); name != "" {
		return name, nil
	}
	if a.tenant != "" {
		return defaultLogName + "/" + a.tenant, nil
	}
	return defaultLogName, nil
}

// readExport reads a whole log back from its JSON lines.
func readExport(file string) ([]domain.AuditEntry, error) {
	name := checkpoints.FileName(file)
	unreadable := problem("the export %s cannot be read", name)
	export, err := os.Open(clean(file))
	if err != nil {
		return nil, unreadable
	}
	defer func() { _ = export.Close() }()
	entries, err := domain.ReadExport(export)
	var line domain.LineError
	switch {
	case errors.As(err, &line):
		return nil, problem("the export %s: %v", name, line)
	case err != nil:
		return nil, unreadable
	}
	if len(entries) > 0 && entries[0].Seq != 1 {
		return nil, problem("the export %s starts at entry %d; verifying needs the whole log, so export it "+
			"without --after-seq", name, entries[0].Seq)
	}
	return entries, nil
}

// clean is a path as the Python server reads it: "" is the folder it runs in.
func clean(file string) string {
	if file == "" {
		return "."
	}
	return file
}

// shown is a path as the Python server prints it: with no "." in it and no doubled slash. What
// does not print is made visible.
func shown(file string) string {
	var parts []string
	for _, part := range strings.Split(file, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	text := strings.Join(parts, "/")
	if strings.HasPrefix(file, "/") {
		return "/" + domain.Visible(text)
	}
	return clean(domain.Visible(text)) // one that is nothing else is "."
}

type signedAs struct {
	name string
	checkpoints.Checkpoint
}

func readCheckpoints(p parsed) ([]signedAs, error) {
	files := p.every["--checkpoint"]
	if _, given := p.options["--public-key"]; len(files) > 0 && !given {
		return nil, problem("--checkpoint needs --public-key, the key the checkpoints were signed with")
	}
	var found []signedAs
	for _, file := range files {
		name := checkpoints.FileName(file)
		read, err := checkpoints.ReadFile(clean(file))
		var why checkpoints.Error
		switch {
		case errors.As(err, &why):
			return nil, problem("the checkpoint %s: %v", name, why)
		case err != nil:
			return nil, problem("the checkpoint %s cannot be read", name)
		}
		found = append(found, signedAs{name, read})
	}
	return found, nil
}

// verify checks the chain, then the head recorded earlier and the checkpoints, if any are
// given. An export has no head of its own: only those show that its newest entries were
// cut off. A state store always has one, so where it is missing it was removed.
func (a *App) verify(p parsed, entries []domain.AuditEntry, head *domain.AuditHead, export bool) error {
	expected, err := expectedHead(p.options)
	if err != nil {
		return err
	}
	signed, err := readCheckpoints(p)
	if err != nil {
		return err
	}
	keyFile := p.options["--public-key"]
	seq, broken := domain.FirstBrokenLink(entries)
	if !export {
		seq, broken = domain.FirstProblem(entries, head)
	}
	say := func(words string, args ...any) { fmt.Fprintf(a.Stdout, words+"\n", args...) }
	public, err := publicKey(signed, keyFile)
	switch {
	case err != nil:
		return err
	case broken:
		say("AUDIT LOG BROKEN at entry %d: it was edited, removed or reordered", seq)
		return errBroken
	case expected != nil && !slices.ContainsFunc(entries, func(e domain.AuditEntry) bool {
		return e.Seq == expected.Seq && e.EntryHash == expected.EntryHash
	}):
		say("AUDIT LOG BROKEN: it no longer contains entry %d as recorded", expected.Seq)
		return errBroken
	}
	newest := 0 // the last entry that a checkpoint speaks for
	for _, c := range signed {
		newest = max(newest, c.Seq)
		if id := checkpoints.KeyID(public); c.Key != id {
			return problem("the checkpoint %s was signed by key %s, not by %s (key %s)", c.name, domain.Visible(c.Key),
				checkpoints.FileName(keyFile), id)
		}
		if !c.SignedBy(public) {
			say("CHECKPOINT %s IS FORGED OR ALTERED: its signature does not match it", c.name)
			return errBroken
		}
		if why := c.AgainstLog(entries); why != "" {
			// Which log it says it is of: one of another log is a mix-up, not an attack.
			say("AUDIT LOG BROKEN: checkpoint %s of the log %s, made %s: %s", c.name, domain.Visible(c.Log),
				domain.Visible(c.MadeAt), why)
			return errBroken
		}
		say("checkpoint %s: entry %d of the log %s matches, signed %s by key %s", c.name, c.Seq, domain.Visible(c.Log),
			domain.Visible(c.MadeAt), c.Key)
	}
	say("audit log intact: %d entries, hash chain verified", len(entries))
	if n := len(entries); n > 0 {
		say("head %d:%s", entries[n-1].Seq, entries[n-1].EntryHash)
	}
	switch {
	case newest > 0:
		say("The newest checkpoint is of entry %d. It cannot show that entries after that one were removed.", newest)
	case export && expected == nil: // with none, or of a log that was empty then, which proves nothing of this one
		say("An export alone cannot show that its newest entries were removed: add a checkpoint.")
	}
	return nil
}

// publicKey is the key the checkpoints are checked with, and is not looked at without any.
func publicKey(signed []signedAs, file string) ([]byte, error) {
	if len(signed) == 0 {
		return nil, nil
	}
	return usable(checkpoints.PublicKey(clean(file)))
}

// usable puts a reason that a key or checkpoint cannot be used in the command's own words.
func usable[T any](value T, err error) (T, error) {
	var reason checkpoints.Error
	if errors.As(err, &reason) {
		err = cliError(reason)
	}
	return value, err
}

// checkpoint signs the newest entry of a log whose chain is whole.
func (a *App) checkpoint(p parsed) error {
	key, err := usable(checkpoints.PrivateKey(a.Getenv(checkpoints.KeySetting)))
	if err != nil {
		return err
	}
	out, toFile := p.options["--out"]
	const never = "%s exists; a checkpoint is never replaced"
	if toFile {
		if _, err := os.Lstat(clean(out)); err == nil {
			return problem(never, checkpoints.FileName(out))
		}
	}
	a, err = a.selected()
	if err != nil {
		return err
	}
	entries, head, err := a.auditLog(true)
	if err != nil {
		return err
	}
	if seq, broken := domain.FirstProblem(entries, head); broken {
		fmt.Fprintf(a.Stderr, "AUDIT LOG BROKEN at entry %d: not signing it\n", seq)
		return errBroken
	}
	log, err := a.logName(p)
	if err != nil {
		return err
	}
	signed, err := usable(checkpoints.Sign(key, log, *head, a.Clock()))
	if err != nil {
		return err
	}
	if signed.Seq == 0 {
		fmt.Fprintln(a.Stderr, "warning: the log is empty, so this checkpoint matches every log")
	}
	if !toFile {
		_, err = fmt.Fprint(a.Stdout, signed.JSON())
		if err != nil {
			return problem("the checkpoint could not be written")
		}
		return nil
	}
	switch err := checkpoints.WriteNew(out, []byte(signed.JSON()), 0o666); {
	case errors.Is(err, os.ErrExist):
		return problem(never, checkpoints.FileName(out))
	case err != nil:
		return problem("%s cannot be written", checkpoints.FileName(out))
	}
	fmt.Fprintf(a.Stdout, "checkpoint of entry %d written to %s\n", signed.Seq, shown(out))
	return nil
}

// hasState refuses to go on where a state file would be made to be looked into. A log that is
// not there is not an intact one, a switch in a file nobody uses is not off, and a job with a
// wrong path must not report success. so is what follows from the file not being there.
func (a *App) hasState(so string) error {
	if a.Getenv("TICKET_MCP_STATE_URL") != "" || a.tenant != "" { // a tenant needs a database: openState says so
		return nil
	}
	path, err := a.statePath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return problem("there is no state file %s, so %s", checkpoints.FileName(path), so)
	}
	if err := isFile(path); err != nil {
		return err
	}
	if seen, err := sqlite.Peek(path, servesKey); err == nil && seen.Empty {
		return problem("there is nothing in the state file %s, so %s", checkpoints.FileName(path), so)
	}
	return nil
}

func (a *App) keygen(p parsed) error {
	private, one := p.options["--private-key"]
	public, two := p.options["--public-key"]
	if !one || !two {
		return problem("keygen needs --private-key and --public-key, the files to write")
	}
	key, err := usable(checkpoints.WriteKeyPair(clean(private), clean(public)))
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "key %s: private key in %s (only you can read it),\n", key, shown(private))
	fmt.Fprintf(a.Stdout, "public key in %s, for whoever verifies checkpoints.\n", shown(public))
	fmt.Fprintf(a.Stdout, "Sign with: %s=%s ticket-mcp audit checkpoint\n", checkpoints.KeySetting, shown(private))
	return nil
}

func expectedHead(options map[string]string) (*domain.AuditHead, error) {
	text, given := options["--expect-head"]
	if !given || text == "" {
		return nil, nil
	}
	seq, hash, _ := strings.Cut(text, ":")
	n, err := strconv.Atoi(seq)
	if err != nil || n < 1 || hash == "" || strings.HasPrefix(seq, "+") {
		return nil, problem("--expect-head must look like 12:<hash>, as printed by audit verify")
	}
	return &domain.AuditHead{Seq: n, EntryHash: hash}, nil
}
