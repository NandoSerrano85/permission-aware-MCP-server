// Package cli is the command line: run the server, approve a change, read the audit log.
//
// Configuration comes from environment variables only, the same ones the Python server
// reads. A setting for a part that has not been ported yet stops the command: ignoring it
// could widen what the agent may do, or split the audit log between two stores.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/ciba"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/jira"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/postgres"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/servicenow"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/slack"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/zendesk"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/mcpserver"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// Exit codes.
const (
	exitOK     = 0
	exitBroken = 1
	exitError  = 2
)

// App is one run of the command line.
type App struct {
	Getenv         func(string) string
	LookupEnv      func(string) (string, bool)
	Environ        func() []string // every variable, as NAME=value: for the tenants' own
	Stdin          io.Reader
	Stdout, Stderr io.Writer

	// Of a tenant: see forTenant.
	tenant    string
	unsettled error
	// trackerTenant is whether the tenant is set up as a tracker, which none can be.
	trackerTenant bool
	connections   int32

	// Clock, AnyUser and Samples are for the test build (internal/testserver) alone: no
	// setting, variable or flag sets them. Clock tells the time to the server and the operator
	// commands. AnyUser starts the server for a user the scope file does not list, who is
	// then offered nothing and refused everything, so that a test can prove it.
	Clock   service.Clock
	AnyUser bool

	// Samples is for the test build alone too: it stands in for the sample ticketing system,
	// TICKET_MCP_BACKEND=fake. Nil is the one with the synthetic tickets.
	Samples func() (ports.TicketBackend, error)

	// Transport is for tests alone: it stands in for the network between the server and
	// the ticketing system. Nil is the real one.
	Transport http.RoundTripper

	// SlackTransport is for tests alone: it stands in for the network between the server
	// and Slack. Nil is the real one.
	SlackTransport http.RoundTripper
	// PushTransport is the same for the identity provider that push approvals ask.
	PushTransport http.RoundTripper

	// Wait is for tests alone: it stands in for the pause before a ticketing system in
	// passing trouble is asked again at startup, and may answer that it is not to be asked
	// again. Nil pauses for as long as it is given.
	Wait func(time.Duration) bool
}

// New is the release build's App: the real clock, and only listed users.
func New() *App {
	return &App{
		Getenv: os.Getenv, LookupEnv: os.LookupEnv, Environ: os.Environ,
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Clock: func() float64 { return float64(time.Now().UnixMicro()) / 1e6 },
	}
}

// cliError is a problem the user can fix; printed without a trace.
type cliError string

func (e cliError) Error() string { return string(e) }

// siteError means that the ticketing system could not be asked about the scope file or does
// not have what it names, or that the identity provider that pushes go through could not be
// reached. With several tenants, only that one is then not served.
type siteError string

func (e siteError) Error() string { return string(e) }

// As makes it a problem the user can fix, as any cliError. It wraps nothing: what is
// inside an error of a ticketing system could name its address.
func (e siteError) As(target any) bool {
	known, asked := target.(*cliError)
	if asked {
		*known = cliError(e)
	}
	return asked
}

func problem(format string, args ...any) error { return cliError(fmt.Sprintf(format, args...)) }

var errBroken = errors.New("the audit chain is broken")

const usage = `usage: ticket-mcp {serve,approve,mode,auto-approve,reviews,state,tools,approvals,audit,live-check,demo,version} ...

  serve                          run the MCP server on stdio
        [--http]                 serve over HTTP instead, with an access token on each request
        [--host HOST]            with --http: address to listen on (127.0.0.1)
        [--port PORT]            with --http: port to listen on (8000)
  approve CHANGE_ID [--yes]      review and approve one pending change
  mode [normal|read-only|paused] show or change what the server may do
  auto-approve [on|off]          show or switch automatic approval of low-risk changes (see [approvals])
  reviews                        how carefully each operator read changes before approving, this week
  state migrate                  create or update the PostgreSQL schema, as its owner
        [--grant-to ROLE]        also grant this role what the server needs, and nothing more
  state add-tenant NAME          set up a tenant in the schema, as its owner
  tools [--json]                 print the SHA-256 of the tool definitions
  approvals                      with TICKET_MCP_BACKEND=tracker: serve the API people decide proposals through
        [--host HOST]            address to listen on (127.0.0.1)
        [--port PORT]            port to listen on (8001)
  audit {show,verify,export,checkpoint,keygen}   the audit log, and proof that nobody rewrote it
        [--session NAME]         show: one session only
        [--expect-head SEQ:HASH] verify: also require this head, recorded earlier
        [--log FILE]             verify: a JSON-lines export, not the state
        [--checkpoint FILE]      verify: a signed checkpoint the log must still match (repeatable)
        [--public-key FILE]      verify: the checkpoints' key; keygen: where to write it
        [--private-key FILE]     keygen: where to write it
        [--format {jsonl,ocsf}]  export: the form (jsonl)
        [--after-seq N]          export: only entries after entry N
        [--log-name NAME]        checkpoint and export: the log's name
        [--out FILE]             checkpoint: write it to this new file
  live-check                     read from your ServiceNow, Jira or Zendesk, and say whether it answers
                                 as this server expects; writes nothing and prints no ticket text
  demo [--state FILE]            one scripted session on synthetic tickets (state/demo.sqlite)
  version                        which version this is, and of which commit

With PostgreSQL state, serve --http serves every tenant that TICKET_MCP_TENANTS names, each
under /t/NAME/ and with its own settings behind its prefix, such as TENANT_ACME__TICKET_MCP_SCOPES.
approve, mode, auto-approve, reviews, audit and live-check act on the one tenant that TICKET_MCP_TENANT
names, and are refused without it where TICKET_MCP_TENANTS is set.

This is the Go server, which has no Cedar policies. Settings come from TICKET_MCP_* environment variables.
`

// Run runs one command and returns its exit code.
func (a *App) Run(args []string) int {
	out := &answers{Writer: a.Stdout}
	its := *a
	if len(args) > 0 && args[0] != "serve" { // which speaks a protocol there, and looks after it
		its.Stdout = out
	}
	err := its.run(args)
	if err == nil && out.failed {
		// So that nobody relies on half of it, nor takes it that nothing was done.
		err = problem("the answer could not be written; what the command did stands")
	}
	var known cliError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errBroken):
		return exitBroken
	case errors.As(err, &known):
		fmt.Fprintf(a.Stderr, "error: %s\n", known)
		return exitError
	}
	if sqlite.Failed(err) {
		if path, unknown := a.statePath(); unknown == nil {
			err = unusable(path, err)
		}
	}
	fmt.Fprintf(a.Stderr, "error: %v\n", err)
	return exitError
}

// answers is where a command writes what it has to say. It remembers whether any of it was
// lost: to a full disk, say.
type answers struct {
	io.Writer
	failed bool
}

func (w *answers) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	w.failed = w.failed || err != nil
	return n, err
}

// parsed is a command's arguments: what stands alone, and the options given.
type parsed struct {
	positional []string
	options    map[string]string   // the last value given of each
	every      map[string][]string // every value given of each, in order
}

// parse reads arguments, in any order. takesValue names the options that need one.
func parse(args []string, flags, takesValue []string) (parsed, error) {
	out := parsed{options: map[string]string{}, every: map[string][]string{}}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			out.positional = append(out.positional, arg)
			continue
		}
		name, value, joined := strings.Cut(arg, "=")
		switch {
		case slices.Contains(flags, name) && !joined:
			out.options[name] = ""
		case slices.Contains(takesValue, name):
			if !joined {
				if i++; i >= len(args) || isOption(args[i], slices.Concat(flags, takesValue)) {
					return out, problem("argument %s: expected one argument", name)
				}
				value = args[i]
			}
			out.options[name] = value
			out.every[name] = append(out.every[name], value)
		default:
			return out, problem("unrecognized arguments: %s", arg)
		}
	}
	return out, nil
}

func (a *App) run(args []string) error {
	if len(args) == 0 {
		args = []string{"serve"}
	}
	command, rest := args[0], args[1:]
	if slices.Contains(rest, "--help") || slices.Contains(rest, "-h") {
		command = "help"
	}
	switch command {
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, usage)
		return nil
	case "serve":
		p, err := a.arguments(rest, 0, []string{"--http"}, []string{"--host", "--port"})
		if err != nil {
			return err
		}
		stop, err := telemetry.SetUp(a.Getenv, a.Stderr, slog.New(slog.NewTextHandler(a.Stderr, nil)))
		if err != nil {
			return problem("%v", err)
		}
		defer stop()
		if _, http := p.options["--http"]; http {
			return a.serveHTTP(p.options)
		}
		return a.serve()
	case "approve":
		p, err := a.arguments(rest, 1, []string{"--yes"}, nil)
		if err != nil {
			return err
		}
		if len(p.positional) != 1 {
			return problem("approve needs a change id")
		}
		_, yes := p.options["--yes"]
		return a.approve(p.positional[0], yes)
	case "mode":
		p, err := a.arguments(rest, 1, nil, nil)
		if err != nil {
			return err
		}
		return a.mode(p.positional)
	case "auto-approve":
		p, err := a.arguments(rest, 1, nil, nil)
		if err != nil {
			return err
		}
		return a.autoApprove(p.positional)
	case "reviews":
		if _, err := a.arguments(rest, 0, nil, nil); err != nil {
			return err
		}
		return a.reviews()
	case "demo":
		p, err := a.arguments(rest, 0, nil, []string{"--state"})
		if err != nil {
			return err
		}
		path, given := p.options["--state"]
		if !given {
			path = demoFile
		}
		return a.demo(path)
	case "state":
		p, err := a.arguments(rest, 2, nil, []string{"--grant-to"})
		if err != nil {
			return err
		}
		return a.state(p)
	case "tools":
		p, err := a.arguments(rest, 0, []string{"--json"}, nil)
		if err != nil {
			return err
		}
		_, full := p.options["--json"]
		return a.tools(full)
	case "approvals":
		p, err := a.arguments(rest, 0, nil, []string{"--host", "--port"})
		if err != nil {
			return err
		}
		return a.approvals(p.options)
	case "audit":
		p, err := a.arguments(rest, 1, nil, auditOptions)
		if err != nil {
			return err
		}
		return a.audit(p)
	case "live-check":
		if _, err := a.arguments(rest, 0, nil, nil); err != nil {
			return err
		}
		return a.liveCheck()
	case "version", "--version":
		if _, err := a.arguments(rest, 0, nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.Stdout, version())
		return nil
	case "policy":
		return problem("this server has no policy command: it has no Cedar policies, and the scope file alone decides")
	}
	return problem("unknown command %s; this build has serve, approve, mode, auto-approve, reviews, state, tools, approvals, audit, live-check, demo and version", domain.Repr(command))
}

var negative = regexp.MustCompile(`^-(\d+|\d*\.\d+)$`)

// isOption reports whether an argument stands for an option and not for the value of the one
// before it, as Python's parser has it. "--name=--value" is how to give such a value.
func isOption(arg string, known []string) bool {
	if name, _, _ := strings.Cut(arg, "="); strings.HasPrefix(name, "--") && len(name) > 2 &&
		slices.ContainsFunc(known, func(option string) bool { return strings.HasPrefix(option, name) }) {
		return true // whatever follows, spaces too: "--out=my file"
	}
	return len(arg) > 1 && arg[0] == '-' && !strings.Contains(arg, " ") && !negative.MatchString(arg)
}

func (a *App) arguments(args []string, positional int, flags, takesValue []string) (parsed, error) {
	p, err := parse(args, flags, takesValue)
	if err == nil && len(p.positional) > positional {
		err = problem("unrecognized arguments: %s", strings.Join(p.positional[positional:], " "))
	}
	return p, err
}

// --- settings ----------------------------------------------------------------------

func inCheckout() bool {
	_, err := os.Stat("config/scopes.toml")
	return err == nil
}

func (a *App) backendKind() string {
	// An empty value, as an installer may pass for an unset option, means the default.
	if kind := a.Getenv("TICKET_MCP_BACKEND"); kind != "" {
		return kind
	}
	return "fake"
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (a *App) policy() (*domain.ScopePolicy, error) {
	if err := a.settled(); err != nil {
		return nil, err
	}
	if a.backendKind() == trackerKind {
		if err := a.trackerSettings(); err != nil {
			return nil, err
		}
	}
	path := a.Getenv("TICKET_MCP_SCOPES")
	if path == "" {
		path = "config/scopes.toml"
		if !inCheckout() && a.backendKind() == "fake" {
			// Installed without a checkout, on sample data: the sample users are enough.
			return domain.ParsePolicy(samples.Scopes)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		var cause syscall.Errno
		if errors.As(err, &cause) {
			return nil, problem("%s: cannot read scope file (%s)", path, capitalize(cause.Error()))
		}
		return nil, problem("%s: cannot read scope file (%v)", path, err)
	}
	policy, err := domain.ParsePolicy(data)
	if err != nil {
		return nil, problem("%s: invalid scope file (%v)", path, err)
	}
	return policy, nil
}

func (a *App) statePath() (string, error) {
	if path := a.Getenv("TICKET_MCP_STATE"); path != "" {
		return path, nil
	}
	if inCheckout() {
		return "state/ticketmcp.sqlite", nil
	}
	// Started by a desktop app, the working directory may be anywhere. The server and
	// `ticket-mcp approve` must agree on the file, so it is a fixed place.
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ticketmcp", "ticketmcp.sqlite"), nil
}

type stateStore interface {
	ports.StateStore
	io.Closer
}

// openState opens PostgreSQL when TICKET_MCP_STATE_URL is set, else the SQLite file.
func (a *App) openState() (stateStore, error) {
	state, err := a.openStore()
	if err != nil {
		return nil, err
	}
	return a.ownStore(state)
}

// openStore is openState for whoever the store belongs to.
func (a *App) openStore() (stateStore, error) {
	if url := a.Getenv("TICKET_MCP_STATE_URL"); url != "" {
		tenant, connections := domain.DefaultTenant, int32(postgres.Connections)
		if a.tenant != "" {
			tenant = a.tenant
		}
		if a.connections != 0 {
			connections = a.connections
		}
		state, err := postgres.OpenTenant(url, a.stateSchema(), tenant, connections, postgres.Wait)
		if err != nil {
			return nil, err // not state: a nil *State would not be a nil stateStore
		}
		return state, nil
	}
	if a.tenant != "" {
		return nil, errTenantState
	}
	path, err := a.statePath()
	if err != nil {
		return nil, err
	}
	if err := isFile(path); err != nil {
		return nil, err
	}
	// Opening it would add a state store's tables to whatever is in it.
	if seen, err := sqlite.Peek(path, servesKey); err == nil && !seen.Empty && !seen.State {
		return nil, unusable(path, errors.New("it is the database of another program"))
	}
	state, err := sqlite.Open(path)
	if err != nil {
		return nil, unusable(path, err)
	}
	return state, nil
}

// isFile refuses a path that is there and is not a file, and one that names a folder: the
// first could be waited on without end, and the second would be made.
func isFile(path string) error {
	_, name := filepath.Split(path)
	found, err := os.Stat(path)
	switch {
	case name == "" || name == "." || name == ".." || err == nil && found.IsDir():
		return unusable(path, errors.New("it is a folder"))
	case err == nil && !found.Mode().IsRegular():
		return unusable(path, errors.New("it is not a regular file"))
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return unusable(path, err)
	}
	return nil
}

// unusable says which state file cannot be used, and why, in characters that print.
func unusable(path string, err error) error {
	var at *fs.PathError
	if errors.As(err, &at) {
		err = at.Err
	}
	return problem("cannot use the state file %s: %s", domain.Visible(path), domain.Visible(sqlite.Reason(err)))
}

// What a state store is marked with once a tracker server, or the demo, has used it.
const servesKey, servesTracker, servesDemo = "serves", "tracker", "demo"

// ownStore refuses a state store that belongs to the other kind of server. A tracker
// server marks a store that is still empty as its own and refuses any other it did not
// mark; a ticket server refuses a marked one. Proposals and ticket changes share a
// table, and neither kind of server should ever find the other's rows in it.
func (a *App) ownStore(state stateStore) (stateStore, error) {
	refuse := func(err error) (stateStore, error) {
		_ = state.Close()
		return nil, err
	}
	serves, marked, err := state.Setting(servesKey)
	if err != nil {
		return refuse(err)
	}
	tracker := a.backendKind() == trackerKind
	switch {
	case marked && serves == servesTracker && tracker, !marked && !tracker:
		return state, nil
	case marked && serves == servesTracker:
		return refuse(problem("this state store belongs to a tracker server (TICKET_MCP_BACKEND=tracker): " +
			"a ticket server must not share it; name another with TICKET_MCP_STATE or TICKET_MCP_STATE_URL"))
	case marked && serves == servesDemo:
		return refuse(problem("this state store is the demo's, with made-up approvals in it: " +
			"name another with TICKET_MCP_STATE"))
	case marked:
		return refuse(problem("this state store is marked for another kind of server, so it is not used"))
	}
	entries, _, err := state.AuditSnapshot()
	if err != nil {
		return refuse(err)
	}
	if len(entries) > 0 {
		return refuse(problem("this state store already holds a ticket server's records: a tracker server " +
			"must not share it; name an empty one with TICKET_MCP_STATE or TICKET_MCP_STATE_URL"))
	}
	if _, err := state.SetSetting(servesKey, servesTracker); err != nil {
		return refuse(err)
	}
	return state, nil
}

// stateSchema is "public" unless set. Set and empty is a mistake, such as a deployment's
// variable that was never filled in: it stays empty, and is refused as a schema name.
func (a *App) stateSchema() string {
	if schema, set := a.LookupEnv("TICKET_MCP_STATE_SCHEMA"); set {
		return schema
	}
	return "public"
}

// operator is the account the command runs as, found as Python's getpass finds it. In the
// container image everybody has the same account, so there it is the name they give.
func (a *App) operator() (string, error) {
	for _, name := range []string{"LOGNAME", "USER", "LNAME", "USERNAME"} {
		if value := a.Getenv(name); value != "" {
			if !utf8.ValidString(value) {
				return "", problem("the account name in %s is not UTF-8, so what it does could not be logged", name)
			}
			if domain.Strip(value) != value {
				return "", problem("the account name in %s is blank, or has spaces around it, so it could pass for another", name)
			}
			if value == imageAccount && a.inImage() {
				return "", errNoName
			}
			return value, nil
		}
	}
	if a.inImage() {
		return "", errNoName
	}
	current, err := user.Current()
	if err != nil {
		return "", problem("cannot tell which account this is, and what it does must be logged under its name: %v", err)
	}
	return current.Username, nil
}

// The Dockerfile sets imageVariable. imageAccount is the account the image has, and a
// container can be started with another: none of them says who approved a change, and two
// people would count as one.
const (
	imageVariable = "TICKET_MCP_IN_IMAGE"
	imageAccount  = "nonroot"
)

func (a *App) inImage() bool { return a.Getenv(imageVariable) != "" }

var errNoName = problem("this would be logged as done by the container's own account, and not by you: " +
	"give your name to the container, as in docker run -e LOGNAME=\"$(id -un)\" ...")

func (a *App) enabledTools() ([]string, error) {
	raw := domain.Strip(a.Getenv("TICKET_MCP_TOOLS"))
	if raw == "" {
		return nil, nil
	}
	names, unknown := []string{}, []string{}
	for _, name := range strings.Split(raw, ",") {
		switch name = domain.Strip(name); {
		case name == "" || slices.Contains(names, name) || slices.Contains(unknown, name):
		case domain.KnownTool(name):
			names = append(names, name)
		default:
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, problem("TICKET_MCP_TOOLS names unknown tools: %s", strings.Join(unknown, ", "))
	}
	return names, nil
}

func (a *App) readOnly() (bool, error) {
	switch domain.Lower(domain.Strip(a.Getenv("TICKET_MCP_READ_ONLY"))) {
	case "", "0", "false", "no":
		return false, nil
	case "1", "true", "yes":
		return true, nil
	}
	return false, problem("TICKET_MCP_READ_ONLY must be 1 or 0")
}

// maxMessage is the longest message to read. The Python server has no such setting.
func (a *App) maxMessage() (int, error) {
	const name = "TICKET_MCP_MAX_MESSAGE_BYTES"
	raw := domain.Strip(a.Getenv(name))
	if raw == "" {
		return mcpserver.DefaultMaxMessage, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < mcpserver.LeastMaxMessage {
		return 0, problem("%s must be a whole number of bytes, at least %d", name, mcpserver.LeastMaxMessage)
	}
	return limit, nil
}

// Slack approvals' settings: all four, or none.
var slackVariables = []string{"SLACK_BOT_TOKEN", "SLACK_SIGNING_SECRET", "TICKET_MCP_SLACK_CHANNEL",
	"TICKET_MCP_SLACK_TEAM_ID"}

// slackSettings is how operators approve in Slack, from the environment; nil when none of
// it is set. A refusal names what is missing and never what is set.
func (a *App) slackSettings() (*slack.Settings, error) {
	values := map[string]string{}
	var missing []string
	for _, name := range slackVariables {
		if values[name] = domain.Strip(a.Getenv(name)); values[name] == "" {
			missing = append(missing, name)
		}
	}
	switch {
	case len(missing) == len(slackVariables):
		return nil, nil
	case missing != nil:
		return nil, problem("Slack approvals need %s", strings.Join(missing, ", "))
	}
	return &slack.Settings{
		BotToken: values["SLACK_BOT_TOKEN"], SigningSecret: values["SLACK_SIGNING_SECRET"],
		Channel: values["TICKET_MCP_SLACK_CHANNEL"], TeamID: values["TICKET_MCP_SLACK_TEAM_ID"],
	}, nil
}

// pushSettings is how operators are asked on their own devices, from the environment; nil
// when none of it is set.
func (a *App) pushSettings() (*ciba.Settings, error) {
	const id, secret, shows = "TICKET_MCP_CIBA_CLIENT_ID", "TICKET_MCP_CIBA_CLIENT_SECRET", "TICKET_MCP_CIBA_SHOWS_DETAILS"
	made := ciba.Settings{ClientID: domain.Strip(a.Getenv(id)), ClientSecret: domain.Strip(a.Getenv(secret))}
	said := domain.Lower(domain.Strip(a.Getenv(shows)))
	if made.ClientID == "" && made.ClientSecret == "" && said == "" {
		return nil, nil
	}
	if made.ClientID == "" || made.ClientSecret == "" {
		return nil, problem("push approvals need %s and %s", id, secret)
	}
	switch said {
	case "", "0", "false", "no":
	case "1", "true", "yes":
		made.ShowsDetails = true
	default:
		return nil, problem("%s must be 1 or 0", shows)
	}
	return &made, nil
}

// unportedServer refuses the settings for parts of the Python server that this one does not have.
func (a *App) unportedServer() error {
	if domain.Strip(a.Getenv("TICKET_MCP_CEDAR_POLICIES")) != "" {
		return problem("TICKET_MCP_CEDAR_POLICIES is set, and the Go server has no Cedar policies: the scope file alone decides")
	}
	if engine := a.Getenv("TICKET_MCP_POLICY_ENGINE"); engine != "" && engine != "scopes" {
		return problem("TICKET_MCP_POLICY_ENGINE is set, and the Go server has only the scopes engine")
	}
	return nil
}

// site is a ticketing system that one integration account reads, and that can say what it
// has of what a scope file names.
type site interface {
	ports.TicketBackend
	io.Closer
	// Retrying sets who decides whether a call that failed is made once more.
	Retrying(again func(err error, try int) bool)
	// Fit is what can be checked without asking.
	Fit() domain.Fit
	DescribeSite(groups []string, priorities bool) (domain.Site, error)
}

// How long the check at startup waits before it asks again, each time it does, and the most
// it waits in all. A system that says how long to wait is waited for that long, if that is
// within the limit.
var startupWaits = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}

const startupPatience = 30 * time.Second

// patience is how much the check at startup has left for a system in passing trouble: one
// that could not be reached, that answered HTTP 5xx, or that said to slow down. Without it
// a moment's trouble at the site stops the server, and whatever restarts the server asks
// the site again at once. It is spent across the whole check, not for each call, so the
// check ends after a known time whatever the scope file names.
type patience struct {
	wait   func(time.Duration) bool
	asked  int
	waited time.Duration
}

func (p *patience) again(err error, _ int) bool {
	seconds, may := httpcall.MayPass(err)
	// A system that took the whole time allowed to answer has been waited for already.
	if !may || p.asked == len(startupWaits) || strings.HasSuffix(err.Error(), "Timeout)") {
		return false
	}
	pause := startupWaits[p.asked]
	if !(seconds <= startupPatience.Seconds()) { // also when it is not a number
		return false
	}
	if told := time.Duration(seconds * float64(time.Second)); told > pause {
		pause = told
	}
	if p.waited+pause > startupPatience {
		return false
	}
	p.asked, p.waited = p.asked+1, p.waited+pause
	return p.wait(pause)
}

// misfits is what the scope file names that the system lacks: first by shape, without
// asking, then by asking the site.
func misfits(policy *domain.ScopePolicy, backend site, transitions map[string]string) ([]string, error) {
	if problems := policy.Unfit(backend.Fit()); len(problems) > 0 {
		return problems, nil
	}
	var groups []string
	for _, scope := range policy.Users {
		groups = append(groups, scope.AssignmentGroups...)
	}
	rules := policy.Approvals
	described, err := backend.DescribeSite(groups, len(rules.HighRiskPriorities) > 0 || len(rules.LowRiskPriorities) > 0)
	if err != nil {
		return nil, err
	}
	problems := policy.Unfit(domain.Fit{
		States: described.States, SettableStates: described.States, Priorities: described.Priorities,
		BadGroups: described.BadGroups, AnyCase: true,
	})
	if described.States != nil {
		var other []string
		for state := range transitions {
			if _, has := described.States[state]; !has {
				other = append(other, state)
			}
		}
		if len(other) > 0 {
			slices.Sort(other)
			problems = append(problems, "JIRA_TRANSITIONS: "+domain.ReprList(other)+" are not statuses of these projects")
		}
	}
	return problems, nil
}

// sharedAccount is Jira or Zendesk through one integration account. check refuses to start
// if the scope file names something the system does not have, or the system cannot be asked.
func (a *App) sharedAccount(kind string, policy *domain.ScopePolicy) (_ ports.TicketBackend, check func() error, _ error) {
	var (
		backend     site
		system      string
		transitions map[string]string
	)
	if kind == "jira" {
		system = jira.System
		chosen, err := jira.ParseTransitions(a.Getenv("JIRA_TRANSITIONS"))
		if err != nil {
			return nil, nil, cliError(err.Error())
		}
		made, err := jira.New(a.Getenv("JIRA_SITE_URL"), a.Getenv("JIRA_EMAIL"), a.Getenv("JIRA_API_TOKEN"), jira.Options{
			CloudID: a.Getenv("JIRA_CLOUD_ID"), Transitions: chosen, Clock: a.Clock, Transport: a.Transport,
		})
		if err != nil {
			return nil, nil, cliError(err.Error())
		}
		backend, transitions = made, chosen
	} else {
		system = zendesk.System
		made, err := zendesk.New(a.Getenv("ZENDESK_URL"), a.Getenv("ZENDESK_OAUTH_TOKEN"), zendesk.Options{
			ClientID: a.Getenv("ZENDESK_CLIENT_ID"), ClientSecret: a.Getenv("ZENDESK_CLIENT_SECRET"),
			Clock: a.Clock, Transport: a.Transport,
		})
		if err != nil {
			return nil, nil, cliError(err.Error())
		}
		backend = made
	}
	return backend, func() error {
		// Only here: a call made for a user is made once, so that no write is sent twice.
		backend.Retrying((&patience{wait: a.pause}).again)
		problems, err := misfits(policy, backend, transitions)
		backend.Retrying(nil)
		if err != nil {
			return siteError(fmt.Sprintf("could not check the scope file against %s: %v", system, err))
		}
		if len(problems) > 0 {
			return siteError(fmt.Sprintf("the scope file does not fit %s:\n  %s", system, strings.Join(problems, "\n  ")))
		}
		return nil
	}, nil
}

// pause waits, at startup alone, and reports whether to go on.
func (a *App) pause(within time.Duration) bool {
	if a.Wait != nil {
		return a.Wait(within)
	}
	time.Sleep(within)
	return true
}

// backend is the ticketing system. With SERVICENOW_AUTH=per-user it is a connection for
// each person, and users are the ones who must each have a ServiceNow account. Nothing is
// asked of it before check, which is nil when there is nothing to check.
func (a *App) backend(policy *domain.ScopePolicy, users []string) (_ ports.TicketBackend, _ *servicenow.PerUser, check func() error, _ error) {
	switch a.backendKind() {
	case "fake":
		if a.Samples != nil {
			shared, err := a.Samples()
			return shared, nil, nil, err
		}
		shared, err := fake.New(samples.Tickets)
		return shared, nil, nil, err
	case "jira", "zendesk":
		shared, check, err := a.sharedAccount(a.backendKind(), policy)
		return shared, nil, check, err
	case "servicenow":
	default:
		return nil, nil, nil, problem("TICKET_MCP_BACKEND must be 'fake', 'servicenow', 'jira' or 'zendesk'")
	}
	switch a.Getenv("SERVICENOW_AUTH") {
	case "", "shared":
		shared, err := servicenow.New(a.Getenv("SERVICENOW_INSTANCE_URL"), a.Getenv("SERVICENOW_USER"),
			a.Getenv("SERVICENOW_PASSWORD"), servicenow.Options{Clock: a.Clock, Transport: a.Transport})
		if err != nil {
			return nil, nil, nil, cliError(err.Error())
		}
		return shared, nil, nil, nil
	case "per-user":
	default:
		return nil, nil, nil, problem("SERVICENOW_AUTH must be 'shared' or 'per-user'")
	}
	if a.Getenv("SERVICENOW_USER") != "" || a.Getenv("SERVICENOW_PASSWORD") != "" {
		return nil, nil, nil, problem("SERVICENOW_AUTH=per-user calls ServiceNow as each person; unset SERVICENOW_USER " +
			"and SERVICENOW_PASSWORD so no shared account is configured")
	}
	var missing []string
	for _, user := range users {
		if policy.Users[user].ServiceNowUser == "" {
			missing = append(missing, user)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return nil, nil, nil, problem("SERVICENOW_AUTH=per-user, but these users have no servicenow_user in the scope "+
			"file: %s", strings.Join(missing, ", "))
	}
	key, err := servicenow.LoadSigningKey(a.Getenv("SERVICENOW_JWT_KEY_FILE"))
	if err != nil {
		return nil, nil, nil, cliError(err.Error())
	}
	accounts := map[string]string{}
	for name, scope := range policy.Users {
		accounts[name] = scope.ServiceNowUser
	}
	everyone, err := servicenow.NewPerUser(a.Getenv("SERVICENOW_INSTANCE_URL"), a.Getenv("SERVICENOW_CLIENT_ID"),
		a.Getenv("SERVICENOW_CLIENT_SECRET"), key, a.Getenv("SERVICENOW_JWT_KEY_ID"), accounts,
		servicenow.Options{Clock: a.Clock, Transport: a.Transport})
	if err != nil {
		return nil, nil, nil, cliError(err.Error())
	}
	return nil, everyone, nil, nil
}

// --- commands ----------------------------------------------------------------------

// wiring is what every user's service is made of, from the settings alone: nothing has
// been opened or asked for it yet.
type wiring struct {
	config   service.Config
	everyone *servicenow.PerUser // each person's connection, when ServiceNow is called as each
	longest  int                 // the longest message to read
	account  io.Closer           // the connection of an account that everyone shares, if it has one
	check    func() error        // asks the ticketing system about the scope file, if it can be asked
}

// wire reads and checks the settings. users are the ones who will use the service.
func (a *App) wire(policy *domain.ScopePolicy, users []string) (*wiring, error) {
	enabled, err := a.enabledTools()
	if err != nil {
		return nil, err
	}
	readOnly, err := a.readOnly()
	if err != nil {
		return nil, err
	}
	longest, err := a.maxMessage()
	if err != nil {
		return nil, err
	}
	w := &wiring{longest: longest, config: service.Config{Policy: policy, Clock: a.Clock, EnabledTools: enabled, ReadOnly: readOnly}}
	if a.backendKind() == trackerKind {
		// No ticketing system at all: a tracker server has no ticket tools.
		w.config.Tracker, err = a.tracker()
		return w, err
	}
	if w.config.Backend, w.everyone, w.check, err = a.backend(policy, users); err != nil {
		return nil, err
	}
	w.account, _ = w.config.Backend.(io.Closer)
	if w.everyone != nil {
		// Until a user is known there is no account to call as, and so no call.
		w.config.Backend = servicenow.NoIdentity{}
	}
	return w, nil
}

// open opens the state store, and then asks the ticketing system about the scope file.
func (a *App) open(w *wiring) (closeAll func(), err error) {
	state, err := a.openState()
	if err != nil {
		return nil, err
	}
	closeAll = func() {
		if w.account != nil {
			_ = w.account.Close()
		}
		if w.everyone != nil {
			_ = w.everyone.Close()
		}
		_ = state.Close()
	}
	// First what does not depend on the ticketing system: a server that cannot start for want
	// of it still deletes old notes.
	if w.config.Tracker == nil { // a tracker's proposals are kept for longer
		if err := service.Forget(state, a.Clock()); err != nil {
			closeAll()
			return nil, err
		}
	}
	if w.check != nil {
		if err := w.check(); err != nil {
			closeAll()
			return nil, err
		}
	}
	w.config.State = state
	return closeAll, nil
}

func (a *App) serve() error {
	if a.Getenv(tenantsVariable) != "" {
		return problem("TICKET_MCP_TENANTS is for remote mode (serve --http), where each request's token " +
			"is checked against its tenant")
	}
	a, err := a.selected()
	if err != nil {
		return err
	}
	if err := a.settled(); err != nil {
		return err
	}
	if settings, err := a.slackSettings(); err != nil {
		return err
	} else if settings != nil {
		return problem("Slack approvals need remote mode (serve --http), where Slack can reach the server")
	}
	if settings, err := a.pushSettings(); err != nil {
		return err
	} else if settings != nil {
		return problem("push approvals need remote mode (serve --http), with its identity provider")
	}
	if err := a.unportedServer(); err != nil {
		return err
	}
	policy, err := a.policy()
	if err != nil {
		return err
	}
	name := a.Getenv("TICKET_MCP_USER")
	if _, listed := policy.Users[name]; !listed && !(a.AnyUser && name != "") {
		return problem("TICKET_MCP_USER must name a user in the scope file")
	}
	if a.backendKind() == trackerKind && policy.Users[name].Subject == "" {
		return problem("TICKET_MCP_USER must name a user with a subject: it is how the tracker knows which agent this is")
	}
	wired, err := a.wire(policy, []string{name})
	if err != nil {
		return err
	}
	closeAll, err := a.open(wired)
	if err != nil {
		return err
	}
	defer closeAll()
	config := wired.config
	config.User = name
	if wired.everyone != nil {
		config.Backend, config.Account = wired.everyone.For(name), "user:"+name
	}
	// Go ends a program that writes to a standard output nobody reads, at once and without
	// a word: calls under way would be cut off between a write and its audit entry. Ignored,
	// the write fails instead, and Serve lets them finish.
	signal.Ignore(syscall.SIGPIPE)
	server := &mcpserver.Server{
		Service:    service.New(config),
		Log:        slog.New(slog.NewTextHandler(a.Stderr, nil)),
		MaxMessage: wired.longest,
	}
	err = server.Serve(a.Stdin, a.Stdout)
	// The client closing its end, or both, is how a session over stdio finishes.
	if clientLeft(err, runtime.GOOS) || errors.Is(err, fs.ErrClosed) {
		return nil
	}
	return err
}

// clientLeft reports whether a write failed because nobody reads any more. Windows has two
// errors for it, which Go does not count as EPIPE.
func clientLeft(err error, system string) bool {
	const brokenPipe, noData = syscall.Errno(109), syscall.Errno(232)
	return errors.Is(err, syscall.EPIPE) || system == "windows" && (errors.Is(err, brokenPipe) || errors.Is(err, noData))
}

func (a *App) approve(changeID string, yes bool) error {
	a, err := a.selected()
	if err != nil {
		return err
	}
	policy, err := a.policy()
	if err != nil {
		return err
	}
	operator, err := a.operator()
	if err != nil {
		return err
	}
	if err := a.hasState("no change waits in it"); err != nil {
		return err
	}
	state, err := a.openState()
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	pending, err := state.Pending(changeID)
	if err != nil {
		return err
	}
	if pending == nil {
		return problem("no pending change with this id")
	}
	approvers, err := state.Approvals(changeID)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(a.Stdout, service.Describe(*pending, approvers)); err != nil {
		return problem("the change could not be shown, so it was not approved")
	}
	if err := service.ShowTo(state, *pending, operator, "terminal", a.Clock()); err != nil {
		return err
	}
	if !yes {
		fmt.Fprint(a.Stdout, "\nApprove exactly this change? Type 'yes' to approve: ")
		answer, err := bufio.NewReader(a.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if domain.Lower(domain.Strip(answer)) != "yes" {
			fmt.Fprintln(a.Stdout, "Not approved. Nothing was written.")
			return nil
		}
	}
	progress, err := service.RecordApproval(context.Background(), state, changeID, operator, policy.Limits, a.Clock, pending, "terminal")
	var refused service.ApprovalError
	if errors.As(err, &refused) {
		return cliError(refused)
	}
	if err != nil {
		return err
	}
	if progress.Token == "" {
		done := len(progress.Approvers)
		fmt.Fprintf(a.Stdout, "\nYour approval is recorded (%d of %d). %d more operator(s) must approve it with: "+
			"ticket-mcp approve %s\n", done, progress.Needed, progress.Needed-done, changeID)
		fmt.Fprintln(a.Stdout, "The last of them is given the token. Nothing has been written.")
		return nil
	}
	fmt.Fprintf(a.Stdout, "\nApproved. One-time token, valid %d minutes:\n\n  %s\n\n",
		policy.Limits.ApprovalTokenMinutes, progress.Token)
	fmt.Fprintln(a.Stdout, "Give this token to the agent. It works once, for this change only.")
	return nil
}

func (a *App) mode(positional []string) error {
	if len(positional) == 1 && !domain.KnownMode(positional[0]) {
		return problem("argument mode: invalid choice: %s (choose from 'normal', 'read-only', 'paused')",
			domain.Repr(positional[0]))
	}
	a, err := a.selected()
	if err != nil {
		return err
	}
	if len(positional) == 0 {
		return a.show(func(state stateStore) (string, error) { return state.Mode() })
	}
	return a.turn(func(state stateStore, operator string) (string, error) {
		before, err := service.SetMode(state, positional[0], operator, a.Clock)
		return fmt.Sprintf("mode%s: %s -> %s. Takes effect on the next call.", a.ofTenant(), domain.Visible(before), positional[0]), err
	})
}

// show prints one thing the state store holds. It makes no store to look into.
func (a *App) show(read func(stateStore) (string, error)) error {
	if err := a.hasState("nothing is set in it"); err != nil {
		return err
	}
	state, err := a.openState()
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	value, err := read(state)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Stdout, domain.Visible(value))
	return nil
}

// turn lets the operator switch something, and prints what was done. A server that has not
// started yet may be switched, so a store that is missing is made, and that is said.
func (a *App) turn(change func(state stateStore, operator string) (string, error)) error {
	operator, err := a.operator()
	if err != nil {
		return err
	}
	missing := a.hasState("") != nil
	state, err := a.openState()
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	done, err := change(state, operator)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Stdout, done)
	a.noteUnserved()
	if missing {
		path, _ := a.statePath()
		fmt.Fprintf(a.Stderr, "note: there was no state in the file %s before; if a server is running, it uses another one\n",
			domain.Visible(path))
	}
	return nil
}

// ofTenant says in an answer which tenant was changed, if one was named.
func (a *App) ofTenant() string {
	if a.tenant == "" {
		return ""
	}
	return " of tenant " + a.tenant
}

// noteUnserved says when what was changed is of a tenant these settings do not serve.
func (a *App) noteUnserved() {
	if listed := a.Getenv(tenantsVariable); a.tenant != "" && listed != "" {
		if names, err := domain.TenantNames(listed); err == nil && !slices.Contains(names, a.tenant) {
			fmt.Fprintf(a.Stderr, "note: tenant %s is not in %s, so a server with these settings does not serve it\n",
				a.tenant, tenantsVariable)
		}
	}
}

// state creates or updates the PostgreSQL schema, or sets up a tenant in it, as its owner.
func (a *App) state(p parsed) error {
	if len(p.positional) == 0 || (p.positional[0] != "migrate" && p.positional[0] != "add-tenant") {
		return problem("state needs migrate or add-tenant")
	}
	url := a.Getenv("TICKET_MCP_STATE_OWNER_URL")
	if url == "" {
		url = a.Getenv("TICKET_MCP_STATE_URL")
	}
	if url == "" {
		return problem("set TICKET_MCP_STATE_OWNER_URL (or TICKET_MCP_STATE_URL) to migrate")
	}
	if p.positional[0] == "add-tenant" {
		return a.addTenant(url, p)
	}
	if len(p.positional) > 1 {
		return problem("state migrate takes no tenant; it updates the schema for all of them")
	}
	role := p.options["--grant-to"]
	version, err := postgres.Migrate(url, a.stateSchema(), role)
	if err != nil {
		return err
	}
	granted := ""
	if role != "" {
		granted = "; granted to role " + role
	}
	fmt.Fprintf(a.Stdout, "schema %s is at version %d%s\n", a.stateSchema(), version, granted)
	return nil
}

func (a *App) tools(full bool) error {
	manifest := mcpserver.Manifest()
	if a.backendKind() == trackerKind {
		manifest = mcpserver.TrackerManifest()
	}
	if full {
		fmt.Fprintln(a.Stdout, domain.Format{Indent: 2}.Encode(manifest))
		return nil
	}
	sum, _ := manifest.Get("sha256")
	fmt.Fprintln(a.Stdout, sum)
	return nil
}

// formatEntry is one audit line for a terminal.
func formatEntry(e domain.AuditEntry) string {
	when := time.UnixMicro(int64(e.At * 1e6)).UTC().Format("15:04:05")
	return fmt.Sprintf("%3d  %s  %-12s  %-8s  %-16s  %-10s  args %s  %s", e.Seq, when,
		domain.Visible(e.Session), domain.Visible(e.User), domain.Visible(e.Tool), domain.Visible(e.Outcome),
		domain.Visible(domain.Truncate(e.ArgsHash, 10)), domain.Visible(e.Detail))
}
