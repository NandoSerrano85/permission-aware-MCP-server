package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

func trackerApp(settings map[string]string) (*App, *strings.Builder) {
	said := new(strings.Builder)
	lookup := func(name string) (string, bool) { value, set := settings[name]; return value, set }
	return &App{Getenv: func(name string) string { return settings[name] }, LookupEnv: lookup,
		Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: said, Clock: func() float64 { return 1_000_000 }}, said
}

// A tracker server started with a ticket server's defaults would keep proposals among
// ticket changes, read the wrong scope file, or send its secret over an open connection.
func TestATrackerServerDoesNotStartOnATicketServersDefaults(t *testing.T) {
	dir := t.TempDir()
	scopes := filepath.Join(dir, "scopes.toml")
	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(scopes, []byte(`
[users.builder]
subject = "agent-builder"
service = true
tools = ["get_issue"]
assignment_groups = []
may_add_work_notes = false
may_set_states = []

[users.nameless]
tools = ["get_issue"]
assignment_groups = []
may_add_work_notes = false
may_set_states = []

[limits]
calls_per_minute = 60
all_users_calls_per_minute = 600
pending_change_minutes = 10
approval_token_minutes = 5
search_cursor_minutes = 10
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte(domain.Random(32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	complete := map[string]string{
		"TICKET_MCP_BACKEND": "tracker", "TICKET_MCP_USER": "builder", "TICKET_MCP_SCOPES": scopes,
		"TICKET_MCP_STATE": filepath.Join(dir, "state.sqlite"), "TICKET_MCP_TRACKER_URL": "https://tracker.example.com",
		"TICKET_MCP_TRACKER_SECRET_FILE": secretFile,
	}
	with := func(change map[string]string) map[string]string {
		out := map[string]string{}
		for name, value := range complete {
			out[name] = value
		}
		for name, value := range change {
			if out[name] = value; value == "" {
				delete(out, name)
			}
		}
		return out
	}
	for what, c := range map[string]struct {
		change map[string]string
		says   string
	}{
		"no state named":           {map[string]string{"TICKET_MCP_STATE": ""}, "TICKET_MCP_STATE"},
		"no scope file named":      {map[string]string{"TICKET_MCP_SCOPES": ""}, "TICKET_MCP_SCOPES"},
		"no address":               {map[string]string{"TICKET_MCP_TRACKER_URL": ""}, "TICKET_MCP_TRACKER_URL"},
		"an open connection":       {map[string]string{"TICKET_MCP_TRACKER_URL": "http://tracker.example.com"}, "https"},
		"no secret":                {map[string]string{"TICKET_MCP_TRACKER_SECRET_FILE": ""}, "TICKET_MCP_TRACKER_SECRET_FILE"},
		"a secret file not there":  {map[string]string{"TICKET_MCP_TRACKER_SECRET_FILE": filepath.Join(dir, "none")}, "cannot read"},
		"a short secret":           {map[string]string{"TICKET_MCP_TRACKER_SECRET_FILE": "", "TICKET_MCP_TRACKER_SECRET": "short"}, "at least 32"},
		"a secret given twice":     {map[string]string{"TICKET_MCP_TRACKER_SECRET": domain.Random(32)}, "not both"},
		"an agent with no subject": {map[string]string{"TICKET_MCP_USER": "nameless"}, "subject"},
	} {
		for _, command := range []string{"serve", "approvals"} {
			if command == "approvals" && what == "an agent with no subject" {
				continue // approvals serves people, and names no agent
			}
			app, said := trackerApp(with(c.change))
			if code := app.Run([]string{command}); code != exitError || !strings.Contains(said.String(), c.says) {
				t.Errorf("%s, %s: exit %d, said %q", command, what, code, said)
			}
			if strings.Contains(said.String(), "short") {
				t.Errorf("%s, %s: the error holds the secret: %q", command, what, said)
			}
		}
	}
	// With everything named, the server starts: it serves until its input ends.
	app, said := trackerApp(complete)
	if code := app.Run([]string{"serve"}); code != exitOK {
		t.Errorf("a complete tracker server: exit %d, said %q", code, said)
	}
	// And approvals is a tracker server's command only.
	app, said = trackerApp(map[string]string{})
	if code := app.Run([]string{"approvals"}); code != exitError || !strings.Contains(said.String(), "TICKET_MCP_BACKEND=tracker") {
		t.Errorf("approvals on a ticket server: exit %d, said %q", code, said)
	}
}
