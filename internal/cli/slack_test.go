package cli

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic values: neither is anybody's credential.
const (
	slackBotValue     = "xoxb-test-token"
	slackSigningValue = "slack-signing-secret-for-tests"
)

func slackEnv() map[string]string {
	return map[string]string{
		"SLACK_BOT_TOKEN": slackBotValue, "SLACK_SIGNING_SECRET": slackSigningValue,
		"TICKET_MCP_SLACK_CHANNEL": "C0OPS0001", "TICKET_MCP_SLACK_TEAM_ID": "T0TEAM001",
	}
}

// never is Slack's side in a test where nothing may be sent to it.
type never struct{ t *testing.T }

func (n never) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("a call was made to %s", r.URL.Host)
	return nil, errors.New("no call is made here")
}

func TestSlacksSettingsAreAllFourOrNone(t *testing.T) {
	env := map[string]string{}
	app := &App{Getenv: func(name string) string { return env[name] }}
	if settings, err := app.slackSettings(); settings != nil || err != nil {
		t.Fatalf("with none set: %v, %v", settings, err)
	}
	// What is only spaces is not set.
	env["SLACK_BOT_TOKEN"], env["TICKET_MCP_SLACK_CHANNEL"] = "  ", "\t"
	if settings, err := app.slackSettings(); settings != nil || err != nil {
		t.Fatalf("with spaces alone: %v, %v", settings, err)
	}
	for name, value := range slackEnv() {
		env[name] = "  " + value + "\n"
	}
	settings, err := app.slackSettings()
	if err != nil || settings == nil || settings.BotToken != slackBotValue || settings.SigningSecret != slackSigningValue ||
		settings.Channel != "C0OPS0001" || settings.TeamID != "T0TEAM001" {
		t.Fatalf("with all four: %v", err)
	}
	for _, c := range []struct {
		unset []string
		want  string
	}{
		{[]string{"SLACK_BOT_TOKEN"}, "Slack approvals need SLACK_BOT_TOKEN"},
		{[]string{"SLACK_SIGNING_SECRET"}, "Slack approvals need SLACK_SIGNING_SECRET"},
		{[]string{"TICKET_MCP_SLACK_TEAM_ID", "TICKET_MCP_SLACK_CHANNEL"},
			"Slack approvals need TICKET_MCP_SLACK_CHANNEL, TICKET_MCP_SLACK_TEAM_ID"},
		{[]string{"TICKET_MCP_SLACK_TEAM_ID", "SLACK_SIGNING_SECRET", "SLACK_BOT_TOKEN"},
			"Slack approvals need SLACK_BOT_TOKEN, SLACK_SIGNING_SECRET, TICKET_MCP_SLACK_TEAM_ID"},
	} {
		env = slackEnv()
		for _, name := range c.unset {
			env[name] = " "
		}
		settings, err := app.slackSettings()
		var refused cliError
		if settings != nil || !errors.As(err, &refused) || err.Error() != c.want {
			t.Errorf("without %v: %v, want %s", c.unset, err, c.want)
		}
	}
}

const slackScopes = `
[users.alice]
subject = "00u-alice-7f3a"
tools = ["get_ticket", "update_ticket"]
assignment_groups = ["Service Desk"]
may_add_work_notes = true
may_set_states = []
`

const slackOperator = `
[users.carol]
slack_user = "U0CAROL01"
may_approve = true
tools = []
assignment_groups = []
may_add_work_notes = false
may_set_states = []
`

// slackRefusal is what the server says when it will not start, with no provider to ask.
func slackRefusal(t *testing.T, scopes string, arguments []string, settings map[string]string) string {
	t.Helper()
	return startRefusal(t, scopes, arguments, settings, nil)
}

// startRefusal runs a server that will not start, and returns what it said. provider is
// the identity provider that push approvals ask; nil for one that is not to be asked.
func startRefusal(t *testing.T, scopes string, arguments []string, settings map[string]string, provider http.RoundTripper) string {
	t.Helper()
	folder := t.TempDir()
	path := filepath.Join(folder, "scopes.toml")
	if err := os.WriteFile(path, []byte(scopes), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"TICKET_MCP_SCOPES": path, "TICKET_MCP_STATE": filepath.Join(folder, "state.sqlite"),
		"TICKET_MCP_PUBLIC_URL": "https://mcp.example.test/mcp", "TICKET_MCP_ISSUER": "https://idp.example.test",
		"TICKET_MCP_JWKS_URL": "https://idp.example.test/keys",
	}
	for name, value := range settings {
		env[name] = value
	}
	app, said := trackerApp(env)
	app.Transport, app.SlackTransport, app.PushTransport = never{t}, never{t}, provider
	if provider == nil {
		app.PushTransport = never{t}
	}
	if code := app.Run(arguments); code != exitError {
		t.Fatalf("exit %d: %s", code, said)
	}
	text := said.String()
	if !strings.HasPrefix(text, "error: ") || strings.Count(text, "\n") != 1 {
		t.Fatalf("said %q", text)
	}
	for _, hidden := range []string{slackBotValue, slackSigningValue, pushSecretValue} {
		if strings.Contains(text, hidden) {
			t.Fatalf("a credential is shown: %s", text)
		}
	}
	if _, err := os.Stat(env["TICKET_MCP_STATE"]); err == nil && provider == nil {
		t.Error("the state was opened by a server that did not start")
	}
	return strings.TrimSuffix(strings.TrimPrefix(text, "error: "), "\n")
}

func with(settings map[string]string, more ...string) map[string]string {
	out := map[string]string{}
	for name, value := range settings {
		out[name] = value
	}
	for i := 0; i < len(more); i += 2 {
		out[more[i]] = more[i+1]
	}
	return out
}

// Slack reaches the server over HTTP, so a server on stdio that was given its settings
// would post changes nobody could approve there.
func TestSlackApprovalsNeedRemoteMode(t *testing.T) {
	stdio := with(slackEnv(), "TICKET_MCP_USER", "alice")
	if got := slackRefusal(t, slackScopes+slackOperator, []string{"serve"}, stdio); got !=
		"Slack approvals need remote mode (serve --http), where Slack can reach the server" {
		t.Error(got)
	}
	if got := slackRefusal(t, slackScopes+slackOperator, []string{"serve"}, with(stdio, "SLACK_SIGNING_SECRET", "")); got !=
		"Slack approvals need SLACK_SIGNING_SECRET" {
		t.Error(got)
	}
}

func TestARemoteServerDoesNotStartWithSlackSettingsThatCannotWork(t *testing.T) {
	remote := []string{"serve", "--http"}
	if got := slackRefusal(t, slackScopes+slackOperator, remote, with(slackEnv(), "SLACK_BOT_TOKEN", "")); got !=
		"Slack approvals need SLACK_BOT_TOKEN" {
		t.Error(got)
	}
	// Nobody could press: an operator with no Slack id, and a Slack member who is no operator.
	for _, scopes := range []string{
		slackScopes,
		slackScopes + strings.Replace(slackOperator, "slack_user = \"U0CAROL01\"\n", "", 1),
		slackScopes + strings.Replace(slackOperator, "may_approve = true\n", "", 1),
	} {
		if got := slackRefusal(t, scopes, remote, slackEnv()); got != "Slack approvals are set up but no user in the "+
			"scope file has both slack_user and may_approve, so no press could be accepted" {
			t.Error(got)
		}
	}
}

// A tracker server's proposals are decided by a person in the tracker's own inbox. With
// Slack's settings it would post nothing, and take presses for changes it never holds.
func TestATrackerServerDoesNotTakeSlacksSettings(t *testing.T) {
	const builder = `
[users.builder]
subject = "agent-builder"
service = true
tools = ["get_issue"]
assignment_groups = []
may_add_work_notes = false
may_set_states = []
`
	settings := with(slackEnv(), "TICKET_MCP_BACKEND", "tracker", "TICKET_MCP_TRACKER_URL", "https://tracker.example.com")
	if got := slackRefusal(t, builder, []string{"serve", "--http"}, settings); got != "Slack approvals are not for "+
		"TICKET_MCP_BACKEND=tracker, whose proposals a person decides in the tracker's own inbox" {
		t.Error(got)
	}
	if got := slackRefusal(t, builder, []string{"serve"}, with(settings, "TICKET_MCP_USER", "builder")); got !=
		"Slack approvals need remote mode (serve --http), where Slack can reach the server" {
		t.Error(got)
	}
}
