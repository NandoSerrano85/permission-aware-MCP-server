package cli

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Synthetic: nobody's credential.
const pushSecretValue = "test-client-secret"

func pushEnv() map[string]string {
	return map[string]string{"TICKET_MCP_CIBA_CLIENT_ID": "ticket-mcp-push", "TICKET_MCP_CIBA_CLIENT_SECRET": pushSecretValue}
}

func TestThePushSettingsAreBothOrNone(t *testing.T) {
	const both = "push approvals need TICKET_MCP_CIBA_CLIENT_ID and TICKET_MCP_CIBA_CLIENT_SECRET"
	const shows = "TICKET_MCP_CIBA_SHOWS_DETAILS must be 1 or 0"
	const id, secret, details = "TICKET_MCP_CIBA_CLIENT_ID", "TICKET_MCP_CIBA_CLIENT_SECRET", "TICKET_MCP_CIBA_SHOWS_DETAILS"
	for _, c := range []struct {
		env   map[string]string
		shown bool
		none  bool
		want  string
	}{
		{env: map[string]string{}, none: true},
		{env: map[string]string{id: " ", secret: "\t", details: "\n"}, none: true},
		{env: pushEnv()},
		{env: map[string]string{id: " ticket-mcp-push ", secret: pushSecretValue + "\n"}},
		{env: with(pushEnv(), details, "0")},
		{env: with(pushEnv(), details, " No ")},
		{env: with(pushEnv(), details, "FALSE")},
		{env: with(pushEnv(), details, "1"), shown: true},
		{env: with(pushEnv(), details, " True "), shown: true},
		{env: with(pushEnv(), details, "yes"), shown: true},
		{env: with(pushEnv(), details, "maybe"), want: shows},
		{env: with(pushEnv(), details, "on"), want: shows},
		{env: map[string]string{id: "x"}, want: both},
		{env: map[string]string{secret: "x"}, want: both},
		{env: map[string]string{details: "0"}, want: both},
		{env: map[string]string{id: "x", secret: " ", details: "maybe"}, want: both},
	} {
		app := &App{Getenv: func(name string) string { return c.env[name] }}
		settings, err := app.pushSettings()
		if c.want != "" {
			var refused cliError
			if settings != nil || !errors.As(err, &refused) || err.Error() != c.want {
				t.Errorf("%v: %v, want %s", c.env, err, c.want)
			}
			continue
		}
		if err != nil || (settings == nil) != c.none {
			t.Errorf("%v: %v, %v", c.env, settings, err)
			continue
		}
		if !c.none && (settings.ClientID != "ticket-mcp-push" || settings.ClientSecret != pushSecretValue ||
			settings.ShowsDetails != c.shown) {
			t.Errorf("%v: read otherwise", c.env)
		}
	}
}

const pushOperator = `
[users.carol]
subject = "00u-carol"
push_approvals = true
may_approve = true
tools = []
assignment_groups = []
may_add_work_notes = false
may_set_states = []
`

func TestPushApprovalsNeedRemoteMode(t *testing.T) {
	stdio := with(pushEnv(), "TICKET_MCP_USER", "alice")
	if got := startRefusal(t, slackScopes+pushOperator, []string{"serve"}, stdio, nil); got !=
		"push approvals need remote mode (serve --http), with its identity provider" {
		t.Error(got)
	}
	if got := startRefusal(t, slackScopes+pushOperator, []string{"serve"},
		with(stdio, "TICKET_MCP_CIBA_CLIENT_SECRET", ""), nil); !strings.HasPrefix(got, "push approvals need TICKET_MCP_CIBA") {
		t.Error(got)
	}
}

// discovers is an identity provider's discovery document, or whatever it answers instead.
type discovers struct {
	status int
	body   string
}

func (d discovers) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.String() != "https://idp.example.test/.well-known/openid-configuration" {
		return nil, errors.New("not asked for")
	}
	return &http.Response{StatusCode: d.status, Body: io.NopCloser(strings.NewReader(d.body))}, nil
}

func TestARemoteServerDoesNotStartWithPushSettingsThatCannotWork(t *testing.T) {
	remote := []string{"serve", "--http"}
	whole := slackScopes + pushOperator
	for _, scopes := range []string{slackScopes, strings.Replace(whole, "push_approvals = true\n", "", 1)} {
		if got := startRefusal(t, scopes, remote, pushEnv(), nil); got !=
			"push approvals are set up but no user in the scope file has push_approvals" {
			t.Error(got)
		}
	}
	if got := startRefusal(t, whole, remote, with(pushEnv(), "TICKET_MCP_APPROVAL_CLIENT_ID", "ticket-mcp-push"), nil); got !=
		"push approvals need a client of their own, not the approval page's" {
		t.Error(got)
	}
	if got := startRefusal(t, whole, remote, with(pushEnv(), "TICKET_MCP_CIBA_CLIENT_ID", ""), nil); !strings.HasPrefix(got,
		"push approvals need TICKET_MCP_CIBA_CLIENT_ID and") {
		t.Error(got)
	}
	// Its provider is asked before it listens, so a server that cannot push does not seem to.
	for want, answer := range map[string]discovers{
		"push approvals: discovery failed: HTTPStatusError":                                 {404, "{}"},
		"push approvals: the discovery document is for another issuer":                      {200, `{"issuer":"https://x.example.test"}`},
		"push approvals: the discovery document has no backchannel_authentication_endpoint": {200, `{"issuer":"https://idp.example.test"}`},
		"push approvals: the backchannel_authentication_endpoint must use https": {200,
			`{"issuer":"https://idp.example.test","backchannel_authentication_endpoint":"http://idp.example.test/bc"}`},
	} {
		if got := startRefusal(t, whole, remote, pushEnv(), answer); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

func TestATrackerServerDoesNotTakePushSettings(t *testing.T) {
	const builder = `
[users.builder]
subject = "agent-builder"
service = true
tools = ["get_issue"]
assignment_groups = []
may_add_work_notes = false
may_set_states = []
`
	settings := with(pushEnv(), "TICKET_MCP_BACKEND", "tracker", "TICKET_MCP_TRACKER_URL", "https://tracker.example.com")
	if got := startRefusal(t, builder, []string{"serve", "--http"}, settings, nil); got != "push approvals are not for "+
		"TICKET_MCP_BACKEND=tracker, whose proposals a person decides in the tracker's own inbox" {
		t.Error(got)
	}
	if got := startRefusal(t, builder, []string{"serve"}, with(settings, "TICKET_MCP_USER", "builder"), nil); got !=
		"push approvals need remote mode (serve --http), with its identity provider" {
		t.Error(got)
	}
}
