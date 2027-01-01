package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
)

// check runs live-check against a stand-in, and sees to it that it only reads, and prints
// nothing that a ticket, an article or a setting says.
func check(t *testing.T, kind, group, states string, settings map[string]string, network http.RoundTripper) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scopes.toml")
	scopes := fmt.Sprintf("[users.alice]\ntools = [\"get_ticket\", \"search_knowledge\"]\nassignment_groups = [%q]\nmay_set_states = [%s]\n"+
		"servicenow_user = \"alice.n\"\n[users.nobody]\ntools = []\n", group, states)
	if err := os.WriteFile(path, []byte(scopes), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, said bytes.Buffer
	app := &App{
		Getenv: func(name string) string {
			switch name {
			case "TICKET_MCP_SCOPES":
				return path
			case "TICKET_MCP_BACKEND":
				return kind
			}
			return settings[name]
		},
		Stdout: &out, Stderr: &said, Transport: network,
		Clock: func() float64 { return float64(time.Now().UnixMicro()) / 1e6 },
		Wait:  func(time.Duration) bool { return false },
	}
	code := app.Run([]string{"live-check"})
	shown := out.String() + said.String()
	switch system := network.(type) {
	case *standin.System:
		onlyRead(t, system)
	case *standIn:
		if system.wrote != nil {
			t.Fatal("it wrote:", system.wrote)
		}
	default:
		t.Fatalf("does a %T say what was written?", network)
	}
	for _, hidden := range []string{"Printer", "It does not print", "Turn it off", "Wi-Fi", "No internet", "a secret note",
		"example.", "dev00000", "not-a-real", "client-0001", "tok-", "bot@", "svc_user"} {
		if strings.Contains(shown, hidden) {
			t.Fatalf("%q is shown:\n%s", hidden, shown)
		}
	}
	return code, shown
}

func onlyRead(t *testing.T, system *standin.System) {
	t.Helper()
	for _, sent := range system.Sent() {
		if sent.Method != http.MethodGet && sent.Path != "/oauth/tokens" {
			t.Fatal("it wrote:", sent.Method, sent.Path)
		}
	}
}

func holds(t *testing.T, shown string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if !slices.Contains(strings.Split(shown, "\n"), line) {
			t.Fatalf("no line %q in:\n%s", line, shown)
		}
	}
}

var (
	jiraAccount    = map[string]string{"JIRA_SITE_URL": jiraSite, "JIRA_EMAIL": "bot@example.com", "JIRA_API_TOKEN": apiToken}
	zendeskAccount = map[string]string{"ZENDESK_URL": zendeskSite, "ZENDESK_CLIENT_ID": "client-0001", "ZENDESK_CLIENT_SECRET": secret}
)

func TestTheLiveCheckReadsJiraAndSaysWhichStatesATicketCouldTake(t *testing.T) {
	site := &desk{status: "Open", comments: []map[string]any{{"body": "a secret note", "public": false}}}
	system := &standin.System{Handle: site.jira}
	code, shown := check(t, "jira", "ITS", `"Resolved", "In Progress", "Open"`, jiraAccount, system)
	if code != exitOK {
		t.Fatal(code, shown)
	}
	holds(t, shown, "search_tickets: 1 returned", "  group filter: 0 of 1 outside the scope file's groups",
		"  version: filled in 1 of 1", "get_ticket: matches the search result", "read_back: matches the search result",
		"  internal notes returned: yes (no is expected only if it has none)", "  customer-visible comments returned: no",
		"  to 'Open': possible", "  to 'Resolved': this ticket has no transition to 'Resolved' now",
		"  to 'In Progress': several transitions lead to 'In Progress' (Reopen and start, Start); whoever runs this "+
			"server must name one in JIRA_TRANSITIONS", "search_knowledge: 1 returned", "  title: filled in 1 of 1", "live read checks passed")
}

func TestTheLiveCheckReadsZendesk(t *testing.T) {
	site := &desk{status: "open", comments: []map[string]any{{"plain_body": "a secret note", "public": true}}}
	system := &standin.System{Handle: site.zendesk}
	code, shown := check(t, "zendesk", "Support", `"pending"`, zendeskAccount, system)
	if code != exitOK {
		t.Fatal(code, shown)
	}
	holds(t, shown, "  customer-visible comments returned: yes", "  priority: filled in 1 of 1",
		"  whether a ticket could take the scope file's states: NOT CHECKED, Zendesk says so only when", "live read checks passed")
}

func TestTheLiveCheckReadsServiceNowAsTheSharedAccountOrAsOnePerson(t *testing.T) {
	shared := map[string]string{"SERVICENOW_INSTANCE_URL": instanceURL, "SERVICENOW_USER": "svc_user", "SERVICENOW_PASSWORD": password}
	instance := &standIn{}
	code, shown := check(t, "servicenow", "Service Desk", `"New"`, shared, instance)
	if code != exitOK {
		t.Fatal(code, shown)
	}
	holds(t, shown, "  state: filled in 1 of 1", "  priority: filled in 1 of 1",
		"  the scope file's states and priorities: NOT CHECKED. A risk rule with a name the instance does",
		"  internal notes returned: no (no is expected only if it has none)", "live read checks passed")

	each := map[string]string{
		"SERVICENOW_INSTANCE_URL": instanceURL, "SERVICENOW_AUTH": "per-user", "SERVICENOW_CLIENT_ID": "client-0001",
		"SERVICENOW_CLIENT_SECRET": secret, "SERVICENOW_JWT_KEY_ID": "key-1",
		"SERVICENOW_JWT_KEY_FILE": keyFile(t, t.TempDir(), 2048, 0o600),
	}
	code, shown = check(t, "servicenow", "Service Desk", `"New"`, each, &standIn{})
	if code != exitError || !strings.Contains(shown, "TICKET_MCP_USER must name the user in the scope file to read as") {
		t.Fatal(code, shown)
	}
	instance = &standIn{}
	code, shown = check(t, "servicenow", "Service Desk", `"New"`, with(each, "TICKET_MCP_USER", "alice"), instance)
	if seen := instance.seen(); code != exitOK || len(seen) < 2 || seen[0] != "exchange alice.n" || seen[1] != "Bearer tok-alice.n" {
		t.Fatal(code, shown, seen)
	}
}

// Each system's failures, in the words an operator would get, and nothing written.
func TestTheLiveCheckOfServiceNowOrZendeskFails(t *testing.T) {
	shared := map[string]string{"SERVICENOW_INSTANCE_URL": instanceURL, "SERVICENOW_USER": "svc_user", "SERVICENOW_PASSWORD": password}
	for _, c := range []struct {
		instance *standIn
		group    string
		code     int
		says     string
	}{
		{&standIn{status: 401}, "Service Desk", exitError, "the check stopped: ticketing system refused the account's credentials or role"},
		{&standIn{limited: true}, "Service Desk", exitError, "the check stopped: "},
		{&standIn{}, "Network", exitBroken, "group filter: 1 of 1 outside"},
	} {
		code, shown := check(t, "servicenow", c.group, `"New"`, shared, c.instance)
		if code != c.code || !strings.Contains(shown, c.says) || strings.Contains(shown, "passed") {
			t.Error(code, shown)
		}
	}
	for _, c := range []struct {
		path  string
		group string
		code  int
		says  string
	}{
		{"/oauth/tokens", "Support", exitError, "gave no token"},
		{"/api/v2/search", "Support", exitError, "the check stopped: "},
		{"", "Nobody", exitError, "the scope file does not fit Zendesk"},
	} {
		site := &desk{status: "open", comments: []map[string]any{}}
		refused := false
		system := &standin.System{Handle: func(seen standin.Sent) *standin.Answer {
			if seen.Path == c.path {
				refused = true
				return &standin.Answer{Status: 403, Body: `{}`}
			}
			return site.zendesk(seen)
		}}
		code, shown := check(t, "zendesk", c.group, `"pending"`, zendeskAccount, system)
		if code != c.code || !strings.Contains(shown, c.says) || strings.Contains(shown, "passed") || refused != (c.path != "") {
			t.Error(code, shown)
		}
	}
}

func TestTheLiveCheckIsOfOneTenantWithItsOwnSettings(t *testing.T) {
	desk := &desk{status: "Open", comments: []map[string]any{}}
	site := func(seen standin.Sent) *standin.Answer {
		if strings.Contains(seen.Path, "knowledgebase") { // no user may search it, and the site has none
			t.Error("it asked for", seen.Path)
		}
		return desk.jira(seen)
	}
	settings := twoTenants(t, map[string]string{"TICKET_MCP_TENANT": "acme", "TENANT_ACME__TICKET_MCP_BACKEND": "jira"})
	for name, value := range jiraAccount {
		settings["TENANT_ACME__"+name] = value
	}
	if err := os.WriteFile(settings["TENANT_ACME__TICKET_MCP_SCOPES"],
		[]byte("[users.alice]\nassignment_groups = [\"ITS\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		change []string
		code   int
		says   string
	}{
		{nil, exitOK, "search_knowledge: NOT CHECKED, no user of the scope file has it\nlive read checks passed"},
		{[]string{"TICKET_MCP_TENANT", ""}, exitError, "set TICKET_MCP_TENANT to the tenant this is for"},
		{[]string{"JIRA_EMAIL", "bot@example.com"}, exitError, "JIRA_EMAIL"}, // what is wrong, and not that there is no backend
	} {
		app, out, said := tenantApp(with(settings, c.change...))
		app.Transport = &standin.System{Handle: site}
		app.Wait = func(time.Duration) bool { return false }
		code := app.Run([]string{"live-check"})
		if shown := out.String() + said.String(); code != c.code || !strings.Contains(shown, c.says) || strings.Contains(shown, "set TICKET_MCP_BACKEND") {
			t.Error(code, shown)
		}
	}
}

// What it cannot check, or finds otherwise than it should be, is not a pass.
func TestTheLiveCheckFails(t *testing.T) {
	type answer = func(standin.Sent) *standin.Answer
	instead := func(path string, status int, body string) func(answer) answer {
		return func(site answer) answer {
			return func(seen standin.Sent) *standin.Answer {
				if seen.Path == path {
					return &standin.Answer{Status: status, Body: body}
				}
				return site(seen)
			}
		}
	}
	issue := func(key, project string) string {
		return fmt.Sprintf(`{"id":"102","key":%q,"fields":{"summary":"Printer","description":"x","status":{"name":"Open"},`+
			`"priority":{"name":"High"},"project":{"key":%q},"updated":"v1"}}`, key, project)
	}
	for _, c := range []struct {
		name     string
		kind     string
		settings map[string]string
		change   func(answer) answer
		code     int
		says     string
	}{
		{"nothing found", "jira", jiraAccount, instead("/rest/api/2/search/jql", 200, `{"issues":[],"isLast":true}`), exitBroken, "group filter: NOT CHECKED"},
		{"another project's ticket", "jira", jiraAccount, instead("/rest/api/2/search/jql", 200, `{"issues":[`+issue("HR-1", "HR")+`],"isLast":true}`), exitBroken, "group filter: 1 of 1 outside"},
		{"another ticket by that number", "jira", jiraAccount, instead("/rest/api/2/issue/ITS-1", 200, issue("ITS-1", "ITS")), exitBroken, "get_ticket: MISMATCH"},
		{"no such ticket", "jira", jiraAccount, instead("/rest/api/2/issue/ITS-1", 404, `{}`), exitBroken, "get_ticket: MISMATCH"},
		{"transitions not to be read", "jira", jiraAccount, instead("/rest/api/2/issue/101/transitions", 403, `{}`), exitBroken, "  to 'In Progress': FAILED, "},
		{"a search that is refused", "jira", jiraAccount, instead("/rest/api/2/search/jql", 500, `{}`), exitError, "the check stopped: "},
		{"articles that are refused", "jira", jiraAccount, instead("/rest/servicedeskapi/knowledgebase/article", 500, `{}`), exitError, "the check stopped: "},
		{"no article", "jira", jiraAccount, instead("/rest/servicedeskapi/knowledgebase/article", 200, `{"values":[],"isLastPage":true}`), exitBroken, "  its articles: NOT CHECKED, nothing found"},
		{"articles with no title", "jira", jiraAccount, instead("/rest/servicedeskapi/knowledgebase/article", 200, `{"values":[{"excerpt":"Turn it off"}],"isLastPage":true}`), exitBroken, "  title: filled in 0 of 1"},
		{"a project that is not there", "jira", jiraAccount, instead("/rest/api/2/project/ITS", 404, `{}`), exitError, "the scope file does not fit Jira"},
		{"no account", "jira", with(jiraAccount, "JIRA_API_TOKEN", ""), nil, exitError, "JIRA_EMAIL and JIRA_API_TOKEN must both be set"},
		{"a word that cannot be searched for", "jira", with(jiraAccount, "LIVE_CHECK_WORD", "a^b"), nil, exitError, "LIVE_CHECK_WORD: "},
		{"the sample tickets", "fake", nil, nil, exitError, "set TICKET_MCP_BACKEND to"},
		{"no backend named", "", nil, nil, exitError, "set TICKET_MCP_BACKEND to"},
		{"the tracker", "tracker", nil, nil, exitError, "set TICKET_MCP_BACKEND to"},
	} {
		t.Run(c.name, func(t *testing.T) {
			site := (&desk{status: "Open", comments: []map[string]any{}}).jira
			if c.change != nil {
				site = c.change(site)
			}
			system := &standin.System{Handle: site}
			code, shown := check(t, c.kind, "ITS", `"In Progress"`, c.settings, system)
			if code != c.code || !strings.Contains(shown, c.says) || strings.Contains(shown, "passed") {
				t.Fatal(code, shown)
			}
		})
	}
}
