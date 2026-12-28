package cli

// The server started with Jira or Zendesk for a backend, against a stand-in for the
// network. No test here reaches a real site.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const (
	jiraSite    = "https://example.atlassian.net"
	zendeskSite = "https://example.zendesk.com"
	apiToken    = "not-a-real-token"
)

func TestTheScopeFileIsCheckedAgainstTheSiteAsThePythonServerChecksIt(t *testing.T) {
	var starts []struct {
		Name    string            `json:"name"`
		Backend string            `json:"backend"`
		Env     map[string]string `json:"env"`
		Scopes  string            `json:"scopes"`
		Answers []standin.Answer  `json:"answers"`
		Asked   []string          `json:"asked"`
		Error   *string           `json:"error"`
	}
	standin.Load(t, "../..", "site_check", &starts)
	if len(starts) < 35 {
		t.Fatalf("%d cases", len(starts))
	}
	for _, c := range starts {
		t.Run(c.Name, func(t *testing.T) {
			policy, err := domain.ParsePolicy([]byte(c.Scopes))
			if err != nil {
				t.Fatal(err)
			}
			system := &standin.System{Answers: c.Answers}
			app := &App{Getenv: func(name string) string { return c.Env[name] }, Transport: system}
			backend, err := app.sharedAccount(c.Backend, policy)
			asked := []string{}
			for _, request := range system.Sent() {
				asked = append(asked, request.Method+" "+request.To+request.Path)
			}
			standin.Same(t, asked, c.Asked)
			switch {
			case c.Error == nil && err != nil:
				t.Fatalf("%v; the Python server starts", err)
			case c.Error != nil && err == nil:
				t.Fatalf("it starts; the Python server says %q", *c.Error)
			case c.Error != nil && err.Error() != *c.Error:
				t.Fatalf("got  %q\nwant %q", err, *c.Error)
			}
			if err != nil {
				var refused cliError
				if !errors.As(err, &refused) {
					t.Fatalf("%T", err)
				}
				for _, hidden := range []string{"not-a-real", "example.", "bot@", "client-0001", "echo"} {
					if strings.Contains(err.Error(), hidden) {
						t.Fatalf("%q is shown", hidden)
					}
				}
				return
			}
			if closer, closes := backend.(io.Closer); !closes || closer.Close() != nil {
				t.Fatal("it cannot be closed")
			}
		})
	}
}

// desk is a stand-in site with one ticket, which keeps what is written to it.
type desk struct {
	mu       sync.Mutex
	status   string
	version  int
	comments []map[string]any
	wait     string // answer every request with a 429 that asks for this
}

func (d *desk) reply(status int, body string) *standin.Answer {
	return &standin.Answer{Status: status, Body: body}
}

func (d *desk) listed() string {
	text, err := json.Marshal(d.comments)
	if err != nil {
		panic(err)
	}
	return string(text)
}

func (d *desk) jira(seen standin.Sent) *standin.Answer {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.wait != "" {
		return &standin.Answer{Status: 429, Headers: map[string]string{"Retry-After": d.wait}}
	}
	if seen.To != jiraSite || seen.Authorization == nil || *seen.Authorization != "Basic bot@example.com:"+apiToken {
		return d.reply(401, `{}`)
	}
	issue := fmt.Sprintf(`{"id":"101","key":"ITS-1","fields":{"summary":"Printer is offline","description":"It does not print.",`+
		`"status":{"name":%q},"priority":{"name":"High"},"project":{"key":"ITS"},"updated":"v%d"}}`, d.status, d.version)
	switch seen.Method + " " + seen.Path {
	case "GET /rest/api/2/project/ITS":
		return d.reply(200, `{"key":"ITS","projectTypeKey":"service_desk"}`)
	case "GET /rest/api/2/project/ITS/statuses":
		return d.reply(200, `[{"statuses":[{"name":"Open"},{"name":"In Progress"},{"name":"Resolved"}]}]`)
	case "GET /rest/api/2/search/jql":
		return d.reply(200, `{"issues":[`+issue+`],"isLast":true}`)
	case "GET /rest/api/2/issue/ITS-1":
		return d.reply(200, issue)
	case "GET /rest/api/2/issue/101/transitions":
		// Two lead to the same status: JIRA_TRANSITIONS must say which.
		return d.reply(200, `{"transitions":[{"id":"21","name":"Start","to":{"name":"In Progress"}},`+
			`{"id":"31","name":"Reopen and start","to":{"name":"In Progress"}}]}`)
	case "POST /rest/api/2/issue/101/transitions":
		if seen.Body != `{"transition":{"id":"21"}}` {
			return d.reply(400, `{}`)
		}
		d.status, d.version = "In Progress", d.version+1
		return d.reply(204, ``)
	case "POST /rest/servicedeskapi/request/ITS-1/comment":
		var comment map[string]any
		if err := json.Unmarshal([]byte(seen.Body), &comment); err != nil {
			return d.reply(400, `{}`)
		}
		d.comments, d.version = append(d.comments, comment), d.version+1
		return d.reply(201, `{}`)
	case "GET /rest/servicedeskapi/request/ITS-1/comment":
		return d.reply(200, `{"values":`+d.listed()+`,"isLastPage":true}`)
	case "GET /rest/servicedeskapi/knowledgebase/article":
		return d.reply(200, `{"values":[{"title":"Printers","excerpt":"Turn it off and on.","source":{"pageId":"77"}}]}`)
	}
	return d.reply(404, `{}`)
}

func (d *desk) zendesk(seen standin.Sent) *standin.Answer {
	d.mu.Lock()
	defer d.mu.Unlock()
	if seen.To != zendeskSite {
		return d.reply(401, `{}`)
	}
	if seen.Method+" "+seen.Path == "POST /oauth/tokens" {
		if !strings.Contains(seen.Body, `"client_secret":"`+secret+`"`) {
			return d.reply(401, `{}`)
		}
		return d.reply(200, `{"access_token":"tok-1","token_type":"bearer","expires_in":3600}`)
	}
	if d.wait != "" {
		return &standin.Answer{Status: 429, Headers: map[string]string{"Retry-After": d.wait}}
	}
	if seen.Authorization == nil || *seen.Authorization != "Bearer tok-1" {
		return d.reply(401, `{}`)
	}
	ticket := fmt.Sprintf(`{"id":1234,"subject":"Printer is offline","description":"It does not print.","status":%q,`+
		`"group_id":11,"priority":"high","updated_at":"v%d"}`, d.status, d.version)
	switch seen.Method + " " + seen.Path {
	case "GET /api/v2/groups":
		return d.reply(200, `{"groups":[{"id":11,"name":"Support"}],"next_page":null}`)
	case "GET /api/v2/search":
		return d.reply(200, `{"results":[`+ticket+`],"next_page":null}`)
	case "GET /api/v2/tickets/1234":
		return d.reply(200, `{"ticket":`+ticket+`}`)
	case "PUT /api/v2/tickets/1234":
		var sent struct {
			Ticket struct {
				SafeUpdate bool           `json:"safe_update"`
				Stamp      string         `json:"updated_stamp"`
				Comment    map[string]any `json:"comment"`
				Status     string         `json:"status"`
			} `json:"ticket"`
		}
		if err := json.Unmarshal([]byte(seen.Body), &sent); err != nil || !sent.Ticket.SafeUpdate {
			return d.reply(400, `{}`)
		}
		if sent.Ticket.Stamp != fmt.Sprintf("v%d", d.version) {
			return d.reply(409, `{}`)
		}
		d.comments, d.status, d.version = append(d.comments, sent.Ticket.Comment), sent.Ticket.Status, d.version+1
		return d.reply(200, `{}`)
	case "GET /api/v2/tickets/1234/comments":
		return d.reply(200, `{"comments":`+d.listed()+`}`)
	case "GET /api/v2/help_center/articles/search":
		return d.reply(200, `{"results":[{"id":77,"title":"Printers","body":"<p>Turn it off and on.</p><script>x()</script>"}]}`)
	}
	return d.reply(404, `{}`)
}

// served is the server over stdio for alice, with a site behind it.
type served struct {
	*session
	system *standin.System
	env    map[string]string
}

func serve(t *testing.T, handle func(standin.Sent) *standin.Answer, group, states string, settings map[string]string) *served {
	t.Helper()
	folder := t.TempDir()
	scopes := fmt.Sprintf("[users.alice]\ntools = [\"search_tickets\", \"get_ticket\", \"search_knowledge\", \"update_ticket\"]\n"+
		"assignment_groups = [%q]\nmay_add_work_notes = true\nmay_set_states = [%s]\n", group, states)
	path := filepath.Join(folder, "scopes.toml")
	if err := os.WriteFile(path, []byte(scopes), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"TICKET_MCP_SCOPES": path, "TICKET_MCP_STATE": filepath.Join(folder, "state.sqlite"), "TICKET_MCP_USER": "alice",
		"LOGNAME": "olive",
	}
	for name, value := range settings {
		env[name] = value
	}
	in, send := io.Pipe()
	answers, out := io.Pipe()
	s := &served{
		session: &session{
			t: t, send: send, answers: bufio.NewReader(answers), stderr: &bytes.Buffer{},
			state: env["TICKET_MCP_STATE"], ended: make(chan int, 1),
		},
		system: &standin.System{Handle: handle}, env: env,
	}
	go func() {
		s.ended <- s.app(in, out, s.stderr).Run([]string{"serve"})
		_ = out.Close()
	}()
	t.Cleanup(func() { s.stop() })
	return s
}

func (s *served) app(in io.Reader, out, said io.Writer) *App {
	return &App{
		Getenv:    func(name string) string { return s.env[name] },
		LookupEnv: func(name string) (string, bool) { value, set := s.env[name]; return value, set },
		Stdin:     in, Stdout: out, Stderr: said,
		Clock:     func() float64 { return float64(time.Now().UnixMicro()) / 1e6 },
		Transport: s.system,
	}
}

var (
	changeID = regexp.MustCompile(`"change_id": ?"([^"]+)"`)
	oneTime  = regexp.MustCompile(`minutes:\n\n  (\S+)\n`)
)

// writes takes one change from its preview, through an operator's approval, to the ticket.
// It returns everything the model was told.
func (s *served) writes(number, state string) string {
	s.t.Helper()
	isError, found := s.call(1, "get_ticket", fmt.Sprintf(`{"number":%q}`, number))
	if isError || !strings.Contains(found, "Printer is offline") {
		s.t.Fatal(found)
	}
	isError, listed := s.call(2, "search_tickets", `{"text":"Printer"}`)
	if isError || !strings.Contains(listed, "Printer is offline") {
		s.t.Fatal(listed)
	}
	isError, article := s.call(3, "search_knowledge", `{"text":"printers"}`)
	if isError || !strings.Contains(article, "Turn it off and on.") || strings.Contains(article, "x()") {
		s.t.Fatal(article)
	}
	isError, preview := s.call(4, "update_ticket", fmt.Sprintf(
		`{"mode":"dry_run","number":%q,"work_note":"Rebooted <b>it</b>.","state":%q}`, number, state))
	id := changeID.FindStringSubmatch(preview)
	if isError || id == nil {
		s.t.Fatal(preview)
	}
	written := len(s.system.Sent())
	var shown, said bytes.Buffer
	if code := s.app(strings.NewReader(""), &shown, &said).Run([]string{"approve", "--yes", id[1]}); code != exitOK {
		s.t.Fatal(code, said.String())
	}
	token := oneTime.FindStringSubmatch(shown.String())
	if token == nil {
		s.t.Fatal(shown.String())
	}
	if len(s.system.Sent()) != written {
		s.t.Fatal("approving asked the site something")
	}
	isError, done := s.call(5, "update_ticket", fmt.Sprintf(`{"mode":"commit","change_id":%q,"approval_token":%q}`, id[1], token[1]))
	if isError || !regexp.MustCompile(`"confirmed": ?true`).MatchString(done) {
		s.t.Fatal(done)
	}
	return found + listed + article + preview + done
}

// nothingShown fails if the model, the log or the state file was told an address or a
// credential.
func (s *served) nothingShown(answers string, hidden ...string) {
	s.t.Helper()
	code, said := s.stop()
	if code != exitOK {
		s.t.Fatal(code, said)
	}
	kept := ""
	for _, path := range []string{s.state, s.state + "-wal", s.state + "-journal"} {
		if data, err := os.ReadFile(path); err == nil {
			kept += string(data)
		}
	}
	for where, shown := range map[string]string{"an answer": answers, "the log": said, "the state file": kept} {
		for _, secret := range append(hidden, apiToken, "example.", "tok-1", "Basic ", "Bearer ") {
			if strings.Contains(shown, secret) {
				s.t.Fatalf("%q is in %s", secret, where)
			}
		}
	}
}

func TestWithJiraAChangeIsPreviewedApprovedWrittenAndReadBack(t *testing.T) {
	site := &desk{status: "Open"}
	s := serve(t, site.jira, "ITS", `"In Progress"`, map[string]string{
		"TICKET_MCP_BACKEND": "jira", "JIRA_SITE_URL": jiraSite, "JIRA_EMAIL": "bot@example.com", "JIRA_API_TOKEN": apiToken,
		"JIRA_TRANSITIONS": "in progress = start",
	})
	answers := s.writes("its-1", "In Progress")
	if site.status != "In Progress" || len(site.comments) != 1 {
		t.Fatalf("%+v", site)
	}
	note, _ := site.comments[0]["body"].(string)
	if site.comments[0]["public"] != false || !strings.HasPrefix(note, "{noformat}\nRebooted <b>it</b>.") ||
		!strings.HasSuffix(note, "\n{noformat}") || !strings.Contains(note, "approved by olive") {
		t.Fatalf("%+v", site.comments[0])
	}
	// Every request went to the site, as the account. The stand-in refuses any other.
	for _, request := range s.system.Sent() {
		if request.To != jiraSite {
			t.Fatalf("a request to %s", request.To)
		}
	}
	// When Jira says to slow down, everyone who shares the account waits.
	site.mu.Lock()
	site.wait = "120"
	site.mu.Unlock()
	isError, text := s.call(6, "get_ticket", `{"number":"ITS-1"}`)
	if !isError || !strings.Contains(text, "try again in 120 seconds") {
		t.Fatal(text)
	}
	made := len(s.system.Sent())
	if isError, text = s.call(7, "search_tickets", `{"text":"printer"}`); !isError || len(s.system.Sent()) != made {
		t.Fatal(text)
	}
	s.nothingShown(answers+text, "bot@example.com")
	held(t, s.state, "account:shared", true)
}

func TestWithZendeskAChangeIsPreviewedApprovedWrittenAndReadBack(t *testing.T) {
	site := &desk{status: "open"}
	s := serve(t, site.zendesk, "Support", `"pending"`, map[string]string{
		"TICKET_MCP_BACKEND": "zendesk", "ZENDESK_URL": zendeskSite, "ZENDESK_CLIENT_ID": "client-0001", "ZENDESK_CLIENT_SECRET": secret,
	})
	answers := s.writes("#1234", "pending")
	if site.status != "pending" || len(site.comments) != 1 {
		t.Fatalf("%+v", site)
	}
	note, _ := site.comments[0]["html_body"].(string)
	if site.comments[0]["public"] != false || !strings.HasPrefix(note, "<pre>Rebooted &lt;b&gt;it&lt;/b&gt;.") ||
		!strings.HasSuffix(note, "</pre>") || !strings.Contains(note, "approved by olive") {
		t.Fatalf("%+v", site.comments[0])
	}
	asked := 0
	for _, request := range s.system.Sent() {
		if request.To != zendeskSite {
			t.Fatalf("a request to %s", request.To)
		}
		if request.Path == "/oauth/tokens" {
			asked++
		} else if strings.Contains(request.Body, secret) {
			t.Fatal("the secret is sent with a call")
		}
	}
	if asked != 1 {
		t.Fatalf("%d requests for a token", asked)
	}
	site.mu.Lock()
	site.wait = "45"
	site.mu.Unlock()
	isError, text := s.call(6, "get_ticket", `{"number":"1234"}`)
	if !isError || !strings.Contains(text, "try again in 45 seconds") {
		t.Fatal(text)
	}
	s.nothingShown(answers+text, secret, "client-0001")
	held(t, s.state, "account:shared", true)
}

func TestItDoesNotStartWhenTheSiteCannotBeAskedOrLacksWhatTheScopeFileNames(t *testing.T) {
	jira := map[string]string{
		"TICKET_MCP_BACKEND": "jira", "JIRA_SITE_URL": jiraSite, "JIRA_EMAIL": "bot@example.com", "JIRA_API_TOKEN": apiToken,
	}
	for _, c := range []struct {
		name          string
		handle        func(standin.Sent) *standin.Answer
		group, states string
		says          string
	}{
		{"a status the project lacks", (&desk{status: "Open"}).jira, "ITS", `"Done"`,
			"error: the scope file does not fit Jira:\n  users.alice.may_set_states: ['Done'] (use in progress, open, resolved)\n"},
		{"a project that is not there", (&desk{status: "Open"}).jira, "OPS", ``,
			"error: the scope file does not fit Jira:\n  users.alice.assignment_groups: 'OPS' is not a project, or the account cannot see it\n"},
		{"a site that refuses the account", func(standin.Sent) *standin.Answer { return &standin.Answer{Status: 401, Body: "echo " + apiToken} }, "ITS", ``,
			"error: could not check the scope file against Jira: ticketing system refused the account's credentials or role\n"},
		{"a redirect", func(standin.Sent) *standin.Answer {
			return &standin.Answer{Status: 302, Headers: map[string]string{"Location": "https://evil.example.test/"}}
		}, "ITS", ``, "error: could not check the scope file against Jira: ticketing system returned HTTP 302\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := serve(t, c.handle, c.group, c.states, jira)
			code, said := s.stop()
			if code != exitError || said != c.says {
				t.Fatalf("exit %d: %q", code, said)
			}
			for _, request := range s.system.Sent() {
				if request.To != jiraSite || request.Method != http.MethodGet {
					t.Fatalf("%s %s", request.Method, request.To)
				}
			}
			if _, err := os.Stat(s.state); err == nil {
				// The state file may be made before the site is asked; nothing is in it of the site.
				data, _ := os.ReadFile(s.state)
				if bytes.Contains(data, []byte("example.")) || bytes.Contains(data, []byte(apiToken)) {
					t.Fatal("the state file holds the site")
				}
			}
		})
	}
}
