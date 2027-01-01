package cli

// The server started with Jira or Zendesk for a backend, against a stand-in for the
// network. No test here reaches a real site.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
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
			// Asked once, as the Python server asks: what this server does when a site is in
			// passing trouble is in TestAtStartupASiteInPassingTroubleIsAskedAgain.
			app := &App{Getenv: func(name string) string { return c.Env[name] }, Transport: system,
				Wait: func(time.Duration) bool { return false }}
			backend, err := checkedAccount(app, c.Backend, policy)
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

// troubled is a site in trouble for a while: its first answers are trouble, and the rest
// come from the site behind it.
type troubled struct {
	mu      sync.Mutex
	trouble []any // an error, or a *standin.Answer
	only    string
	behind  *standin.System
	asked   []string
}

func (s *troubled) RoundTrip(request *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.asked = append(s.asked, request.Method+" "+request.URL.Path)
	var next any
	if len(s.trouble) > 0 && (s.only == "" || s.only == request.URL.Path) {
		next, s.trouble = s.trouble[0], s.trouble[1:]
	}
	s.mu.Unlock()
	switch next := next.(type) {
	case error:
		return nil, next
	case *standin.Answer:
		return (&standin.System{Handle: func(standin.Sent) *standin.Answer { return next }}).RoundTrip(request)
	}
	return s.behind.RoundTrip(request)
}

func times(n int, trouble any) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = trouble
	}
	return out
}

// A moment's trouble at the site does not stop the server, and lasting trouble stops it
// after a known time with the words it always had. The Python server asks once.
func TestAtStartupASiteInPassingTroubleIsAskedAgain(t *testing.T) {
	const ms = time.Millisecond
	status := func(code int) *standin.Answer { return &standin.Answer{Status: code, Body: "echo " + apiToken} }
	slow := func(seconds string) *standin.Answer {
		return &standin.Answer{Status: 429, Headers: map[string]string{"Retry-After": seconds}}
	}
	told := "dial tcp " + jiraSite + " as bot@example.com:" + apiToken
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New(told)}
	jiraEnv := map[string]string{"JIRA_SITE_URL": jiraSite, "JIRA_EMAIL": "bot@example.com", "JIRA_API_TOKEN": apiToken}
	zendeskEnv := map[string]string{"ZENDESK_URL": zendeskSite, "ZENDESK_CLIENT_ID": "client-0001", "ZENDESK_CLIENT_SECRET": secret}
	const jiraCheck, zendeskCheck = "could not check the scope file against Jira: ", "could not check the scope file against Zendesk: "
	for _, c := range []struct {
		name    string
		kind    string
		trouble []any
		only    string
		pauses  []time.Duration
		asked   int
		says    string
	}{
		{"nothing wrong", "jira", nil, "", nil, 2, ""},
		{"HTTP 503 twice", "jira", times(2, status(503)), "", []time.Duration{500 * ms, 1000 * ms}, 4, ""},
		{"HTTP 502 three times", "jira", times(3, status(502)), "", []time.Duration{500 * ms, 1000 * ms, 2000 * ms}, 5, ""},
		{"HTTP 500 four times", "jira", times(4, status(500)), "", []time.Duration{500 * ms, 1000 * ms, 2000 * ms}, 4,
			jiraCheck + "ticketing system returned HTTP 500"},
		{"no connection, twice", "jira", times(2, refused), "", []time.Duration{500 * ms, 1000 * ms}, 4, ""},
		{"no connection at all", "jira", times(9, refused), "", []time.Duration{500 * ms, 1000 * ms, 2000 * ms}, 4,
			jiraCheck + "ticketing system unreachable (ConnectError)"},
		{"a connection that breaks", "jira", times(1, io.ErrUnexpectedEOF), "", []time.Duration{500 * ms}, 3, ""},
		// Trouble at the second thing asked draws on what the first left.
		{"trouble at each thing asked", "jira", times(9, status(503)), "/rest/api/2/project/ITS/statuses",
			[]time.Duration{500 * ms, 1000 * ms, 2000 * ms}, 5, jiraCheck + "ticketing system returned HTTP 503"},
		// The site says how long to wait.
		{"slow down for 3 s", "jira", times(1, slow("3")), "", []time.Duration{3000 * ms}, 3, ""},
		// With no time named, the wait is the one a caller is told: ten seconds.
		{"slow down, with no time", "jira", times(1, slow("")), "", []time.Duration{10000 * ms}, 3, ""},
		{"slow down for 12 s, always", "jira", times(9, slow("12")), "", []time.Duration{12000 * ms, 12000 * ms}, 3,
			jiraCheck + "ticketing system is rate limiting requests (asked to wait 12 s)"},
		{"slow down for longer than it waits", "jira", times(9, slow("31")), "", nil, 1,
			jiraCheck + "ticketing system is rate limiting requests (asked to wait 31 s)"},
		// A wait too long to reckon with is not waited for, nor is the site asked sooner.
		{"slow down for ever", "jira", times(9, slow("inf")), "", nil, 1,
			jiraCheck + (&ports.RateLimitedError{RetryAfter: math.Inf(1)}).Error()},
		{"slow down for longer than a clock can count", "jira", times(9, slow("1e300")), "", nil, 1,
			jiraCheck + (&ports.RateLimitedError{RetryAfter: 1e300}).Error()},
		{"slow down for exactly as long as it waits", "jira", times(1, slow("30")), "", []time.Duration{30000 * ms}, 3, ""},
		// Trouble that asking again does not mend.
		{"too slow to connect", "jira", times(9, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}), "", nil, 1,
			jiraCheck + "ticketing system unreachable (ConnectTimeout)"},
		{"too slow to answer", "jira", times(9, &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}), "", nil, 1,
			jiraCheck + "ticketing system unreachable (ReadTimeout)"},
		{"the account is refused", "jira", times(9, status(401)), "", nil, 1,
			jiraCheck + "ticketing system refused the account's credentials or role"},
		{"the account may not", "jira", times(9, status(403)), "", nil, 1,
			jiraCheck + "ticketing system refused the account's credentials or role"},
		{"a redirect", "jira", times(9, status(302)), "", nil, 1, jiraCheck + "ticketing system returned HTTP 302"},
		{"HTTP 400", "jira", times(9, status(400)), "", nil, 1, jiraCheck + "ticketing system returned HTTP 400"},
		{"an answer that is not JSON", "jira", times(9, &standin.Answer{Status: 200, Body: "<html>"}), "", nil, 1,
			jiraCheck + "ticketing system returned an unexpected response"},
		// Zendesk, where the first thing asked for is a token.
		{"zendesk: nothing wrong", "zendesk", nil, "", nil, 2, ""},
		{"zendesk: no token at first", "zendesk", times(2, status(503)), "/oauth/tokens", []time.Duration{500 * ms, 1000 * ms}, 4, ""},
		{"zendesk: no token at all", "zendesk", times(9, refused), "/oauth/tokens", []time.Duration{500 * ms, 1000 * ms, 2000 * ms}, 4,
			zendeskCheck + "ticketing system unreachable (ConnectError)"},
		{"zendesk: no groups at first", "zendesk", times(1, status(500)), "/api/v2/groups", []time.Duration{500 * ms}, 3, ""},
		{"zendesk: the client is refused", "zendesk", times(9, status(401)), "/oauth/tokens", nil, 1,
			zendeskCheck + "ticketing system gave no token for the OAuth client (HTTP 401)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			env, group, states, handle := jiraEnv, "ITS", `"Resolved"`, (&desk{status: "Open"}).jira
			if c.kind == "zendesk" {
				env, group, states, handle = zendeskEnv, "Support", `"pending"`, (&desk{status: "open"}).zendesk
			}
			policy, err := domain.ParsePolicy([]byte(fmt.Sprintf("[users.alice]\ntools = [\"search_tickets\", \"update_ticket\"]\n"+
				"assignment_groups = [%q]\nmay_add_work_notes = true\nmay_set_states = [%s]\n", group, states)))
			if err != nil {
				t.Fatal(err)
			}
			site := &troubled{trouble: c.trouble, only: c.only, behind: &standin.System{Handle: handle}}
			var pauses []time.Duration
			started := false
			app := &App{Getenv: func(name string) string { return env[name] }, Transport: site,
				Clock: func() float64 { return 1_000_000 },
				Wait: func(pause time.Duration) bool {
					if started {
						t.Error("it waits to ask again after the check")
					}
					pauses = append(pauses, pause)
					return true
				}}
			backend, err := checkedAccount(app, c.kind, policy)
			started = true
			if fmt.Sprint(pauses) != fmt.Sprint(c.pauses) {
				t.Errorf("it waited %v, not %v", pauses, c.pauses)
			}
			if len(site.asked) != c.asked {
				t.Errorf("it asked %d times: %q", len(site.asked), site.asked)
			}
			var total time.Duration
			for _, pause := range pauses {
				total += pause
			}
			if total > 30*time.Second || len(pauses) > 3 {
				t.Errorf("it waited %v in all, %d times", total, len(pauses))
			}
			if c.says != "" {
				var known cliError
				if err == nil || err.Error() != c.says || !errors.As(err, &known) {
					t.Fatalf("%v", err)
				}
				for _, hidden := range []string{"not-a-real", "example.", "bot@", "client-0001", "echo", "dial tcp"} {
					if strings.Contains(err.Error(), hidden) {
						t.Fatalf("%q is shown", hidden)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Started: from here a call is made once, whatever comes of it. A change above all.
			for _, trouble := range []any{status(503), refused, slow("1")} {
				site.mu.Lock()
				site.trouble, site.only, site.asked = times(9, trouble), "", nil
				site.mu.Unlock()
				if _, err := backend.SearchTickets(context.Background(), "printer", 5, []string{group}, 0); err == nil {
					t.Fatal("a search of a site in trouble found something")
				}
				number, id, note := "ITS-1", "101", "n"
				if c.kind == "zendesk" {
					number, id = "1234", "1234"
				}
				_, err := backend.UpdateTicket(context.Background(), domain.Ticket{SysID: id, Number: number, Version: "v0"}, domain.Change{WorkNote: &note})
				if err == nil {
					t.Fatal("a change was written to a site in trouble")
				}
				if len(site.asked) != 2 {
					t.Fatalf("%T: asked %q", trouble, site.asked)
				}
			}
		})
	}
	// A test can say not to ask again, to see what the Python server would.
	site := &troubled{trouble: times(1, status(503)), behind: &standin.System{Handle: (&desk{status: "Open"}).jira}}
	policy, err := domain.ParsePolicy([]byte("[users.alice]\ntools = [\"search_tickets\"]\nassignment_groups = [\"ITS\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	app := &App{Getenv: func(name string) string { return jiraEnv[name] }, Transport: site, Wait: func(time.Duration) bool { return false }}
	if _, err := checkedAccount(app, "jira", policy); err == nil || len(site.asked) != 1 {
		t.Fatalf("%v, after %q", err, site.asked)
	}
}

// checkedAccount is the connection to Jira or Zendesk once the site has been asked about the
// scope file, as at startup.
func checkedAccount(app *App, kind string, policy *domain.ScopePolicy) (ports.TicketBackend, error) {
	backend, check, err := app.sharedAccount(kind, policy)
	if err == nil {
		err = check()
	}
	if err != nil {
		return nil, err
	}
	return backend, nil
}

// The text of a note does not wait for somebody to preview a change again: a server that
// starts deletes what is long expired.
func TestAServerThatStartsForgetsWhatIsLongExpired(t *testing.T) {
	site := &desk{status: "Open"}
	forgets(t, func(env map[string]string) string {
		s := serve(t, site.jira, "ITS", "", env)
		s.stop()
		return s.stderr.String()
	})
	// Nor does it wait for the ticketing system to be there.
	forgets(t, func(env map[string]string) string {
		app, _, said := tenantApp(with(env, "TICKET_MCP_USER", "alice", "TICKET_MCP_SCOPES", "../../config/scopes.toml"))
		app.Transport = &standin.System{Handle: func(standin.Sent) *standin.Answer { return &standin.Answer{Status: 500, Body: "{}"} }}
		app.Wait = func(time.Duration) bool { return false }
		app.Clock = func() float64 { return float64(time.Now().Unix()) }
		if code := app.Run([]string{"serve"}); code != exitError {
			t.Errorf("it started: %d", code)
		}
		return said.String()
	})
}

func forgets(t *testing.T, start func(env map[string]string) (said string)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.sqlite")
	state, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now, note := float64(time.Now().Unix()), "a note"
	for id, expired := range map[string]float64{"chg_old": now - 3700, "chg_recent": now - 3500} {
		if err := state.AddPending(domain.PendingChange{ChangeID: id, User: "alice", TicketNumber: "INC0010001", TicketSysID: "s",
			TicketVersion: "1", Change: domain.Change{WorkNote: &note}, Fingerprint: strings.Repeat("a", 64),
			CreatedAt: expired - 600, ExpiresAt: expired, Risk: domain.Normal, ApprovalsNeeded: 1}); err != nil {
			t.Fatal(err)
		}
	}
	_ = state.Close()
	said := start(with(jiraAccount, "TICKET_MCP_BACKEND", "jira", "TICKET_MCP_STATE", path))
	if state, err = sqlite.Open(path); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	old, err := state.Pending("chg_old")
	recent, also := state.Pending("chg_recent")
	if err != nil || also != nil || old != nil || recent == nil {
		t.Error(old, recent, err, also, said)
	}
}
