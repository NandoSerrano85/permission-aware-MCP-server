package cli

// The server started with ServiceNow for a backend, against a stand-in for the network. No
// test here reaches a real instance.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
)

const (
	instanceURL = "https://dev00000.service-now.com"
	password    = "not-a-real-password"
	secret      = "not-a-real-secret"
	incident    = `{"number":"INC0010001","sys_id":"abc123","short_description":"Wi-Fi down","description":"No internet",` +
		`"state":"New","assignment_group":"Service Desk","priority":"3 - Moderate","sys_mod_count":"4"}`
)

// standIn is a ServiceNow that keeps who each request came from.
type standIn struct {
	mu      sync.Mutex
	from    []string // "exchange <user>" or the Authorization of a table request
	limited bool     // answer the tables' requests with a 429
}

func (s *standIn) RoundTrip(request *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	answer := func(status int, body string, header http.Header) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	}
	if request.URL.Host != "dev00000.service-now.com" || request.URL.Scheme != "https" {
		return nil, fmt.Errorf("a request to %s", request.URL.Host)
	}
	if request.URL.Path == "/oauth_token.do" {
		form, err := url.ParseQuery(string(mustRead(request.Body)))
		if err != nil || form.Get("client_secret") != secret {
			return answer(401, `{}`, nil)
		}
		var claims struct{ Sub string }
		payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(form.Get("assertion"), ".")[1])
		if err := json.Unmarshal(payload, &claims); err != nil {
			return answer(400, `{}`, nil)
		}
		s.from = append(s.from, "exchange "+claims.Sub)
		return answer(200, `{"access_token":"tok-`+claims.Sub+`","token_type":"Bearer","expires_in":1800}`, nil)
	}
	s.from = append(s.from, request.Header.Get("Authorization"))
	if s.limited {
		return answer(429, ``, http.Header{"Retry-After": {"120"}})
	}
	return answer(200, `{"result":[`+incident+`]}`, nil)
}

func (s *standIn) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.from...)
}

func mustRead(from io.Reader) []byte {
	data, err := io.ReadAll(from)
	if err != nil {
		panic(err)
	}
	return data
}

// session is the server over stdio, for one user of a scope file in which alice and bob
// each have a ServiceNow account, but for the one a test's settings name as without one.
type session struct {
	t       *testing.T
	stand   *standIn
	send    *io.PipeWriter
	answers *bufio.Reader
	stderr  *bytes.Buffer
	state   string
	ended   chan int
}

func start(t *testing.T, settings map[string]string) *session {
	t.Helper()
	folder := t.TempDir()
	text, err := os.ReadFile("../../config/scopes.toml")
	if err != nil {
		t.Fatal(err)
	}
	scopes := string(text)
	for name, account := range map[string]string{"alice": "alice.smith@example.com", "bob": "bob.jones@example.com"} {
		if settings["without an account"] == name {
			continue
		}
		header := "[users." + name + "]\n"
		if !strings.Contains(scopes, header) {
			t.Fatal("no user " + name)
		}
		scopes = strings.Replace(scopes, header, header+"servicenow_user = \""+account+"\"\n", 1)
	}
	path := filepath.Join(folder, "scopes.toml")
	if err := os.WriteFile(path, []byte(scopes), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"TICKET_MCP_SCOPES": path, "TICKET_MCP_STATE": filepath.Join(folder, "state.sqlite"),
		"TICKET_MCP_BACKEND": "servicenow", "SERVICENOW_INSTANCE_URL": instanceURL,
	}
	for name, value := range settings {
		if name == "without an account" {
			continue
		}
		env[name] = strings.ReplaceAll(value, "{folder}", folder)
	}
	in, send := io.Pipe()
	answers, out := io.Pipe()
	s := &session{
		t: t, stand: &standIn{}, send: send, answers: bufio.NewReader(answers), stderr: &bytes.Buffer{},
		state: env["TICKET_MCP_STATE"], ended: make(chan int, 1),
	}
	app := &App{
		Getenv:    func(name string) string { return env[name] },
		LookupEnv: func(name string) (string, bool) { value, set := env[name]; return value, set },
		Stdin:     in, Stdout: out, Stderr: s.stderr,
		Clock:     func() float64 { return float64(time.Now().UnixMicro()) / 1e6 },
		Transport: s.stand,
	}
	go func() {
		s.ended <- app.Run([]string{"serve"})
		_ = out.Close()
	}()
	t.Cleanup(func() { s.stop() })
	return s
}

// stop closes the client's end, and returns the server's exit code and what it printed.
func (s *session) stop() (int, string) {
	_ = s.send.Close()
	select {
	case code := <-s.ended:
		s.ended <- code
		return code, s.stderr.String()
	case <-time.After(30 * time.Second):
		s.t.Fatal("the server did not stop")
		return 0, ""
	}
}

// call opens the session on its first use, calls a tool and returns its answer's text.
func (s *session) call(id int, tool, arguments string) (isError bool, text string) {
	s.t.Helper()
	lines := ""
	if id == 1 {
		lines = `{"jsonrpc":"2.0","id":"open","method":"initialize","params":{"protocolVersion":"2025-06-18",` +
			`"capabilities":{},"clientInfo":{"name":"test","version":"0"}}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	}
	lines += fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, arguments) + "\n"
	go func() { _, _ = io.WriteString(s.send, lines) }()
	for {
		line, err := s.answers.ReadString('\n')
		if err != nil {
			s.t.Fatalf("no answer: %v; the server said %q", err, s.stderr)
		}
		var message struct {
			ID     any
			Result struct {
				IsError bool
				Content []struct{ Text string }
			}
		}
		if err := json.Unmarshal([]byte(line), &message); err != nil {
			s.t.Fatal(line)
		}
		if number, isNumber := message.ID.(float64); isNumber && int(number) == id {
			if len(message.Result.Content) == 0 {
				s.t.Fatal(line)
			}
			return message.Result.IsError, message.Result.Content[0].Text
		}
	}
}

func keyFile(t *testing.T, folder string, bits int, mode os.FileMode) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(folder, "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func same(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestWithASharedAccountEveryCallIsMadeWithIt(t *testing.T) {
	s := start(t, map[string]string{
		"TICKET_MCP_USER": "alice", "SERVICENOW_USER": "svc_user", "SERVICENOW_PASSWORD": password,
	})
	isError, text := s.call(1, "get_ticket", `{"number":"INC0010001"}`)
	if isError || !strings.Contains(text, "Wi-Fi down") {
		t.Fatal(text)
	}
	same(t, s.stand.seen(), []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("svc_user:"+password))})
	// When ServiceNow says to slow down, everyone who shares the account waits.
	s.stand.limited = true
	isError, text = s.call(2, "get_ticket", `{"number":"INC0010001"}`)
	if !isError || !strings.Contains(text, "try again in 120 seconds") {
		t.Fatal(text)
	}
	code, said := s.stop()
	if code != exitOK {
		t.Fatal(code, said)
	}
	for _, hidden := range []string{"svc_user", "dev00000", password} {
		if strings.Contains(said, hidden) || strings.Contains(text, hidden) {
			t.Fatalf("%q is shown", hidden)
		}
	}
	held(t, s.state, "account:shared", true)
	held(t, s.state, "account:user:alice", false)
}

func held(t *testing.T, path, key string, want bool) {
	t.Helper()
	state, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	if _, got, err := state.HeldUntil(key); err != nil || got != want {
		t.Fatalf("%s held: %v (%v)", key, got, err)
	}
}

func perUser(t *testing.T, user string) *session {
	t.Helper()
	folder := t.TempDir()
	return start(t, map[string]string{
		"TICKET_MCP_USER": user, "SERVICENOW_AUTH": "per-user", "SERVICENOW_CLIENT_ID": "client-0001",
		"SERVICENOW_CLIENT_SECRET": secret, "SERVICENOW_JWT_KEY_ID": "key-1",
		"SERVICENOW_JWT_KEY_FILE": keyFile(t, folder, 2048, 0o600),
	})
}

func TestCalledAsEachPersonAUserIsSignedInAsThemselvesAndHeldAlone(t *testing.T) {
	s := perUser(t, "alice")
	isError, text := s.call(1, "get_ticket", `{"number":"INC0010001"}`)
	if isError || !strings.Contains(text, "Wi-Fi down") {
		t.Fatal(text)
	}
	if isError, text = s.call(2, "search_tickets", `{"text":"wi-fi"}`); isError {
		t.Fatal(text)
	}
	same(t, s.stand.seen(), []string{
		"exchange alice.smith@example.com", "Bearer tok-alice.smith@example.com", "Bearer tok-alice.smith@example.com",
	})
	s.stand.limited = true
	if isError, text = s.call(3, "get_ticket", `{"number":"INC0010001"}`); !isError || !strings.Contains(text, "try again in 120 seconds") {
		t.Fatal(text)
	}
	code, said := s.stop()
	if code != exitOK {
		t.Fatal(code, said)
	}
	for _, hidden := range []string{secret, "tok-alice", "dev00000", "client-0001", "PRIVATE KEY"} {
		if strings.Contains(said, hidden) || strings.Contains(text, hidden) {
			t.Fatalf("%q is shown", hidden)
		}
	}
	// She alone waits: nobody else's calls are made with her account.
	held(t, s.state, "account:user:alice", true)
	held(t, s.state, "account:shared", false)
}

// refusal is what the server says when it will not start, with nothing sent anywhere.
func refusal(t *testing.T, settings map[string]string) string {
	t.Helper()
	s := start(t, settings)
	code, said := s.stop()
	if code != exitError || !strings.HasPrefix(said, "error: ") || strings.Count(said, "\n") != 1 {
		t.Fatalf("exit %d: %q", code, said)
	}
	if len(s.stand.seen()) != 0 {
		t.Fatal("a request was made")
	}
	for _, hidden := range []string{password, secret, "dev00000", "evil.example"} {
		if strings.Contains(said, hidden) {
			t.Fatalf("%q is shown: %s", hidden, said)
		}
	}
	return strings.TrimSuffix(strings.TrimPrefix(said, "error: "), "\n")
}

func TestItDoesNotStartWithServiceNowSettingsThatCannotWork(t *testing.T) {
	account := map[string]string{"TICKET_MCP_USER": "alice", "SERVICENOW_USER": "svc_user", "SERVICENOW_PASSWORD": password}
	each := map[string]string{
		"TICKET_MCP_USER": "alice", "SERVICENOW_AUTH": "per-user", "SERVICENOW_CLIENT_ID": "client-0001",
		"SERVICENOW_CLIENT_SECRET": secret, "SERVICENOW_JWT_KEY_ID": "key-1",
		"SERVICENOW_JWT_KEY_FILE": keyFile(t, t.TempDir(), 2048, 0o600),
	}
	with := func(base map[string]string, changes ...string) map[string]string {
		settings := map[string]string{}
		for name, value := range base {
			settings[name] = value
		}
		for i := 0; i < len(changes); i += 2 {
			settings[changes[i]] = changes[i+1]
		}
		return settings
	}
	address := "SERVICENOW_INSTANCE_URL must be an https ServiceNow address"
	both := "SERVICENOW_USER and SERVICENOW_PASSWORD must both be set"
	client := "SERVICENOW_CLIENT_ID, SERVICENOW_CLIENT_SECRET and SERVICENOW_JWT_KEY_ID must all be set"
	for _, c := range []struct {
		name     string
		settings map[string]string
		says     string
	}{
		{"no address", with(account, "SERVICENOW_INSTANCE_URL", ""), address},
		{"not https", with(account, "SERVICENOW_INSTANCE_URL", "http://dev00000.service-now.com"), address},
		{"another host", with(account, "SERVICENOW_INSTANCE_URL", "https://dev00000.service-now.com.evil.example"), address},
		{"no password", with(account, "SERVICENOW_PASSWORD", ""), both},
		{"no user", with(account, "SERVICENOW_USER", ""), both},
		{"another way to sign in", with(account, "SERVICENOW_AUTH", "oauth"), "SERVICENOW_AUTH must be 'shared' or 'per-user'"},
		{"another backend", with(account, "TICKET_MCP_BACKEND", "snow"), "TICKET_MCP_BACKEND must be 'fake', 'servicenow', 'jira' or 'zendesk'"},
		{"a backend not ported", with(account, "TICKET_MCP_BACKEND", "jira"),
			"the Go server has no Jira or Zendesk backend yet: use the Python server for TICKET_MCP_BACKEND"},
		{"a shared account too", with(each, "SERVICENOW_USER", "svc_user"),
			"SERVICENOW_AUTH=per-user calls ServiceNow as each person; unset SERVICENOW_USER and SERVICENOW_PASSWORD " +
				"so no shared account is configured"},
		{"a shared password too", with(each, "SERVICENOW_PASSWORD", password),
			"SERVICENOW_AUTH=per-user calls ServiceNow as each person; unset SERVICENOW_USER and SERVICENOW_PASSWORD " +
				"so no shared account is configured"},
		{"a user with no account", with(each, "without an account", "alice"),
			"SERVICENOW_AUTH=per-user, but these users have no servicenow_user in the scope file: alice"},
		{"no key file", with(each, "SERVICENOW_JWT_KEY_FILE", ""), "SERVICENOW_JWT_KEY_FILE must name the server's private key file"},
		{"a key file that is not there", with(each, "SERVICENOW_JWT_KEY_FILE", "{folder}/none.pem"), "SERVICENOW_JWT_KEY_FILE cannot be read"},
		{"a key others can read", with(each, "SERVICENOW_JWT_KEY_FILE", keyFile(t, t.TempDir(), 2048, 0o644)),
			"SERVICENOW_JWT_KEY_FILE is readable by other users; run chmod 600 on it"},
		{"a short key", with(each, "SERVICENOW_JWT_KEY_FILE", keyFile(t, t.TempDir(), 1024, 0o600)),
			"SERVICENOW_JWT_KEY_FILE must hold an RSA key of 2048 bits or more"},
		{"per user, no address", with(each, "SERVICENOW_INSTANCE_URL", "https://evil.example"), address},
		{"no client", with(each, "SERVICENOW_CLIENT_ID", ""), client},
		{"no secret", with(each, "SERVICENOW_CLIENT_SECRET", ""), client},
		{"no key id", with(each, "SERVICENOW_JWT_KEY_ID", ""), client},
	} {
		t.Run(c.name, func(t *testing.T) {
			if said := refusal(t, c.settings); said != c.says {
				t.Fatalf("it says %q", said)
			}
		})
	}
}
