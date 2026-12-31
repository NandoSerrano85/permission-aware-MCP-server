package cli

// Several tenants served together, each with its own Slack app and push client: who hears
// what, and what is closed, in what order. Slack, the identity providers and the tokens are
// stand-ins, and every value is synthetic.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/slack"
)

// lines is a log that several goroutines write to.
type lines struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func eventually(t *testing.T, what string, is func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !is(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not in time: %s", what)
		}
	}
}

// outside is the network beyond the server: what was asked of whom, and with what.
type outside struct {
	mu    sync.Mutex
	asked []string
	hold  func(*http.Request) // called before a request is answered
}

func (o *outside) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	if o.hold != nil {
		o.hold(r)
	}
	o.mu.Lock()
	o.asked = append(o.asked, r.URL.Host+r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(body))
	o.mu.Unlock()
	answer := `{"ok":true}`
	if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
		at := "https://" + r.URL.Host
		answer = fmt.Sprintf(`{"issuer":%q,"backchannel_authentication_endpoint":%q,"token_endpoint":%q,`+
			`"backchannel_token_delivery_modes_supported":["poll"]}`, at, at+"/bc", at+"/token")
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(answer)), Request: r}, nil
}

func (o *outside) heard() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.asked)
}

// everythingOn gives each tenant a Slack app and a push client, and an operator to use them.
func everythingOn(t *testing.T, tenants ...string) map[string]string {
	t.Helper()
	env := twoTenants(t, nil)
	onDatabase(t, env, "acme", "globex")
	file := env["TENANT_ACME__TICKET_MCP_SCOPES"]
	scopes, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	carol := strings.Replace(pushOperator, "push_approvals", "slack_user = \"U0CAROL01\"\npush_approvals", 1)
	both := file + ".both"
	if err := os.WriteFile(both, append(scopes, carol...), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range tenants {
		prefix := "TENANT_" + strings.ToUpper(name) + "__"
		for key, value := range map[string]string{"TICKET_MCP_SCOPES": both, "SLACK_BOT_TOKEN": "bot-of-" + name,
			"SLACK_SIGNING_SECRET": "signs-for-" + name, "TICKET_MCP_SLACK_CHANNEL": "C-" + name, "TICKET_MCP_SLACK_TEAM_ID": "T-" + name,
			"TICKET_MCP_CIBA_CLIENT_ID": "push-" + name, "TICKET_MCP_CIBA_CLIENT_SECRET": "pushes-for-" + name,
			"TICKET_MCP_CIBA_SHOWS_DETAILS": "1"} {
			env[prefix+key] = value
		}
	}
	return env
}

// press is a press at a tenant's Slack endpoint by somebody of another workspace: it is
// refused, and Slack is told so after it has been answered.
func press(t *testing.T, tenant string) *http.Request {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"type": "block_actions", "team": map[string]any{"id": "T-other"},
		"user": map[string]any{"id": "U1"}, "actions": []any{map[string]any{"action_id": slack.ApproveAction, "value": "chg_1"}},
		"response_url": "https://hooks.slack.com/actions/" + tenant})
	if err != nil {
		t.Fatal(err)
	}
	body := "payload=" + url.QueryEscape(string(payload))
	mac := hmac.New(sha256.New, []byte("signs-for-"+tenant))
	mac.Write([]byte("v0:1000:" + body)) // tenantApp's clock
	request := httptest.NewRequest("POST", "/t/"+tenant+"/slack/actions", strings.NewReader(body))
	request.Header.Set("X-Slack-Request-Timestamp", "1000")
	request.Header.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
	return request
}

// closed are the parts of a tenant that were closed, in order.
func closed(log *lines, tenant string) (parts []string) {
	for line := range strings.Lines(log.String()) {
		if _, part, is := strings.Cut(line, "msg=closed "); is && strings.Contains(part, "tenant="+tenant+" ") {
			_, part, _ = strings.Cut(strings.TrimSpace(part), "part=")
			parts = append(parts, strings.Trim(part, `"`))
		}
	}
	return parts
}

func debugLog() (*lines, *slog.Logger) {
	log := &lines{}
	return log, slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

var inOrder = []string{"Slack answers", "pushes", "push client", "Slack notices", "Slack client", "ticketing and state"}

// Closing one tenant waits for what Slack is still being told, and no other tenant's does.
func TestTenantsAreClosedWholeInOrderAndAllAtOnce(t *testing.T) {
	env := everythingOn(t, "acme", "globex")
	for held, other := range map[string]string{"acme": "globex", "globex": "acme"} {
		release := make(chan struct{})
		inSlack := &outside{hold: func(r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/"+held) {
				<-release
			}
		}}
		app, _, _ := tenantApp(env)
		app.SlackTransport, app.PushTransport = inSlack, &outside{}
		log, logger := debugLog()
		front, closeAll, err := app.tenants(logger)
		if err != nil {
			t.Fatal(err)
		}
		for _, tenant := range []string{held, other} {
			answer := httptest.NewRecorder()
			if front.ServeHTTP(answer, press(t, tenant)); answer.Code != 200 {
				t.Fatalf("%s: %d %s", tenant, answer.Code, log)
			}
		}
		done := make(chan struct{})
		go func() { closeAll(); close(done) }()
		eventually(t, other+" is closed while "+held+" is not", func() bool { return slices.Equal(closed(log, other), inOrder) })
		if parts := closed(log, held); parts != nil {
			t.Errorf("%s's %v closed with an answer to Slack under way", held, parts)
		}
		close(release)
		<-done
		if parts := closed(log, held); !slices.Equal(parts, inOrder) {
			t.Errorf("%s closed %v", held, parts)
		}
		if heard := inSlack.heard(); len(heard) != 2 {
			t.Errorf("Slack heard %v", heard)
		}
	}
}

// Whatever was opened for the tenants before one is refused is closed, for that one too.
func TestNothingIsLeftOpenWhenATenantIsRefused(t *testing.T) {
	env := everythingOn(t, "acme", "globex")
	app, _, _ := tenantApp(env)
	app.SlackTransport = never{t}
	app.PushTransport = &outside{hold: func(r *http.Request) {
		if r.URL.Host == "globex-idp.example.test" {
			r.URL.Path = "/elsewhere" // and so no discovery document
		}
	}}
	log, logger := debugLog()
	if _, _, err := app.tenants(logger); err == nil || !strings.HasPrefix(err.Error(), "tenant globex: push approvals: ") {
		t.Fatal(err)
	}
	if parts := closed(log, "acme"); !slices.Equal(parts, inOrder) {
		t.Errorf("acme closed %v", parts)
	}
	if parts := closed(log, "globex"); !slices.Equal(parts, inOrder[3:]) {
		t.Errorf("globex closed %v", parts)
	}
}

// Every tenant is set up at the same time: each identity provider answers only once both
// have been asked.
func TestOneTenantsSlowStartIsNotAddedToAnothers(t *testing.T) {
	app, _, _ := tenantApp(everythingOn(t, "acme", "globex"))
	var asked sync.WaitGroup
	asked.Add(2)
	app.PushTransport = &outside{hold: func(*http.Request) {
		asked.Done()
		both := make(chan struct{})
		go func() { asked.Wait(); close(both) }()
		select {
		case <-both:
		case <-time.After(5 * time.Second):
			t.Error("the second tenant waited for the first")
		}
	}}
	_, closeAll, err := app.tenants(slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	closeAll()
}

// A change proposed at one tenant is told to that tenant's Slack app and identity
// provider, with that tenant's credentials, and to no other's.
func TestEachTenantsSlackAndProviderHearOnlyOfItsOwnChanges(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	}))
	defer keys.Close()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := everythingOn(t, "acme", "globex")
	env["TENANT_ACME__TICKET_MCP_JWKS_URL"], env["TENANT_GLOBEX__TICKET_MCP_JWKS_URL"] = keys.URL, keys.URL
	for tenant, other := range map[string]string{"acme": "globex", "globex": "acme"} {
		inSlack, providers := &outside{}, &outside{}
		app, _, _ := tenantApp(env)
		app.SlackTransport, app.PushTransport = inSlack, providers
		log, logger := debugLog()
		front, closeAll, err := app.tenants(logger)
		if err != nil {
			t.Fatal(err)
		}
		claims, _ := json.Marshal(map[string]any{"iss": "https://" + tenant + "-idp.example.test", "aud": env["TENANT_"+strings.ToUpper(tenant)+"__TICKET_MCP_PUBLIC_URL"],
			"sub": "a", "scope": "tickets:read tickets:write", "iat": 990, "exp": 2_000, "client_id": "agent"})
		signed, err := signer.Sign(claims)
		if err != nil {
			t.Fatal(err)
		}
		bearer, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		ask := func(at string) *httptest.ResponseRecorder {
			request := httptest.NewRequest("POST", "/t/"+at+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+
				`{"name":"update_ticket","arguments":{"mode":"dry_run","number":"INC0010001","work_note":"Rebooted the AP."}}}`))
			request.Host = "127.0.0.1:8000"
			for name, value := range map[string]string{"Content-Type": "application/json", "Accept": "application/json", "Authorization": "Bearer " + bearer} {
				request.Header.Set(name, value)
			}
			answer := httptest.NewRecorder()
			front.ServeHTTP(answer, request)
			return answer
		}
		if answer := ask(tenant); answer.Code != 200 || !strings.Contains(answer.Body.String(), "chg_") {
			t.Fatalf("%d %s\n%s", answer.Code, answer.Body, log)
		}
		if answer := ask(other); answer.Code != 401 {
			t.Errorf("%s's token at %s: %d", tenant, other, answer.Code)
		}
		eventually(t, "Slack and the identity provider are told", func() bool {
			return len(inSlack.heard()) > 0 && strings.Contains(strings.Join(providers.heard(), "\n"), "/bc ")
		})
		closeAll()
		for _, heard := range inSlack.heard() {
			if !strings.HasPrefix(heard, "slack.com/api/chat.postMessage Bearer bot-of-"+tenant+" ") || !strings.Contains(heard, `"C-`+tenant+`"`) {
				t.Errorf("Slack heard %s", heard)
			}
		}
		for _, heard := range providers.heard() {
			host, rest, _ := strings.Cut(heard, "/")
			if strings.HasPrefix(rest, ".well-known/") {
				continue // each is asked for its document at the start
			}
			if host != tenant+"-idp.example.test" || !strings.Contains(heard, "push-"+tenant) || strings.Contains(heard, other) {
				t.Errorf("%s was asked %s", host, heard)
			}
		}
		// A refused token can be traced to where it was used.
		refused := ""
		for line := range strings.Lines(log.String()) {
			if strings.Contains(line, "/t/"+other+"/mcp") && strings.Contains(line, "status=401") {
				refused = line
			}
		}
		if !strings.Contains(refused, " tenant="+other+" ") {
			t.Errorf("the refused token was logged as %q", refused)
		}
	}
}

// The whole of it, stopped as a supervisor stops it: a tenant that is left out is not said
// to be served, and the server does not end before Slack has been told what it is owed.
func TestAStoppedServerFirstTellsSlackWhatItIsOwed(t *testing.T) {
	env := everythingOn(t, "acme")
	for name, value := range map[string]string{"TICKET_MCP_BACKEND": "jira", "JIRA_SITE_URL": "https://example.atlassian.net",
		"JIRA_EMAIL": "a@example.test", "JIRA_API_TOKEN": "synthetic"} {
		env["TENANT_GLOBEX__"+name] = value
	}
	release := make(chan struct{})
	inSlack := &outside{hold: func(*http.Request) { <-release }}
	app, _, _ := tenantApp(env)
	said := &lines{}
	app.Stderr, app.Transport, app.SlackTransport, app.PushTransport = said, unwell{}, inSlack, &outside{}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := free.Addr().String()
	_ = free.Close()
	_, port, _ := net.SplitHostPort(at)
	ended := make(chan int, 1)
	go func() { ended <- app.Run([]string{"serve", "--http", "--port", port}) }()
	eventually(t, "it serves", func() bool {
		select {
		case code := <-ended:
			t.Fatalf("it ended with %d: %s", code, said)
		default:
		}
		return strings.Contains(said.String(), "msg=serving")
	})
	if !strings.Contains(said.String(), " tenants=acme\n") {
		t.Errorf("it said %s", said)
	}
	request := press(t, "acme")
	request.RequestURI, request.URL.Scheme, request.URL.Host = "", "http", at
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	// Taken by the server itself, which has said that it serves and so listens for it.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	eventually(t, "it is stopping", func() bool { return strings.Contains(said.String(), "stopping once") })
	select {
	case code := <-ended:
		t.Errorf("it ended with %d before Slack was told", code)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	select {
	case code := <-ended:
		if code != exitOK {
			t.Errorf("%d %s", code, said)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it did not end")
	}
	if heard := inSlack.heard(); len(heard) != 1 {
		t.Errorf("Slack heard %v", heard)
	}
}
