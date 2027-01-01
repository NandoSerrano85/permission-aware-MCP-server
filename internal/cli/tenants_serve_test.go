package cli

// Several tenants served together, each with its own Slack app and push client: who hears
// what, and what is closed, in what order. Slack, the identity providers and the tokens are
// stand-ins, and every value is synthetic.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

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
	mu     sync.Mutex
	asked  []string
	closed int
	hold   func(*http.Request) // called before a request is answered
	status func(*http.Request) int
}

// CloseIdleConnections is what a client that is closed calls.
func (o *outside) CloseIdleConnections() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed++
}

func (o *outside) timesClosed() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.closed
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
	if strings.HasSuffix(r.URL.Path, "/bc") {
		answer = `{"auth_req_id":"r1","expires_in":300,"interval":1}`
	}
	status := 200
	if o.status != nil {
		if status = o.status(r); status == 0 {
			return nil, errors.New("not reached")
		}
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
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

// agent signs in alice's agent at any tenant's identity provider. env is changed so that
// the server takes its tokens.
func agent(t *testing.T, env map[string]string) (bearer func(tenant string) string, _ map[string]string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	}))
	t.Cleanup(keys.Close)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	env["TENANT_ACME__TICKET_MCP_JWKS_URL"], env["TENANT_GLOBEX__TICKET_MCP_JWKS_URL"] = keys.URL, keys.URL
	return func(tenant string) string {
		claims, _ := json.Marshal(map[string]any{"iss": "https://" + tenant + "-idp.example.test",
			"aud": env["TENANT_"+strings.ToUpper(tenant)+"__TICKET_MCP_PUBLIC_URL"], "sub": "a", "scope": "tickets:read tickets:write",
			"iat": 990, "exp": 2_000, "client_id": "agent"}) // tenantApp's clock says 1000
		signed, err := signer.Sign(claims)
		if err != nil {
			t.Error(err)
			return ""
		}
		text, _ := signed.CompactSerialize()
		return text
	}, env
}

// propose asks for a change, which then waits for an operator.
func propose(front http.Handler, path, bearer string) *httptest.ResponseRecorder {
	request := httptest.NewRequest("POST", path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+
		`{"name":"update_ticket","arguments":{"mode":"dry_run","number":"INC0010001","work_note":"Rebooted the AP."}}}`))
	request.Host = "127.0.0.1:8000"
	for name, value := range map[string]string{"Content-Type": "application/json", "Accept": "application/json", "Authorization": "Bearer " + bearer} {
		request.Header.Set(name, value)
	}
	answer := httptest.NewRecorder()
	front.ServeHTTP(answer, request)
	return answer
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
		providers := &outside{}
		app.SlackTransport, app.PushTransport = inSlack, providers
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
		if inSlack.timesClosed() != 2 || providers.timesClosed() != 2 {
			t.Errorf("Slack's clients were closed %d times and the push clients %d", inSlack.timesClosed(), providers.timesClosed())
		}
		noneLeft(t, env)
	}
}

// A post to Slack and a question to the identity provider about a change may be under way
// when the server is stopped. Neither is cut off, and nothing is closed under them.
func TestClosingWaitsForWhatIsUnderWayAboutAChange(t *testing.T) {
	bearer, env := agent(t, everythingOn(t, "acme", "globex"))
	for name, path := range map[string]string{"a post to Slack": "/api/chat.postMessage", "a question to the provider": "/token"} {
		t.Run(name, func(t *testing.T) {
			begun, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			hold := func(r *http.Request) {
				if r.URL.Path == path {
					once.Do(func() { close(begun) })
					<-release
				}
			}
			app, _, _ := tenantApp(env)
			app.SlackTransport, app.PushTransport = &outside{hold: hold}, &outside{hold: hold}
			log, logger := debugLog()
			front, closeAll, err := app.tenants(logger)
			if err != nil {
				t.Fatal(err)
			}
			if answer := propose(front, "/t/acme/mcp", bearer("acme")); answer.Code != 200 || !strings.Contains(answer.Body.String(), "chg_") {
				t.Fatalf("%d %s\n%s", answer.Code, answer.Body, log)
			}
			select {
			case <-begun:
			case <-time.After(10 * time.Second):
				t.Fatalf("it was not made\n%s", log)
			}
			done := make(chan struct{})
			go func() { closeAll(); close(done) }()
			select {
			case <-done:
				t.Error("everything was closed under it")
			case <-time.After(300 * time.Millisecond):
			}
			close(release)
			<-done
			noneLeft(t, env)
		})
	}
}

// A tenant may hold 5 connections, as the README says, however many calls wait for the
// database. A server for one tenant may hold 10, as the Python server's.
func TestATenantHoldsNoMoreConnectionsThanItMay(t *testing.T) {
	bearer, env := agent(t, everythingOn(t, "acme"))
	for _, c := range []struct {
		variable, path string
		most           int
	}{{"TICKET_MCP_TENANTS", "/t/acme/mcp", 5}, {"TICKET_MCP_TENANT", "/mcp", 10}} {
		delete(env, "TICKET_MCP_TENANTS")
		env[c.variable], env["TENANT_ACME__TICKET_MCP_PUBLIC_URL"] = "acme", "http://127.0.0.1:8000"+c.path
		app, _, _ := tenantApp(env)
		app.SlackTransport, app.PushTransport = &outside{}, &outside{}
		front, closeAll := http.Handler(nil), func() {}
		if c.variable == "TICKET_MCP_TENANTS" {
			served, closer, err := app.tenants(slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			front, closeAll = served, closer
		} else {
			its := app.forTenant("acme")
			settings, err := its.remoteSettings("")
			if err != nil {
				t.Fatal(err)
			}
			served, closer, err := its.handler(slog.New(slog.DiscardHandler), settings)
			if err != nil {
				t.Fatal(err)
			}
			front, closeAll = served, closer
		}
		conn, err := pgx.Connect(context.Background(), os.Getenv("TICKET_MCP_TEST_POSTGRES_URL"))
		if err != nil {
			t.Fatal(err)
		}
		// Before the schema is dropped, which would wait for the locks if a check here failed.
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		held, err := conn.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		// So that every call that needs the state stays where it is, on a connection of its own.
		if _, err := held.Exec(context.Background(), `DO $$ DECLARE one record; BEGIN
			FOR one IN SELECT tablename FROM pg_tables WHERE schemaname = '`+env["TICKET_MCP_STATE_SCHEMA"]+`' LOOP
				EXECUTE format('LOCK TABLE %I.%I IN ACCESS EXCLUSIVE MODE', '`+env["TICKET_MCP_STATE_SCHEMA"]+`', one.tablename);
			END LOOP; END $$`); err != nil {
			t.Fatal(err)
		}
		var calls sync.WaitGroup
		for range 14 {
			calls.Go(func() { propose(front, c.path, bearer("acme")) })
		}
		eventually(t, fmt.Sprintf("%s: %d connections are used", c.variable, c.most), func() bool { return connections(t, env) >= c.most })
		time.Sleep(300 * time.Millisecond)
		if now := connections(t, env); now != c.most {
			t.Errorf("%s: it holds %d connections, not %d", c.variable, now, c.most)
		}
		if err := held.Rollback(context.Background()); err != nil {
			t.Fatal(err)
		}
		calls.Wait()
		closeAll()
		noneLeft(t, env)
	}
}

// An identity provider that is down when the server starts is asked again, and then costs
// its own tenant and no other. One that is set up wrongly stops the server.
func TestOneTenantsIdentityProviderDoesNotKeepTheOthersDown(t *testing.T) {
	env := everythingOn(t, "acme", "globex")
	for _, c := range []struct {
		name    string
		answers []int // of globex's provider, the last one from then on; 0 is no answer
		waits   []time.Duration
		says    string
		refused string
	}{
		{"unwell", []int{503}, startupWaits, "discovery failed: HTTPStatusError", ""},
		{"too busy", []int{429}, startupWaits, "discovery failed: HTTPStatusError", ""},
		{"not reached", []int{0}, startupWaits, "discovery failed: NetworkError", ""},
		{"well again", []int{503, 0, 200}, startupWaits[:2], "", ""},
		{"no such provider", []int{404}, nil, "", "tenant globex: push approvals: discovery failed: HTTPStatusError"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var (
				mu     sync.Mutex
				asked  int
				waited []time.Duration
			)
			app, _, _ := tenantApp(env)
			app.SlackTransport = never{t}
			app.PushTransport = &outside{status: func(r *http.Request) int {
				if r.URL.Host != "globex-idp.example.test" {
					return 200
				}
				mu.Lock()
				defer mu.Unlock()
				asked++
				return c.answers[min(asked, len(c.answers))-1]
			}}
			app.Wait = func(pause time.Duration) bool {
				mu.Lock()
				defer mu.Unlock()
				waited = append(waited, pause)
				return true
			}
			log, logger := debugLog()
			front, closeAll, err := app.tenants(logger)
			if !slices.Equal(waited, c.waits) || asked != len(c.waits)+1 {
				t.Errorf("asked %d times, after %v", asked, waited)
			}
			if c.refused != "" {
				if err == nil || err.Error() != c.refused {
					t.Errorf("%v", err)
				}
				noneLeft(t, env)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			closeAll()
			noneLeft(t, env)
			served := []string{"acme", "globex"}
			if c.says != "" {
				served = served[:1]
				if !strings.Contains(log.String(), `level=ERROR msg="tenant globex is NOT being served: push approvals: `+c.says+`" tenant=globex`) {
					t.Errorf("it said %s", log)
				}
			}
			if !slices.Equal(front.Names(), served) {
				t.Errorf("%v are served", front.Names())
			}
		})
	}
}

// A mistake that stops the server hides no tenant that would have been left out.
func TestEveryTenantLeftOutIsNamedBeforeARefusal(t *testing.T) {
	env := everythingOn(t, "globex") // which comes first
	for name, value := range map[string]string{"TICKET_MCP_BACKEND": "jira", "JIRA_SITE_URL": "https://example.atlassian.net",
		"JIRA_EMAIL": "a@example.test", "JIRA_API_TOKEN": "synthetic"} {
		env["TENANT_ACME__"+name] = value
	}
	app, _, _ := tenantApp(env)
	app.Transport, app.SlackTransport = unwell{}, never{t}
	app.PushTransport = &outside{status: func(*http.Request) int { return 404 }}
	log, logger := debugLog()
	if _, _, err := app.tenants(logger); err == nil || !strings.HasPrefix(err.Error(), "tenant globex: ") {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "tenant acme is NOT being served") {
		t.Errorf("it said %s", log)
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
	bearer, env := agent(t, everythingOn(t, "acme", "globex"))
	for tenant, other := range map[string]string{"acme": "globex", "globex": "acme"} {
		inSlack, providers := &outside{}, &outside{}
		app, _, _ := tenantApp(env)
		app.SlackTransport, app.PushTransport = inSlack, providers
		log, logger := debugLog()
		front, closeAll, err := app.tenants(logger)
		if err != nil {
			t.Fatal(err)
		}
		ask := func(at string) *httptest.ResponseRecorder { return propose(front, "/t/"+at+"/mcp", bearer(tenant)) }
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
// to be served, and the server does not end before Slack has been told what it is owed. A
// server for one tenant alone does not either.
func TestAStoppedServerFirstTellsSlackWhatItIsOwed(t *testing.T) {
	for _, alone := range []bool{false, true} {
		t.Run(fmt.Sprintf("alone=%v", alone), func(t *testing.T) { stoppedServer(t, alone) })
	}
}

func stoppedServer(t *testing.T, alone bool) {
	env := everythingOn(t, "acme")
	if alone {
		delete(env, "TICKET_MCP_TENANTS")
		env["TICKET_MCP_TENANT"], env["TENANT_ACME__TICKET_MCP_PUBLIC_URL"] = "acme", "http://127.0.0.1:8000/mcp"
	}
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
	if !alone && !strings.Contains(said.String(), " tenants=acme\n") {
		t.Errorf("it said %s", said)
	}
	request := press(t, "acme")
	request.RequestURI, request.URL.Scheme, request.URL.Host = "", "http", at
	if alone {
		request.URL.Path = "/slack/actions"
	}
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
	noneLeft(t, env)
}

// As many agents at once as on SQLite, in tests/test_release_build.py, here on PostgreSQL
// with more connections than one and two tenants: each tenant's log is one unbroken chain.
func TestManySessionsAtOnceLeaveOneUnbrokenChainOnPostgreSQL(t *testing.T) {
	env := twoTenants(t, nil)
	onDatabase(t, env, "acme", "globex")
	bearer, env := agent(t, env)
	file := env["TENANT_ACME__TICKET_MCP_SCOPES"]
	scopes, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	roomy := file + ".roomy"
	if err := os.WriteFile(roomy, regexp.MustCompile(`(?m)^((all_users_)?calls_per_minute) = \d+`).ReplaceAll(scopes, []byte("$1 = 10000")), 0o600); err != nil {
		t.Fatal(err)
	}
	env["TENANT_ACME__TICKET_MCP_SCOPES"], env["TENANT_GLOBEX__TICKET_MCP_SCOPES"] = roomy, roomy
	at, stop := listening(t, env)
	const sessions, calls = 16, 12
	var all sync.WaitGroup
	for n := range sessions {
		tenant := []string{"acme", "globex"}[n%2]
		all.Go(func() {
			token := bearer(tenant)
			for range calls {
				request, _ := http.NewRequest("POST", "http://"+at+"/t/"+tenant+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,`+
					`"method":"tools/call","params":{"name":"update_ticket","arguments":{"mode":"dry_run","number":"INC0010001","work_note":"x"}}}`))
				request.Host = "127.0.0.1:8000"
				request.Header = http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}, "Authorization": {"Bearer " + token}}
				response, err := http.DefaultClient.Do(request)
				if err != nil {
					t.Error(err)
					return
				}
				body, _ := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if !strings.Contains(string(body), "chg_") {
					t.Errorf("%d %s", response.StatusCode, body)
				}
			}
		})
	}
	all.Wait()
	stop()
	for _, tenant := range []string{"acme", "globex"} {
		app, out, said := tenantApp(with(env, "TICKET_MCP_TENANT", tenant))
		if code := app.Run([]string{"audit", "verify"}); code != exitOK || !strings.Contains(out.String(), fmt.Sprintf("%d entries", sessions/2*calls)) {
			t.Errorf("%s: %d %s %s", tenant, code, out, said)
		}
	}
}

// listening is a server on a port of its own, which stop ends as a supervisor would.
func listening(t *testing.T, env map[string]string) (at string, stop func()) {
	t.Helper()
	app, _, _ := tenantApp(env)
	said := &lines{}
	app.Stderr = said
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at = free.Addr().String()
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
	return at, func() {
		t.Helper()
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case code := <-ended:
			if code != exitOK {
				t.Errorf("%d %s", code, said)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("it did not end")
		}
	}
}
