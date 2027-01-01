package remote_test

// One server, several tenants: the cases of tests/test_tenancy.py that are about remote
// mode. The same people, with the same subjects, are users at both tenants, so that only
// the tenant can be what keeps a token out. All data here is synthetic.

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const origin = "http://127.0.0.1:8000"

// tenantsRig serves acme and globex behind one front. Each has a rig of its own.
func tenantsRig(t *testing.T, change func(tenant string, config *remote.Config, base *service.Config, log *slog.Logger)) (acme, globex *rig, front *logged) {
	t.Helper()
	rigs := map[string]*rig{}
	for _, name := range []string{"acme", "globex"} {
		rigs[name] = newRigOf(t, operators, func(config *remote.Config, base *service.Config, log *slog.Logger) {
			config.Tenant, config.PublicURL, config.Issuer = name, urlOf(name), issuerOf(name)
			config.ApprovalClientID = name + "-page"
			if change != nil {
				change(name, config, base, log)
			}
		})
		rigs[name].prefix = "/t/" + name
	}
	front = &logged{}
	tenants := must(remote.NewTenants(slog.New(slog.NewTextHandler(front, nil)), rigs["acme"].handler, rigs["globex"].handler))
	server := httptest.NewServer(tenants)
	t.Cleanup(server.Close)
	t.Cleanup(tenants.Close)
	rigs["acme"].Server, rigs["globex"].Server = server, server
	return rigs["acme"], rigs["globex"], front
}

func urlOf(tenant string) string    { return origin + "/t/" + tenant + "/mcp" }
func issuerOf(tenant string) string { return "https://" + tenant + "-idp.example.test" }

func tokenAt(tenant, subject, scope string, changes claims) string {
	all := claims{"aud": urlOf(tenant), "iss": issuerOf(tenant), "sub": subject, "scope": scope}
	for name, value := range changes {
		all[name] = value
	}
	return signed(with(all))
}

func pageTokenAt(tenant, subject string) string {
	return tokenAt(tenant, subject, "tickets:approve", claims{"client_id": tenant + "-page"})
}

func TestEachTenantNamesItsOwnAuthorizationServer(t *testing.T) {
	acme, globex, _ := tenantsRig(t, nil)
	for name, r := range map[string]*rig{"acme": acme, "globex": globex} {
		where := "/.well-known/oauth-protected-resource/t/" + name + "/mcp"
		var metadata struct {
			Resource string
			Servers  []string `json:"authorization_servers"`
		}
		if err := json.Unmarshal([]byte(r.send("GET", where, "", nil).body), &metadata); err != nil {
			t.Fatal(err)
		}
		equal(t, metadata.Resource, urlOf(name))
		equal(t, strings.TrimRight(strings.Join(metadata.Servers, " "), "/"), issuerOf(name))
		refused := r.send("POST", "/t/"+name+"/mcp", "{}", nil)
		equal(t, refused.status, 401)
		contains(t, refused.header.Get("Www-Authenticate"), `resource_metadata="`+origin+where+`"`)
		contains(t, r.send("GET", "/t/"+name+"/approve/config.json", "", nil).body,
			`"client_id":"`+name+`-page"`, `"resource":"`+urlOf(name)+`"`, `"issuer":"`+issuerOf(name)+`"`)
		equal(t, r.send("GET", "/t/"+name+"/approve", "", nil).status, 200)
		for _, path := range []string{"/t/" + name + "/mcp", where, "/t/" + name + "/approve"} {
			moved := r.send("GET", path+"/", "", nil)
			equal(t, moved.status, 307)
			equal(t, moved.header.Get("Location"), path)
		}
	}
}

func TestNothingAnswersOutsideATenant(t *testing.T) {
	acme, _, front := tenantsRig(t, nil)
	bearer := tokenAt("acme", alice, readWrite, nil)
	for _, path := range []string{"/", "/mcp", "/approve", "/slack/actions", "/t", "/t/", "/t//mcp", "/t/acme", "/t/acme/", "/t/initech/mcp",
		"/t/Acme/mcp", "/t/acmeglobex/mcp", "/t/acme/mcp/x", "/t/acme/t/globex/mcp", "/t/acme/../globex/mcp", "/t/globex/../acme/mcp",
		"//t/acme/mcp", "/x/t/acme/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-protected-resource/t/initech/mcp", "/.well-known/oauth-protected-resource/t/acme/approve",
		"/t/acme/.well-known/oauth-protected-resource/t/globex/mcp"} {
		for _, method := range []string{"GET", "POST"} {
			if got := acme.send(method, path, "{}", map[string]string{"Authorization": "Bearer " + bearer}); got.status != 404 {
				t.Errorf("%s %s: %d %s", method, path, got.status, got.body)
			}
		}
	}
	contains(t, front.String(), "path=/t/initech/mcp status=404")
	// Not even its own server answers for a tenant at the root.
	for _, path := range []string{"/mcp", "/.well-known/oauth-protected-resource/mcp", "/approve"} {
		answer := httptest.NewRecorder()
		acme.handler.ServeHTTP(answer, httptest.NewRequest("GET", path, nil))
		equal(t, answer.Code, 404)
	}
	if strings.Contains(front.String()+acme.logs.String(), bearer) {
		t.Error("the log holds a token")
	}
}

func TestATokenOpensItsOwnTenantOnly(t *testing.T) {
	acme, globex, _ := tenantsRig(t, nil)
	equal(t, len(acme.tools(tokenAt("acme", alice, readWrite, nil))) > 0, true)
	equal(t, len(globex.tools(tokenAt("globex", alice, readWrite, nil))) > 0, true)
	for name, bearer := range map[string]string{
		"acme's own":                           tokenAt("acme", alice, readWrite, nil),
		"the right audience, the wrong issuer": tokenAt("globex", alice, readWrite, claims{"iss": issuerOf("acme")}),
		"the right issuer, the wrong audience": tokenAt("globex", alice, readWrite, claims{"aud": urlOf("acme")}),
		"the server's address alone":           tokenAt("globex", alice, readWrite, claims{"aud": origin + "/mcp"}),
	} {
		if got := globex.post("tools/list", map[string]any{}, bearer, nil); got.status != 401 {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
	// Nor does the page of one take the sign-in of the other.
	for name, bearer := range map[string]string{
		"acme's own":          pageTokenAt("acme", carol),
		"from acme's page":    tokenAt("globex", carol, "tickets:approve", claims{"client_id": "acme-page"}),
		"from acme's issuer":  tokenAt("globex", carol, "tickets:approve", claims{"client_id": "globex-page", "iss": issuerOf("acme")}),
		"for acme's audience": tokenAt("globex", carol, "tickets:approve", claims{"client_id": "globex-page", "aud": urlOf("acme")}),
	} {
		got := globex.send("GET", "/t/globex/approve/api/overview", "", map[string]string{"Authorization": "Bearer " + bearer})
		if got.status != 401 && got.status != 403 {
			t.Errorf("the page, %s: %d %s", name, got.status, got.body)
		}
	}
	equal(t, globex.send("GET", "/t/globex/approve/api/overview", "",
		map[string]string{"Authorization": "Bearer " + pageTokenAt("globex", carol)}).status, 200)
}

func TestOneTenantCannotReadApproveOrCommitAnothersChange(t *testing.T) {
	acme, globex, _ := tenantsRig(t, nil)
	failed, text := acme.call(tokenAt("acme", alice, readWrite, nil), "update_ticket", map[string]any{
		"mode": "dry_run", "number": "INC0010001", "work_note": "Rebooted the AP."})
	if failed {
		t.Fatal(text)
	}
	var preview struct {
		ChangeID string `json:"change_id"`
	}
	if err := json.Unmarshal([]byte(text), &preview); err != nil {
		t.Fatal(err)
	}
	const changes = "/approve/api/changes/"
	ask := func(r *rig, tenant, path, method, body string) reply {
		return r.send(method, r.prefix+path, body, map[string]string{
			"Authorization": "Bearer " + pageTokenAt(tenant, carol), "Content-Type": "application/json"})
	}
	// globex's operator sees no such change, and an empty queue.
	equal(t, ask(globex, "globex", changes+preview.ChangeID, "GET", "").status, 404)
	contains(t, ask(globex, "globex", "/approve/api/overview", "GET", "").body, `"queue":[]`)
	// acme's operator cannot use their sign-in there either.
	equal(t, ask(globex, "acme", changes+preview.ChangeID, "GET", "").status, 401)

	shown := ask(acme, "acme", changes+preview.ChangeID, "GET", "")
	equal(t, shown.status, 200)
	var approval struct{ Fingerprint, Token string }
	if err := json.Unmarshal([]byte(shown.body), &approval); err != nil {
		t.Fatal(err)
	}
	body := `{"fingerprint":"` + approval.Fingerprint + `"}`
	equal(t, ask(globex, "globex", changes+preview.ChangeID, "POST", body).status, 404)
	approved := ask(acme, "acme", changes+preview.ChangeID, "POST", body)
	if err := json.Unmarshal([]byte(approved.body), &approval); err != nil || approval.Token == "" {
		t.Fatal(approved.status, approved.body)
	}
	commit := map[string]any{"mode": "commit", "change_id": preview.ChangeID, "approval_token": approval.Token}
	if failed, text = globex.call(tokenAt("globex", alice, readWrite, nil), "update_ticket", commit); !failed {
		t.Errorf("globex committed acme's change: %s", text)
	}
	if failed, text = acme.call(tokenAt("acme", alice, readWrite, nil), "update_ticket", commit); failed {
		t.Errorf("acme could not commit its own: %s", text)
	}
	globex.silent("committed")
	acme.last("alice", domain.WriteTool, "committed")
}

func TestATenantsPublicURLIsUnderItsOwnPath(t *testing.T) {
	for _, c := range []struct{ tenant, url, problem string }{
		{"acme", "https://mcp.example.test/t/acme/mcp", ""},
		{"acme", "https://mcp.example.test/t/acme/mcp/", ""},
		{"acme", "https://mcp.example.test/mcp", "tenant acme's public URL must end in /t/acme/mcp"},
		{"acme", "https://mcp.example.test/t/globex/mcp", "tenant acme's public URL must end in /t/acme/mcp"},
		{"acme", "https://mcp.example.test/x/t/acme/mcp", "tenant acme's public URL must end in /t/acme/mcp"},
		{"", "https://mcp.example.test/t/acme/mcp", "the public URL must end in /mcp"},
		{"Acme/..", "https://mcp.example.test/t/Acme/../mcp", "a tenant name is up to"},
	} {
		err := remote.Config{Tenant: c.tenant, PublicURL: c.url, Issuer: issuer, JWKSURL: issuer + "/jwks"}.Check()
		if (err == nil) != (c.problem == "") || (err != nil && !strings.Contains(err.Error(), c.problem)) {
			t.Errorf("%q at %s: %v", c.tenant, c.url, err)
		}
	}
}

func TestServersServedTogetherEachNeedATenantOfTheirOwn(t *testing.T) {
	acme, globex, _ := tenantsRig(t, nil)
	alone := newRig(t, "")
	log := slog.New(slog.DiscardHandler)
	if _, err := remote.NewTenants(log, acme.handler, alone.handler); err == nil {
		t.Error("one without a tenant was served")
	}
	if _, err := remote.NewTenants(log, acme.handler, globex.handler, acme.handler); err == nil {
		t.Error("a tenant was served twice")
	}
}

func TestARedirectKeepsTheQuery(t *testing.T) {
	acme, _, _ := tenantsRig(t, nil)
	for _, path := range []string{"/t/acme/mcp", "/.well-known/oauth-protected-resource/t/acme/mcp"} {
		answer := httptest.NewRecorder()
		acme.Server.Config.Handler.ServeHTTP(answer, httptest.NewRequest("GET", path+"/?a=b&c=%2F", nil))
		equal(t, answer.Code, 307)
		equal(t, answer.Header().Get("Location"), path+"?a=b&c=%2F")
	}
}

// A subscription never ends by itself, so one that Close missed would hold up stopping.
func TestStoppingEndsEveryTenantsSubscriptions(t *testing.T) {
	acme, _, _ := tenantsRig(t, nil)
	tenants := acme.Server.Config.Handler.(*remote.Tenants)
	for range 20 { // kept in a map, which is in no order
		equal(t, strings.Join(tenants.Names(), ","), "acme,globex")
	}
	body := `{"jsonrpc":"2.0","id":"s","method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	ended := make(chan string, 2)
	for _, name := range tenants.Names() {
		request := must(http.NewRequest("POST", acme.Server.URL+"/t/"+name+"/mcp", strings.NewReader(body)))
		for header, value := range map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
			"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "subscriptions/listen",
			"Authorization": "Bearer " + tokenAt(name, alice, "tickets:read", nil)} {
			request.Header.Set(header, value)
		}
		response := must(http.DefaultClient.Do(request))
		defer func() { _ = response.Body.Close() }()
		equal(t, response.Header.Get("Content-Type"), "text/event-stream")
		_ = must(response.Body.Read(make([]byte, 1024)))
		go func() { _, _ = io.Copy(io.Discard, response.Body); ended <- name }()
	}
	select {
	case name := <-ended:
		t.Fatalf("%s's was cut", name)
	case <-time.After(200 * time.Millisecond):
	}
	tenants.Close()
	for range 2 {
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatal("a subscription outlived the server")
		}
	}
}

// A press goes to its tenant's endpoint, and is signed with that tenant's secret.
func TestEachTenantHasItsOwnSlack(t *testing.T) {
	acme, globex, _ := tenantsRig(t, func(tenant string, config *remote.Config, _ *service.Config, _ *slog.Logger) {
		settings := slackSettings
		settings.SigningSecret = "synthetic-" + tenant
		config.Slack = &remote.Slack{Settings: settings, Answers: nowhere{}}
	})
	for _, c := range []struct {
		at     *rig
		secret string
		status int
	}{{acme, "synthetic-acme", 200}, {globex, "synthetic-globex", 200}, {acme, "synthetic-globex", 401}, {globex, "synthetic-acme", 401}} {
		pressed := &slackRig{rig: c.at}
		if got := pressed.signedAt(formOf(map[string]any{"type": "shortcut", "team": map[string]any{"id": slackTeam}}), c.secret, time.Now()); got.status != c.status {
			t.Errorf("%s with %s: %d %s", c.at.prefix, c.secret, got.status, got.body)
		}
	}
}

type nowhere struct{}

func (nowhere) Respond(context.Context, string, domain.Object) error { return nil }
