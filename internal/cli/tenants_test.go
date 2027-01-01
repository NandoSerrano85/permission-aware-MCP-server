package cli

import (
	"context"
	"crypto/rand"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/postgres"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/checkpoints"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// tenantApp is a command line whose process has these variables and no others.
func tenantApp(env map[string]string) (*App, *strings.Builder, *strings.Builder) {
	out, said := &strings.Builder{}, &strings.Builder{}
	return &App{
		Getenv:    func(name string) string { return env[name] },
		LookupEnv: func(name string) (string, bool) { value, set := env[name]; return value, set },
		Environ: func() (all []string) {
			for name, value := range env {
				all = append(all, name+"="+value)
			}
			return all
		},
		Stdin: strings.NewReader(""), Stdout: out, Stderr: said, Clock: func() float64 { return 1_000 },
	}, out, said
}

// twoTenants is what it takes to serve acme and globex over HTTP.
func twoTenants(t *testing.T, changes map[string]string) map[string]string {
	t.Helper()
	scopes, err := os.ReadFile("../../config/scopes.toml")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "scopes.toml")
	text := strings.Replace(string(scopes), "[users.alice]\n", "[users.alice]\nsubject = \"a\"\n", 1)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"TICKET_MCP_TENANTS": "globex,acme",
		// A port nothing listens on: reaching the database would be the failure.
		"TICKET_MCP_STATE_URL": "postgresql://x@127.0.0.1:1/y?connect_timeout=1"}
	for _, name := range []string{"acme", "globex"} {
		prefix, idp := "TENANT_"+strings.ToUpper(name)+"__", "https://"+name+"-idp.example.test"
		env[prefix+"TICKET_MCP_SCOPES"], env[prefix+"TICKET_MCP_BACKEND"] = file, "fake"
		env[prefix+"TICKET_MCP_PUBLIC_URL"] = "http://127.0.0.1:8000/t/" + name + "/mcp"
		env[prefix+"TICKET_MCP_ISSUER"], env[prefix+"TICKET_MCP_JWKS_URL"] = idp, idp+"/jwks"
	}
	for name, value := range changes {
		env[name] = value
	}
	return env
}

func TestATenantSetupThatWouldNotHoldIsRefused(t *testing.T) {
	serve := []string{"serve", "--http"}
	for _, c := range []struct {
		change  map[string]string
		command []string
		says    string
	}{
		{map[string]string{"TICKET_MCP_TENANT": "acme"}, serve, "TICKET_MCP_TENANT picks one tenant; unset it to serve"},
		{map[string]string{"TICKET_MCP_STATE_URL": ""}, serve, "error: tenants need PostgreSQL state"},
		{nil, []string{"serve"}, "serve --http"},
		{map[string]string{"TICKET_MCP_TENANTS": "acme,ACME"}, serve, "TICKET_MCP_TENANTS: a tenant name is"},
		{map[string]string{"TICKET_MCP_TENANTS": " "}, serve, "names no tenant"},
		{map[string]string{"SERVICENOW_USER": "shared"}, serve, "set SERVICENOW_USER for each tenant"},
		{map[string]string{"TENANT_ACME__TICKET_MCP_SCOPES": ""}, serve, "tenant 'acme' needs TENANT_ACME__TICKET_MCP_SCOPES"},
		{map[string]string{"TENANT_GLOBEX__TICKET_MCP_PUBLIC_URL": "http://127.0.0.1:8000/mcp"}, serve,
			"tenant globex: tenant globex's public URL must end in /t/globex/mcp"},
		{map[string]string{"TENANT_GLOBEX__TICKET_MCP_CEDAR_POLICIES": "p.cedar"}, serve, "tenant globex: TICKET_MCP_CEDAR_POLICIES is set"},
		{map[string]string{"TENANT_ACME__TICKET_MCP_BACKEND": "tracker"}, serve, "tenant 'acme' cannot have TICKET_MCP_BACKEND=tracker"},
		{map[string]string{"TICKET_MCP_USER": "alice"}, serve, "TICKET_MCP_USER is not used in remote mode"},
		// Of the last tenant and of every kind, and all found before anything is opened.
		{map[string]string{"TENANT_ACME__TICKET_MCP_TOOLS": "serch_tickets"}, serve, "error: tenant acme: TICKET_MCP_TOOLS"},
		{map[string]string{"TENANT_ACME__TICKET_MCP_READ_ONLY": "maybe"}, serve, "error: tenant acme: TICKET_MCP_READ_ONLY"},
		{map[string]string{"TENANT_ACME__TICKET_MCP_BACKEND": "remedy"}, serve, "error: tenant acme: TICKET_MCP_BACKEND must be"},
		{map[string]string{"TENANT_ACME__TICKET_MCP_BACKEND": "servicenow"}, serve, "error: tenant acme: "},
		{map[string]string{"TENANT_ACME__TICKET_MCP_BACKEND": "jira"}, serve, "error: tenant acme: "},
		{map[string]string{"TENANT_ACME__TICKET_MCP_BACKEND": "zendesk"}, serve, "error: tenant acme: "},
		{map[string]string{"TICKET_MCP_MAX_MESSAGE_BYTES": "few"}, serve, "error: TICKET_MCP_MAX_MESSAGE_BYTES"},
		{map[string]string{"TICKET_MCP_TENANT": "acme", "TICKET_MCP_STATE_URL": ""}, []string{"mode"}, "tenants need PostgreSQL state"},
		{map[string]string{"TICKET_MCP_TENANT": "Bad Name"}, []string{"mode"}, "TICKET_MCP_TENANT: a tenant name is"},
		{map[string]string{"TICKET_MCP_TENANT": "Bad Name"}, []string{"audit", "verify"}, "TICKET_MCP_TENANT: a tenant name is"},
		{map[string]string{"TICKET_MCP_TENANT": "Bad Name"}, []string{"approve", "chg_1"}, "TICKET_MCP_TENANT: a tenant name is"},
		{map[string]string{"TICKET_MCP_TENANT": "Bad Name"}, []string{"auto-approve"}, "TICKET_MCP_TENANT: a tenant name is"},
		{map[string]string{"TICKET_MCP_TENANT": "Bad Name"}, []string{"reviews"}, "TICKET_MCP_TENANT: a tenant name is"},
		{map[string]string{"TICKET_MCP_TENANT": "initech"}, []string{"reviews"}, "tenant 'initech' needs TENANT_INITECH__"},
		{map[string]string{"TICKET_MCP_TENANT": "Bad Name"}, []string{"approvals"}, "TICKET_MCP_TENANT: a tenant name is"},
		{map[string]string{"TICKET_MCP_TENANT": "initech"}, []string{"approve", "chg_1"}, "tenant 'initech' needs TENANT_INITECH__"},
		{map[string]string{"TICKET_MCP_TENANT": "acme", "TICKET_MCP_TENANTS": "", "TICKET_MCP_SCOPES": "x"}, []string{"serve"},
			"set TICKET_MCP_SCOPES for each tenant"},
		{map[string]string{"TICKET_MCP_TENANT": "acme", "TICKET_MCP_TENANTS": "", "TICKET_MCP_SCOPES": "x"}, serve,
			"set TICKET_MCP_SCOPES for each tenant"},
		{map[string]string{"TICKET_MCP_TENANT": "acme", "TICKET_MCP_BACKEND": "tracker"}, []string{"approvals"},
			"set TICKET_MCP_BACKEND for each tenant"},
		{nil, []string{"mode", "paused"}, "TICKET_MCP_TENANTS is set, so set TICKET_MCP_TENANT to the tenant this is for: globex,acme"},
		{nil, []string{"audit", "verify"}, "set TICKET_MCP_TENANT to the tenant this is for"},
		{nil, []string{"auto-approve", "on"}, "set TICKET_MCP_TENANT to the tenant this is for"},
		{nil, []string{"reviews"}, "set TICKET_MCP_TENANT to the tenant this is for"},
		{nil, []string{"approve", "chg_1"}, "set TICKET_MCP_TENANT to the tenant this is for"},
		{nil, []string{"approvals"}, "set TICKET_MCP_TENANT to the tenant this is for"},
		{nil, []string{"state", "add-tenant"}, "use: ticket-mcp state add-tenant NAME"},
		{nil, []string{"state", "add-tenant", "acme", "--grant-to", "r"}, "use: ticket-mcp state add-tenant NAME"},
		{nil, []string{"state", "add-tenant", "No_Good"}, "a tenant name is up to"},
		{nil, []string{"state", "migrate", "acme"}, "state migrate takes no tenant"},
	} {
		env := twoTenants(t, c.change)
		app, _, said := tenantApp(env)
		app.Transport = never{t}
		if code := app.Run(c.command); code != exitError || !strings.Contains(said.String(), c.says) ||
			strings.Contains(said.String(), "PostgreSQL: ") {
			t.Errorf("%v %v: %d %s", c.change, c.command, code, said)
		}
	}
}

// A command for one tenant reads that tenant's settings, and nothing it has not got is
// taken from the process's own.
func TestATenantsSettingsAreReadFromNowhereElse(t *testing.T) {
	env := twoTenants(t, map[string]string{"TENANT_ACME__SERVICENOW_USER": "of acme", "LOGNAME": "operator",
		"TICKET_MCP_STATE_SCHEMA": "ours"})
	app, _, _ := tenantApp(env)
	acme, globex := app.forTenant("acme"), app.forTenant("globex")
	if acme.settled() != nil || globex.settled() != nil {
		t.Fatal(acme.settled(), globex.settled())
	}
	for _, c := range []struct {
		of         *App
		name, want string
	}{{acme, "SERVICENOW_USER", "of acme"}, {globex, "SERVICENOW_USER", ""}, {acme, "TICKET_MCP_BACKEND", "fake"},
		{globex, "LOGNAME", "operator"}, {globex, "TICKET_MCP_STATE_SCHEMA", "ours"}} {
		if got := c.of.Getenv(c.name); got != c.want {
			t.Errorf("%s of %s is %q", c.name, c.of.tenant, got)
		}
		if got, _ := c.of.LookupEnv(c.name); got != c.want {
			t.Errorf("%s of %s is looked up as %q", c.name, c.of.tenant, got)
		}
	}
	// Refused settings are not settings: none of the process's stand in for them.
	env["SERVICENOW_USER"] = "shared"
	if refused := app.forTenant("globex"); refused.settled() == nil || refused.Getenv("SERVICENOW_USER") != "" {
		t.Errorf("%v, %q", refused.settled(), refused.Getenv("SERVICENOW_USER"))
	} else if value, set := refused.LookupEnv("SERVICENOW_USER"); set {
		t.Errorf("it is looked up as %q", value)
	}
}

// Read for the whole server, each for the reason given. Any other setting must be one that
// each tenant has of its own, or a tenant would be served with a setting nobody gave it.
var serverWide = map[string]string{
	"TICKET_MCP_TENANT": "picks the tenant", "TICKET_MCP_TENANTS": "names the tenants",
	"TICKET_MCP_USER": "of serve over stdio, for one user", "TICKET_MCP_STATE": "a file, and never a tenant's",
	"TICKET_MCP_STATE_URL": "one database, which keeps them apart", "TICKET_MCP_STATE_OWNER_URL": "the same",
	"TICKET_MCP_STATE_SCHEMA": "the same", "TICKET_MCP_TRACING": "one process, one tracer",
	"OTEL_SERVICE_NAME": "of the tracer", "OTEL_SDK_DISABLED": "the same",
	"OTEL_EXPORTER_OTLP_ENDPOINT": "the same", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "the same",
	"OTEL_EXPORTER_OTLP_HEADERS": "the same", "OTEL_EXPORTER_OTLP_TRACES_HEADERS": "the same",
	"OTEL_EXPORTER_OTLP_CERTIFICATE": "the same", "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE": "the same",
	"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": "the same", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE": "the same",
	"OTEL_EXPORTER_OTLP_CLIENT_KEY": "the same", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY": "the same",
	"OTEL_EXPORTER_OTLP_TIMEOUT": "the same", "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT": "the same",
	"OTEL_EXPORTER_OTLP_COMPRESSION": "the same", "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION": "the same",
	"OTEL_EXPORTER_OTLP_PROTOCOL": "the same", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL": "the same",
	"OTEL_BSP_SCHEDULE_DELAY": "the same", "OTEL_BSP_EXPORT_TIMEOUT": "the same",
	"OTEL_BSP_MAX_QUEUE_SIZE": "the same", "OTEL_BSP_MAX_EXPORT_BATCH_SIZE": "the same",
	"OTEL_TRACES_SAMPLER": "the same", "OTEL_TRACES_SAMPLER_ARG": "the same",
	"OTEL_ATTRIBUTE_COUNT_LIMIT": "the same", "OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT": "the same",
	"OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT": "the same", "OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT": "the same",
	"OTEL_SPAN_EVENT_COUNT_LIMIT": "the same", "OTEL_SPAN_LINK_COUNT_LIMIT": "the same",
	"OTEL_EVENT_ATTRIBUTE_COUNT_LIMIT": "the same", "OTEL_LINK_ATTRIBUTE_COUNT_LIMIT": "the same",
	imageVariable:                  "of the container image",
	"TICKET_MCP_MAX_MESSAGE_BYTES": "a limit of the process", "TICKET_MCP_TRACKER_URL": "a tracker server has no tenants",
	checkpoints.KeySetting:      "a file of whoever signs, not a tenant's",
	"TICKET_MCP_TRACKER_SECRET": "the same", "TICKET_MCP_TRACKER_SECRET_FILE": "the same",
}

func TestEverySettingIsATenantsOwnOrTheWholeServersForAReason(t *testing.T) {
	setting := regexp.MustCompile(`"((?:TICKET_MCP|SLACK|OTEL|SERVICENOW|JIRA|ZENDESK)_[A-Z0-9_]+)"`)
	var files []string
	err := filepath.WalkDir("..", func(path string, _ fs.DirEntry, err error) error {
		if strings.HasSuffix(path, ".go") && !strings.Contains(path, "testserver") && !strings.HasSuffix(path, "domain/tenants.go") {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range setting.FindAllStringSubmatch(string(text), -1) {
			read[found[1]] = true
		}
	}
	if len(read) < 40 {
		t.Fatalf("only %d settings were found", len(read))
	}
	for name := range read {
		if own, whole := slices.Contains(domain.PerTenant, name), serverWide[name] != ""; own == whole {
			t.Errorf("%s: a tenant's own %v, the whole server's %v", name, own, whole)
		}
	}
	for name := range serverWide {
		if !read[name] {
			t.Errorf("%s is not read", name)
		}
	}
}

// onDatabase gives env a schema with these tenants and a role that row-level security
// holds back.
func onDatabase(t *testing.T, env map[string]string, tenants ...string) {
	t.Helper()
	url := os.Getenv("TICKET_MCP_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("TICKET_MCP_TEST_POSTGRES_URL is not set")
	}
	name := strings.ToLower(rand.Text()) // another run may be using the same database
	schema, role := "c_"+name, "cr_"+name
	owner := func(statement string) {
		conn, err := pgx.Connect(context.Background(), url)
		if err == nil {
			_, err = conn.Exec(context.Background(), statement)
			_ = conn.Close(context.Background())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	owner("CREATE ROLE " + role + " NOLOGIN")
	t.Cleanup(func() {
		owner("DROP SCHEMA IF EXISTS " + schema + " CASCADE; DROP OWNED BY " + role + "; DROP ROLE " + role)
	})
	if _, err := postgres.Migrate(url, schema, role); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range tenants {
		if _, err := postgres.AddTenant(url, tenant, schema); err != nil {
			t.Fatal(err)
		}
	}
	separator := "?"
	if strings.Contains(url, "?") {
		separator = "&"
	}
	// Named after the schema, so that the server's own connections can be counted.
	env["TICKET_MCP_STATE_URL"] = url + separator + "options=-c%20role%3D" + role + "&application_name=" + schema
	env["TICKET_MCP_STATE_SCHEMA"] = schema
}

// connections is how many the server of env holds.
func connections(t *testing.T, env map[string]string) (count int) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), os.Getenv("TICKET_MCP_TEST_POSTGRES_URL"))
	if err == nil {
		defer func() { _ = conn.Close(context.Background()) }()
		err = conn.QueryRow(context.Background(), "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1",
			env["TICKET_MCP_STATE_SCHEMA"]).Scan(&count)
	}
	if err != nil {
		t.Fatal(err)
	}
	return count
}

func noneLeft(t *testing.T, env map[string]string) {
	t.Helper()
	eventually(t, "every connection is closed", func() bool { return connections(t, env) == 0 })
}

type unwell struct{}

func (unwell) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 401, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

func TestOneTenantsTicketingSystemDoesNotKeepTheOthersDown(t *testing.T) {
	inJira := map[string]string{"TICKET_MCP_BACKEND": "jira", "JIRA_SITE_URL": "https://example.atlassian.net",
		"JIRA_EMAIL": "a@example.test", "JIRA_API_TOKEN": "synthetic"}
	base := twoTenants(t, nil)
	onDatabase(t, base, "acme", "globex")
	// A scope file that names no state, for Zendesk to have nothing to say to it.
	stateless := base["TENANT_GLOBEX__TICKET_MCP_SCOPES"] + ".stateless"
	scopes, err := os.ReadFile(base["TENANT_GLOBEX__TICKET_MCP_SCOPES"])
	if err != nil {
		t.Fatal(err)
	}
	scopes = regexp.MustCompile(`(?m)^may_set_states = .*$`).ReplaceAll(scopes, nil)
	if err := os.WriteFile(stateless, scopes, 0o600); err != nil {
		t.Fatal(err)
	}
	give := func(settings map[string]string, tenants ...string) *App {
		env := maps.Clone(base)
		for _, tenant := range tenants {
			for name, value := range settings {
				env["TENANT_"+tenant+"__"+name] = value
			}
		}
		app, _, _ := tenantApp(env)
		app.Transport = unwell{}
		return app
	}
	for _, c := range []struct {
		says     string
		settings map[string]string
	}{
		{"could not check the scope file against Zendesk: ", map[string]string{"TICKET_MCP_BACKEND": "zendesk",
			"ZENDESK_URL": "https://example.zendesk.com", "ZENDESK_OAUTH_TOKEN": "synthetic", "TICKET_MCP_SCOPES": stateless}},
		{`the scope file does not fit Jira:\n`, inJira},
	} {
		said := &lines{}
		front, closeAll, err := give(c.settings, "GLOBEX").tenants(slog.New(slog.NewTextHandler(said, nil)))
		if err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]int{"/t/acme/mcp": 401, "/t/globex/mcp": 404,
			"/.well-known/oauth-protected-resource/t/acme/mcp": 200, "/.well-known/oauth-protected-resource/t/globex/mcp": 404} {
			answer := httptest.NewRecorder()
			front.ServeHTTP(answer, httptest.NewRequest("GET", path, nil))
			if answer.Code != want {
				t.Errorf("%s: %d", path, answer.Code)
			}
		}
		closeAll()
		noneLeft(t, base) // of the tenant that was left out either
		if first, _, _ := strings.Cut(said.String(), "\n"); !strings.Contains(first, `level=ERROR msg="tenant globex is NOT being served: `+c.says) ||
			!strings.Contains(first, ` tenant=globex until="the server is started again"`) {
			t.Errorf("it said %q, not %q", first, c.says)
		}
		if names := front.Names(); !slices.Equal(names, []string{"acme"}) {
			t.Errorf("%v are served", names)
		}
	}
	app, said := give(inJira, "ACME", "GLOBEX"), &strings.Builder{}
	app.Stderr = said
	if code := app.Run([]string{"serve", "--http"}); code != exitError || !strings.Contains(said.String(), "error: no tenant could be served") {
		t.Errorf("with none to serve: %d %s", code, said)
	}
}

// A tenant cannot be a tracker, so nothing may mark its state store as a tracker's: the
// server would refuse the store from then on, and with it every tenant.
func TestACommandForATenantSetUpAsATrackerLeavesItsStoreAsItWas(t *testing.T) {
	env := twoTenants(t, map[string]string{"TENANT_ACME__TICKET_MCP_BACKEND": "tracker", "TICKET_MCP_TENANT": "acme", "LOGNAME": "operator"})
	onDatabase(t, env, "acme", "globex")
	for _, command := range [][]string{{"mode"}, {"audit", "verify"}, {"audit", "show"}} {
		app, _, said := tenantApp(env)
		if code := app.Run(command); code != exitOK {
			t.Errorf("%v: %d %s", command, code, said)
		}
	}
	// Whatever else is wrong with its settings.
	for _, change := range []map[string]string{{}, {"TENANT_ACME__TICKET_MCP_SCOPES": ""}, {"TICKET_MCP_BACKEND": "tracker"}, {"TENANT_ACME__FOO": "x"}} {
		changed := maps.Clone(env)
		for name, value := range change {
			if changed[name] = value; value == "" {
				delete(changed, name)
			}
		}
		for _, command := range [][]string{{"auto-approve", "on"}, {"auto-approve"}, {"reviews"}} {
			app, out, said := tenantApp(changed)
			if code := app.Run(command); code != exitError || out.String() != "" ||
				said.String() != "error: "+command[0]+" is for a ticket server, and TENANT_ACME__TICKET_MCP_BACKEND is tracker\n" {
				t.Errorf("%v with %v: %d %s%s", command, change, code, out, said)
			}
		}
	}
	env["TENANT_ACME__TICKET_MCP_BACKEND"], env["TICKET_MCP_TENANT"] = "fake", ""
	app, _, _ := tenantApp(env)
	_, closeAll, err := app.tenants(slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	closeAll()
}

// A mode is set where it was asked for, and an operator who names a tenant that a server
// with these settings does not serve is told so.
func TestSettingAModeSaysWhereAndWhetherItIsServed(t *testing.T) {
	env := twoTenants(t, map[string]string{"LOGNAME": "operator"})
	onDatabase(t, env, "acme", "globex")
	for _, c := range []struct{ listed, note string }{
		{"globex,acme", ""}, {"", ""},
		{"globex", "note: tenant acme is not in TICKET_MCP_TENANTS, so a server with these settings does not serve it\n"},
	} {
		env["TICKET_MCP_TENANTS"], env["TICKET_MCP_TENANT"] = c.listed, "acme"
		for _, set := range []struct {
			command []string
			begins  string
		}{
			{[]string{"mode", "paused"}, "mode of tenant acme: "}, {[]string{"mode", "normal"}, "mode of tenant acme: "},
			{[]string{"auto-approve", "on"}, "automatic approval of low-risk changes of tenant acme: off -> on. "},
			{[]string{"auto-approve", "off"}, "automatic approval of low-risk changes of tenant acme: on -> off. "},
		} {
			app, out, said := tenantApp(env)
			if code := app.Run(set.command); code != exitOK || !strings.HasPrefix(out.String(), set.begins) || said.String() != c.note {
				t.Errorf("%q: %d %q %q", c.listed, code, out, said)
			}
		}
	}
}

func TestCommandsActOnTheSelectedTenantOnly(t *testing.T) {
	env := twoTenants(t, map[string]string{"TICKET_MCP_TENANTS": "", "LOGNAME": "operator"})
	onDatabase(t, env, "acme", "globex")
	for _, c := range []struct {
		tenant  string
		command []string
		code    int
		says    string
	}{
		{"acme", []string{"mode", "paused"}, exitOK, "mode of tenant acme: normal -> paused. Takes effect on the next call."},
		{"acme", []string{"audit", "verify"}, exitOK, "1 entries"},
		{"globex", []string{"mode"}, exitOK, "normal\n"},
		{"globex", []string{"auto-approve", "on"}, exitOK, "of tenant globex: off -> on"},
		{"acme", []string{"auto-approve"}, exitOK, "off\n"},
		{"globex", []string{"auto-approve"}, exitOK, "on\n"},
		{"globex", []string{"reviews"}, exitOK, "No approvals by people in this time.\n"},
		{"globex", []string{"audit", "verify"}, exitOK, "1 entries"},
		{"", []string{"mode"}, exitOK, "normal\n"},
		{"default", []string{"mode"}, exitOK, "normal\n"},
		{"initech", []string{"mode"}, exitError, "tenant 'initech' is not set up in this database"},
		{"acme", []string{"mode"}, exitOK, "paused\n"},
	} {
		env["TICKET_MCP_TENANT"] = c.tenant
		app, out, said := tenantApp(env)
		if code := app.Run(c.command); code != c.code || !strings.Contains(out.String()+said.String(), c.says) {
			t.Errorf("%s %v: %d %s%s", c.tenant, c.command, code, out, said)
		}
	}
}

// Both may be run again at any time, and only the schema's owner adds a tenant.
func TestTheOwnerMigratesAndAddsTenants(t *testing.T) {
	env := map[string]string{}
	onDatabase(t, env, "acme")
	asRole, asOwner := env["TICKET_MCP_STATE_URL"], os.Getenv("TICKET_MCP_TEST_POSTGRES_URL")
	schema := env["TICKET_MCP_STATE_SCHEMA"]
	role := "cr_" + strings.TrimPrefix(schema, "c_")
	conn, err := pgx.Connect(context.Background(), asOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(context.Background(), "REVOKE ALL ON SCHEMA "+schema+" FROM "+role); err != nil {
		t.Fatal(err)
	}
	granted := func() (may bool) {
		if err := conn.QueryRow(context.Background(), "SELECT has_schema_privilege($1, $2, 'USAGE')", role, schema).Scan(&may); err != nil {
			t.Fatal(err)
		}
		return may
	}
	for _, c := range []struct {
		url     string
		command []string
		code    int
		says    string
	}{
		{asOwner, []string{"migrate"}, exitOK, "schema " + schema + " is at version 7\n"},
		{asOwner, []string{"migrate", "--grant-to", role}, exitOK, "schema " + schema + " is at version 7; granted to role " + role + "\n"},
		{asRole, []string{"add-tenant", "umbrella"}, exitError, "error: cannot add the tenant: "},
		{asOwner, []string{"add-tenant", "umbrella"}, exitOK, "tenant umbrella added in schema " + schema + "\n"},
		{asOwner, []string{"add-tenant", "umbrella"}, exitOK, "tenant umbrella was already there in schema " + schema + "\n"},
		{asOwner, []string{"add-tenant", "acme"}, exitOK, "tenant acme was already there in schema " + schema + "\n"},
	} {
		env["TICKET_MCP_STATE_OWNER_URL"] = c.url
		app, out, said := tenantApp(env)
		code := app.Run(append([]string{"state"}, c.command...))
		got := out.String() + said.String()
		if code != c.code || (code == exitOK && got != c.says) || !strings.HasPrefix(got, c.says) {
			t.Errorf("%v: %d %q, want %d %q", c.command, code, got, c.code, c.says)
		}
		if code != exitOK && !strings.Contains(got, "42501") {
			t.Errorf("%v: %q does not say that the role may not", c.command, got)
		}
		if want := len(c.command) != 1; granted() != want { // all but the first come after the grant
			t.Errorf("after %v the role may use the schema: %v", c.command, !want)
		}
	}
}
