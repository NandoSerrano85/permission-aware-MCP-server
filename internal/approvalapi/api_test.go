package approvalapi_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/faketracker"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/approvalapi"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const scopes = `
[users.builder]
subject = "agent-builder"
service = true
tools = ["propose_change", "check_change"]
assignment_groups = []
may_add_work_notes = false
may_set_states = []

[limits]
calls_per_minute = 600
all_users_calls_per_minute = 6000
pending_change_minutes = 10
approval_token_minutes = 5
search_cursor_minutes = 10
`

type api struct {
	t       *testing.T
	url     string
	tracker *faketracker.Tracker
	agent   *service.Service
	ana, bo string
	logged  *strings.Builder
}

func start(t *testing.T) *api {
	t.Helper()
	state, err := sqlite.Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	policy, err := domain.ParsePolicy([]byte(scopes))
	if err != nil {
		t.Fatal(err)
	}
	a := &api{t: t, tracker: faketracker.New("team"), ana: "tok-" + domain.Random(12), bo: "tok-" + domain.Random(12),
		logged: new(strings.Builder)}
	a.tracker.AddMember("Ana", "person", a.ana, true)
	a.tracker.AddMember("Bo", "person", a.bo, false)
	a.tracker.AddMember("builder-1", "agent", "agent-builder", false)
	a.tracker.AddIssue("Fix the totals", "ready", "")
	clock := func() float64 { return 1_000_000 }
	a.agent = service.New(service.Config{Tracker: a.tracker, Policy: policy, State: state, Clock: clock, User: "builder"})
	server := httptest.NewServer(approvalapi.New(&service.Desk{State: state, Tracker: a.tracker, Clock: clock},
		slog.New(slog.NewTextHandler(a.logged, nil))))
	t.Cleanup(server.Close)
	a.url = server.URL
	return a
}

func (a *api) propose() string {
	a.t.Helper()
	issue := "CHK-1"
	out, err := a.agent.ProposeChange(service.Proposed{Kind: "close", Issue: &issue, Reason: "Done, I think."})
	if err != nil {
		a.t.Fatal(err)
	}
	id, _ := out.Get("change_id")
	return id.(string)
}

func (a *api) do(method, path, token, body string) (int, map[string]any) {
	a.t.Helper()
	request, err := http.NewRequest(method, a.url+path, strings.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		a.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	data, _ := io.ReadAll(response.Body)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return response.StatusCode, out
}

const inbox = "/v1/workspaces/team/proposals"

func TestAPersonSeesTheChangeAndOnlyAnApproverIsOfferedTheDecision(t *testing.T) {
	a := start(t)
	id := a.propose()
	status, out := a.do("GET", inbox, a.ana, "")
	if status != 200 || out["may_decide"] != true {
		t.Fatal(status, out)
	}
	p := out["proposals"].([]any)[0].(map[string]any)
	change := p["changes"].([]any)[0].(map[string]any)
	if p["id"] != id || p["agent"] != "builder-1" || p["reason"] != "Done, I think." ||
		change["field"] != "status" || change["old"] != "ready" || change["new"] != "done" {
		t.Errorf("shown as %v", p)
	}
	if status, out := a.do("GET", inbox, a.bo, ""); status != 200 || out["may_decide"] != false {
		t.Errorf("Bo: %d %v", status, out)
	}
	for what, token := range map[string]string{"no token": "", "a made-up token": "nobody", "the agent's subject": "agent-builder"} {
		if status, _ := a.do("GET", inbox, token, ""); status != 401 {
			t.Errorf("%s: HTTP %d", what, status)
		}
	}
	if status, _ := a.do("GET", "/v1/workspaces/other/proposals", a.ana, ""); status != 404 {
		t.Errorf("another workspace: HTTP %d", status)
	}
}

func TestDecisionsOverHTTP(t *testing.T) {
	a := start(t)
	id := a.propose()
	one := inbox + "/" + id
	if status, _ := a.do("POST", one+"/approve", a.bo, ""); status != 403 {
		t.Errorf("Bo approved: HTTP %d", status)
	}
	if status, out := a.do("POST", one+"/reject", a.ana, `{"note":" "}`); status != 422 || out["error"].(map[string]any)["field"] != "note" {
		t.Errorf("a rejection with no note: %d %v", status, out)
	}
	if status, _ := a.do("POST", one+"/reject", a.ana, `{"note":"`+strings.Repeat("a", 20<<10)+`"}`); status != 413 {
		t.Errorf("a huge note: HTTP %d", status)
	}
	for _, more := range []string{`{"note":"No."}{"note":"Yes."}`, `{"note":"No."} ["chg_other"]`, `{"note":"No."}x`} {
		if status, out := a.do("POST", one+"/reject", a.ana, more); status != 422 {
			t.Errorf("a rejection with text after its object (%s): %d %v", more, status, out)
		}
	}
	if status, _ := a.do("POST", one+"/approve", a.ana, `{"also":["chg_other"]}`); status != 422 {
		t.Errorf("an approval that says more than which: HTTP %d", status)
	}
	if a.tracker.Applies != 0 {
		t.Fatal("something was written")
	}
	if status, out := a.do("POST", one+"/approve", a.ana, ""); status != 200 || out["status"] != "applied" || out["by"] != "Ana" {
		t.Fatalf("Ana's approval: %d %v", status, out)
	}
	if status, _ := a.do("POST", one+"/approve", a.ana, ""); status != 409 {
		t.Errorf("a second approval: HTTP %d", status)
	}
	if status, _ := a.do("POST", inbox+"/chg_AAAAAAAAAAAA/approve", a.ana, ""); status != 404 {
		t.Errorf("an unknown proposal: HTTP %d", status)
	}
	if a.tracker.Applies != 1 {
		t.Errorf("written %d times", a.tracker.Applies)
	}
	// No token is ever logged.
	if strings.Contains(a.logged.String(), a.ana) || strings.Contains(a.logged.String(), a.bo) {
		t.Error("a person's token is in the log")
	}
}

// There is no way to decide several at once: every route that decides names one proposal.
func TestThereIsNoApproveAll(t *testing.T) {
	a := start(t)
	first, second := a.propose(), a.propose()
	for _, attempt := range []struct{ method, path, body string }{
		{"POST", inbox + "/approve", ``},
		{"POST", inbox + "/approve", `{"ids":["` + first + `","` + second + `"]}`},
		{"POST", inbox, `{"decision":"approve","all":true}`},
		{"POST", inbox + "/*/approve", ``},
		{"POST", inbox + "/" + first + "," + second + "/approve", ``},
		{"PUT", inbox, `{"approve":"all"}`},
		{"POST", "/v1/workspaces/team/approve-all", ``},
		{"DELETE", inbox + "/" + first, ``},
	} {
		if status, _ := a.do(attempt.method, attempt.path, a.ana, attempt.body); status < 400 {
			t.Errorf("%s %s answered HTTP %d", attempt.method, attempt.path, status)
		}
	}
	if a.tracker.Applies != 0 {
		t.Fatalf("%d changes were written", a.tracker.Applies)
	}
	if _, out := a.do("GET", inbox, a.ana, ""); len(out["proposals"].([]any)) != 2 {
		t.Error("a proposal was decided")
	}
}

func TestATrackerThatCannotBeReachedIsNotReportedAsADecision(t *testing.T) {
	a := start(t)
	id := a.propose()
	a.tracker.FailWith = "the tracker cannot be reached"
	if status, out := a.do("POST", inbox+"/"+id+"/approve", a.ana, ""); status != 502 || out["error"].(map[string]any)["code"] != "unavailable" {
		t.Errorf("%d %v", status, out)
	}
	if !strings.Contains(a.logged.String(), "the tracker cannot be reached") {
		t.Errorf("whoever runs the server reads %s", a.logged)
	}
	// Nobody was writing, so nobody is told to look whether it was written.
	said := func() string {
		_, out := a.do("GET", inbox, a.ana, "")
		return out["error"].(map[string]any)["message"].(string)
	}
	if got := said(); !strings.Contains(got, "cannot be shown") || strings.Contains(got, "written") {
		t.Errorf("the list says %q", got)
	}
	// One from before roles was reached, and says so.
	a.tracker.FailWith = string(ports.OldTracker)
	if got := said(); !strings.Contains(got, "update the tracker") || strings.Contains(got, "could not be reached") {
		t.Errorf("of an older tracker the list says %q", got)
	}
}
