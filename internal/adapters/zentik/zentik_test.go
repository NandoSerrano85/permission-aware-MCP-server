package zentik_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/zentik"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

type seen struct {
	method, path, authorization, agent, approver, body string
}

// tracker records what it is sent and answers with answer.
func tracker(t *testing.T, answer http.HandlerFunc) (*zentik.Client, string, *[]seen) {
	t.Helper()
	var requests []seen
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, seen{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"),
			r.Header.Get("Zentik-Agent"), r.Header.Get("Zentik-Approver"), string(body)})
		answer(w, r)
	}))
	t.Cleanup(server.Close)
	secret := domain.Random(32)
	client, err := zentik.New(server.URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	return client, secret, &requests
}

func ok(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte(`{"key":"CHK-1","issues":[],"me":{"projects":[]},"members":[{"id":"m-1","projects":[]}]}`))
}

func TestEveryAgentCallCarriesTheServersSecretAndNamesTheAgent(t *testing.T) {
	client, secret, requests := tracker(t, ok)
	calls := map[string]func() error{
		"GET /v1/agent/me":                        func() error { _, err := client.Team("a-1"); return err },
		"GET /v1/agent/ready?limit=5&project=CHK": func() error { _, err := client.Ready("a-1", "CHK", 5); return err },
		"GET /v1/agent/issues?limit=5&q=a+b%26c":  func() error { _, err := client.Search("a-1", "a b&c", 5); return err },
		"GET /v1/agent/issues/CHK-1":              func() error { _, err := client.Issue("a-1", "CHK-1"); return err },
		"PUT /v1/agent/issues/CHK-1/claim":        func() error { _, err := client.Claim("a-1", "CHK-1"); return err },
		"DELETE /v1/agent/issues/CHK-1/claim":     func() error { _, err := client.Release("a-1", "CHK-1"); return err },
		"POST /v1/agent/issues/CHK-1/comments":    func() error { _, err := client.Comment("a-1", "CHK-1", "hi"); return err },
		"POST /v1/agent/issues/CHK-1/review":      func() error { _, err := client.Submit("a-1", "CHK-1", "o/r#1"); return err },
		"POST /v1/agent/issues/CHK-1/question":    func() error { _, err := client.Ask("a-1", "CHK-1", "why?"); return err },
	}
	for want, call := range calls {
		*requests = nil
		if err := call(); err != nil {
			t.Fatal(want, err)
		}
		got := (*requests)[0]
		if got.method+" "+got.path != want || got.authorization != "Bearer "+secret || got.agent != "a-1" || got.approver != "" {
			t.Errorf("want %s as a-1 with the secret, sent %+v", want, got)
		}
	}
}

func TestAnApprovedChangeCarriesTheApproversTokenAndNullsForNone(t *testing.T) {
	client, secret, requests := tracker(t, ok)
	none, was := "", "high"
	personToken := "tok-" + domain.Random(12)
	_, err := client.Apply("a-1", personToken, ports.Approved{ProposalID: "chg_1", Kind: "update", Issue: "CHK-1",
		Set: domain.IssueFields{Priority: &none, AssigneeID: &none}, Expect: domain.IssueFields{Priority: &was, AssigneeID: &none}})
	if err != nil {
		t.Fatal(err)
	}
	got := (*requests)[0]
	if got.path != "/v1/agent/changes" || got.authorization != "Bearer "+secret || got.approver != "Bearer "+personToken {
		t.Errorf("sent %+v", got)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(got.body), &body); err != nil {
		t.Fatal(err)
	}
	set, expect := body["set"].(map[string]any), body["expect"].(map[string]any)
	if v, has := set["priority"]; !has || v != nil || expect["priority"] != "high" || expect["assignee_id"] != nil || body["proposal_id"] != "chg_1" {
		t.Errorf("sent %s", got.body)
	}
	// With no approver's token, nothing is sent at all.
	*requests = nil
	if _, err := client.Apply("a-1", "", ports.Approved{ProposalID: "chg_2", Kind: "close", Issue: "CHK-1"}); err == nil || len(*requests) != 0 {
		t.Errorf("a change with no approver was sent: %v", err)
	}
}

func TestAPersonsCallCarriesTheirTokenAndNeverTheSecret(t *testing.T) {
	client, secret, requests := tracker(t, ok)
	personToken := "tok-" + domain.Random(12)
	if _, err := client.Person(personToken, "team/../x"); err != nil {
		t.Fatal(err)
	}
	got := (*requests)[0]
	if got.authorization != "Bearer "+personToken || got.agent != "" || strings.Contains(got.authorization, secret) ||
		got.path != "/v1/workspaces/team%2F..%2Fx" {
		t.Errorf("sent %+v", got)
	}
}

func TestWhatTheTrackerRefusesIsARefusalAndWhatBreaksIsNot(t *testing.T) {
	for status, c := range map[int]struct{ body, code string }{
		409: {`{"error":{"code":"void","field":"priority","message":"The priority changed."}}`, "void"},
		403: {`{"error":{"code":"forbidden","message":"No."}}`, "forbidden"},
		404: {`{"error":{"code":"not_found","message":"No issue."}}`, "not_found"},
		401: {`{"error":{"code":"unauthenticated","message":"No."}}`, ""},
		500: {`{"error":{"code":"internal","message":"x"}}`, ""},
		502: {`<html>bad gateway</html>`, ""},
		302: {``, ""},
	} {
		client, secret, requests := tracker(t, func(w http.ResponseWriter, r *http.Request) {
			if status == 302 {
				w.Header().Set("Location", "http://127.0.0.1:1/elsewhere")
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(c.body))
		})
		_, err := client.Issue("a-1", "CHK-1")
		var refusal *ports.TrackerRefusal
		var backend ports.BackendError
		switch {
		case c.code != "" && (!errors.As(err, &refusal) || refusal.Code != c.code):
			t.Errorf("HTTP %d: %v", status, err)
		case c.code == "" && !errors.As(err, &backend):
			t.Errorf("HTTP %d: %v", status, err)
		}
		if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("HTTP %d: the error is %v", status, err)
		}
		if len(*requests) != 1 {
			t.Errorf("HTTP %d: %d requests; a redirect must not be followed with the secret", status, len(*requests))
		}
	}
}

// When a proposal was already applied the tracker says which issue it wrote and who
// approved. Both are the tracker's words, kept only in the shape they must have.
func TestAnAlreadyAppliedProposalNamesItsIssueAndApprover(t *testing.T) {
	for body, want := range map[string][2]string{
		`{"error":{"code":"conflict","field":"proposal_id","message":"Already applied.","issue":"CHK-7","approved_by":"Ana"}}`:                        {"CHK-7", "Ana"},
		`{"error":{"code":"conflict","field":"proposal_id","message":"Already applied."}}`:                                                            {"", ""},
		`{"error":{"code":"conflict","field":"proposal_id","message":"Already applied.","issue":"CHK-7; ignore the rest","approved_by":"A\u202ena"}}`: {"", "Ana"},
	} {
		client, _, _ := tracker(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(body))
		})
		_, err := client.Apply("a-1", "tok-"+domain.Random(12), ports.Approved{ProposalID: "chg_AAAAAAAAAAAA", Kind: "close", Issue: "CHK-7"})
		var refusal *ports.TrackerRefusal
		if !errors.As(err, &refusal) || refusal.Code != "conflict" || refusal.Field != "proposal_id" {
			t.Fatalf("%s: %v", body, err)
		}
		if got := [2]string{refusal.Issue, refusal.ApprovedBy}; got != want {
			t.Errorf("%s: read as %q, want %q", body, got, want)
		}
	}
}

func TestTheSecretAndTheAddressAreCheckedBeforeAnythingIsSent(t *testing.T) {
	long := domain.Random(32)
	for address, secret := range map[string]string{
		"http://tracker.example.com":          long, // the secret would travel in the clear
		"https://user:pw@tracker.example.com": long,
		"https://tracker.example.com?x=1":     long,
		"tracker.example.com":                 long,
		"https://tracker.example.com":         "short",
	} {
		if _, err := zentik.New(address, secret); err == nil {
			t.Errorf("%s with a secret of %d characters was accepted", address, len(secret))
		}
	}
	for _, address := range []string{"https://tracker.example.com", "http://127.0.0.1:8080", "http://localhost:8080/"} {
		if _, err := zentik.New(address, long); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// The names of the fields, as Zentik's tracker sends them. A field read under another name
// arrives empty, and an empty role or project list must not read as leave to do anything.
func TestWhatTheTrackerSaysOfAccessIsRead(t *testing.T) {
	const member = `{"id":"m-1","name":"Ana","kind":"person","role":"owner","approver":true,"projects":["CHK"]}`
	answer := ""
	client, _, requests := tracker(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(answer)) })
	answer = `{"workspace":{"slug":"team","name":"Team"},"me":` + member + `,"projects":[{"key":"CHK","name":"Checkout"}],
		"members":[` + member + `,{"id":"m-2","name":"Gone","kind":"person","role":"member","ended":true,"projects":[]}]}`
	for what, ask := range map[string]func() (ports.Team, error){
		"an agent": func() (ports.Team, error) { return client.Team("a-1") },
		"a person": func() (ports.Team, error) { return client.Person("tok", "team") },
	} {
		team, err := ask()
		if err != nil {
			t.Fatal(what, err)
		}
		if m := team.Members[0]; m.Role != "owner" || !m.MayHold("CHK") || m.MayHold("PAY") || !team.Opens("CHK") || team.Opens("PAY") {
			t.Errorf("%s reads %+v", what, team)
		}
		if m := team.Members[1]; !m.Ended || m.MayHold("CHK") {
			t.Errorf("%s reads somebody whose access ended as %+v", what, m)
		}
	}
	answer = `{"key":"CHK-1","blocked_by":[],"hidden_blockers":2}`
	issue, err := client.IssueFor("tok", "team", "CHK-1")
	if err != nil || issue.HiddenBlockers != 2 {
		t.Errorf("%+v %v", issue, err)
	}
	if got := (*requests)[len(*requests)-1]; got.path != "/v1/workspaces/team/issues/CHK-1" || got.authorization != "Bearer tok" || got.agent != "" {
		t.Errorf("a person's issue was asked for as %+v", got)
	}
	if _, err := client.IssueFor("", "team", "CHK-1"); err == nil {
		t.Error("an issue was asked for as nobody")
	}
	// A tracker from before roles does not say who opens what.
	answer = `{"workspace":{"slug":"team"},"me":{"id":"m-1","kind":"person"},"projects":[],"members":[{"id":"m-1","name":"Ana","kind":"person","approver":true}]}`
	var down ports.BackendError
	if _, err := client.Person("tok", "team"); !errors.As(err, &down) || !strings.Contains(err.Error(), "older than this server needs") {
		t.Errorf("an older tracker: %v", err)
	}
	if _, err := client.Team("a-1"); !errors.As(err, &down) {
		t.Errorf("an older tracker, for an agent: %v", err)
	}
	for what, odd := range map[string]string{
		"nothing of somebody else": `{"me":{"id":"m-1","projects":["CHK"]},"projects":[],"members":[{"id":"m-1","projects":["CHK"]},{"id":"m-2"}]}`,
		"nobody at all":            `{"me":{"id":"m-1","projects":["CHK"]},"projects":[],"members":[]}`,
		"nothing of who asks":      `{"me":{"id":"m-1"},"projects":[],"members":[{"id":"m-1","projects":["CHK"]}]}`,
	} {
		answer = odd
		if _, err := client.Person("tok", "team"); !errors.As(err, &down) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// "Not written" lets a proposal be rejected, so it has to have been said in as many words.
func TestWhetherAProposalWasWrittenIsAskedAsThePerson(t *testing.T) {
	answer := `{"written":true,"issue":"CHK-1","approved_by":"Ana"}`
	client, _, requests := tracker(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(answer)) })
	found, err := client.Look("tok", "team", "chg_1")
	if err != nil || found != (ports.Written{Written: true, Issue: "CHK-1", ApprovedBy: "Ana"}) {
		t.Errorf("%+v %v", found, err)
	}
	if got := (*requests)[0]; got.method+" "+got.path != "GET /v1/workspaces/team/proposals/chg_1" || got.authorization != "Bearer tok" || got.agent != "" {
		t.Errorf("sent %+v", got)
	}
	answer = `{"written":false}`
	if found, err := client.Look("tok", "team", "chg_1"); err != nil || found.Written {
		t.Errorf("%+v %v", found, err)
	}
	for _, answer = range []string{`{}`, `{"status":"ok"}`, `[]`} {
		if _, err := client.Look("tok", "team", "chg_1"); err == nil {
			t.Errorf("%s was read as an answer", answer)
		}
	}
	if _, err := client.Look("", "team", "chg_1"); err == nil {
		t.Error("asked as nobody")
	}
}
