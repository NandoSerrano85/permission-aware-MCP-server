package remote_test

// The approval page and the operators' console, as tests/test_approval_page.py and
// tests/test_dashboard.py test the Python server's. What the Python server's page answered
// is replayed from evals/vectors.json, byte for byte; what a replay cannot show, real
// tokens and requests sent at the same moment among it, has tests of its own below.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// --- what the Python server's page answered, replayed ----------------------------------

type recordedStep struct {
	At            float64
	Method, Path  string
	Query         string
	Authorization *string
	Body          *string
	Answer        struct {
		Status  int
		Headers map[string]string
		Allow   []string
		Body    *string
		Digest  *string `json:"sha256"`
	}
}

type recordedCase struct {
	Name      string
	Page      bool
	Seed      [][]json.RawMessage
	Steps     []recordedStep
	Audit     [][]any
	Approvals map[string][]string
	Reviews   [][]any
}

type recordedPage struct {
	ClientID       string   `json:"client_id"`
	ConnectOrigins []string `json:"connect_origins"`
	Issuer         string
	Resource       string
	Scopes         string
	Tokens         map[string]remote.Identity
	Cases          []recordedCase
}

func recorded(t *testing.T) recordedPage {
	t.Helper()
	var vectors struct {
		Page recordedPage `json:"approval_page"`
	}
	if err := json.Unmarshal(must(os.ReadFile("../../evals/vectors.json")), &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Page.Cases) < 7 {
		t.Fatal("the approval page's vectors are missing")
	}
	return vectors.Page
}

func read[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return value
}

// seed fills the store as the Python server's was filled before it answered.
func seed(t *testing.T, state ports.StateStore, steps [][]json.RawMessage) (changes []string, audited int) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range steps {
		text := func(i int) string { return read[string](t, step[i]) }
		number := func(i int) float64 { return read[float64](t, step[i]) }
		// stored is the fingerprint a change is stored with: these steps stand in for
		// approvals given earlier, of the change as it was then.
		stored := func(id string) string {
			pending, err := state.Pending(id)
			check(err)
			if pending == nil {
				t.Fatal("no change " + id)
			}
			return pending.Fingerprint
		}
		switch name := text(0); name {
		case "pending":
			made := read[struct {
				ChangeID        string  `json:"change_id"`
				User            string  `json:"user"`
				TicketNumber    string  `json:"ticket_number"`
				TicketSysID     string  `json:"ticket_sys_id"`
				TicketVersion   string  `json:"ticket_version"`
				WorkNote        *string `json:"work_note"`
				LongNote        []any   `json:"long_note"` // what repeats, and how often
				State           *string `json:"state"`
				Fingerprint     string  `json:"fingerprint"`
				CreatedAt       float64 `json:"created_at"`
				ExpiresAt       float64 `json:"expires_at"`
				Risk            string  `json:"risk"`
				ApprovalsNeeded int     `json:"approvals_needed"`
			}](t, step[1])
			if made.LongNote != nil {
				whole := strings.Repeat(made.LongNote[0].(string), int(made.LongNote[1].(float64)))
				made.WorkNote = &whole
			}
			check(state.AddPending(domain.PendingChange{
				ChangeID: made.ChangeID, User: made.User, TicketNumber: made.TicketNumber,
				TicketSysID: made.TicketSysID, TicketVersion: made.TicketVersion,
				Change:      domain.Change{WorkNote: made.WorkNote, State: made.State},
				Fingerprint: made.Fingerprint, CreatedAt: made.CreatedAt, ExpiresAt: made.ExpiresAt,
				Risk: made.Risk, ApprovalsNeeded: made.ApprovalsNeeded,
			}))
			changes = append(changes, made.ChangeID)
		case "approval":
			_, _, err := state.AddApproval(text(1), stored(text(1)), text(2), number(3))
			check(err)
		case "approve":
			_, err := state.Approve(text(1), stored(text(1)), text(2), number(3), text(4))
			check(err)
		case "used":
			_, err := state.MarkUsed(text(1), number(2))
			check(err)
		case "outcome":
			_, err := state.RecordOutcome(text(1), text(2))
			check(err)
		case "shown":
			check(state.NoteShown(text(1), text(2), text(3), text(4), read[int](t, step[5]), number(6)))
		case "decided":
			check(state.NoteDecided(text(1), text(2), text(3), text(4), read[int](t, step[5]), number(6)))
		case "mode":
			_, err := state.SetSetting("mode", text(1))
			check(err)
		case "setting":
			_, err := state.SetSetting(text(1), text(2))
			check(err)
		case "calls":
			var keys []ports.RateKey
			for _, pair := range read[[][]any](t, step[1]) {
				keys = append(keys, ports.RateKey{Key: pair[0].(string), Limit: int(pair[1].(float64))})
			}
			_, err := state.CountCalls(keys, number(2), number(3))
			check(err)
		case "hold":
			check(state.Hold(text(1), number(2)))
		case "audit":
			_, err := state.AppendAudit(number(1), text(2), text(3), text(4), text(5), text(6), text(7))
			check(err)
			audited++
		default:
			t.Fatalf("the seed has a step this test does not know: %s", name)
		}
	}
	return changes, audited
}

// latin1 is text as the bytes of a header: one for each character.
func latin1(text string) string {
	bytes := make([]byte, 0, len(text))
	for _, r := range text {
		if r > 0xff {
			panic("not Latin-1: " + text)
		}
		bytes = append(bytes, byte(r))
	}
	return string(bytes)
}

// What a browser, or the page's own script, acts on.
var comparedHeaders = []string{"Content-Type", "Cache-Control", "Pragma", "Www-Authenticate",
	"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options", "Set-Cookie"}

var oneTimeToken = regexp.MustCompile(`"token":"[A-Za-z0-9_-]{24}"`)

// asAny is a value as JSON holds it, so that what the store holds compares with a vector.
func asAny(t *testing.T, value any) any {
	t.Helper()
	var read any
	if err := json.Unmarshal(must(json.Marshal(value)), &read); err != nil {
		t.Fatal(err)
	}
	return read
}

func TestThePageAnswersAsThePythonServersDoes(t *testing.T) {
	vectors := recorded(t)
	policy := must(domain.ParsePolicy([]byte(vectors.Scopes)))
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			state := must(sqlite.Open(filepath.Join(t.TempDir(), "state.sqlite")))
			defer func() { _ = state.Close() }()
			changes, seeded := seed(t, state, c.Seed)
			at := 0.0
			config := remote.Config{PublicURL: vectors.Resource, Issuer: vectors.Issuer, JWKSURL: vectors.Issuer + "/keys"}
			if c.Page {
				config.ApprovalClientID, config.ApprovalConnectOrigins = vectors.ClientID, vectors.ConnectOrigins
			}
			handler, err := remote.New(config, service.Config{
				Backend: must(fake.New(samples.Tickets)), Policy: policy, State: state,
				Clock: func() float64 { return at },
			}, slog.New(slog.NewTextHandler(io.Discard, nil)), 0)
			if err != nil {
				t.Fatal(err)
			}
			defer handler.Close()
			if c.Page {
				handler.StandIn(vectors.Tokens)
			}
			for i, step := range c.Steps {
				at = step.At
				body := ""
				if step.Body != nil {
					body = *step.Body
				}
				request := httptest.NewRequest(step.Method, "http://127.0.0.1:8000/", strings.NewReader(body))
				request.URL.Path, request.URL.RawQuery = step.Path, step.Query
				if step.Authorization != nil {
					request.Header["Authorization"] = []string{latin1(*step.Authorization)}
				}
				answer := httptest.NewRecorder()
				handler.ServeHTTP(answer, request)
				sentAs := "no one"
				if step.Authorization != nil {
					sentAs = *step.Authorization
				}
				said := fmt.Sprintf("step %d, %s %q?%s as %q", i, step.Method, step.Path, step.Query, sentAs)
				want := step.Answer
				if answer.Code != want.Status {
					t.Errorf("%s: status %d, want %d: %s", said, answer.Code, want.Status, answer.Body)
					continue
				}
				for _, name := range comparedHeaders {
					got, sent := answer.Header()[name]
					recordedValue, expected := want.Headers[strings.ToLower(name)]
					if sent != expected || (sent && (len(got) != 1 || got[0] != recordedValue)) {
						t.Errorf("%s: %s is %q, want %q", said, name, got, recordedValue)
					}
				}
				var allow []string
				if sent := answer.Header().Get("Allow"); sent != "" {
					allow = strings.Split(sent, ", ")
					slices.Sort(allow)
				}
				if !slices.Equal(allow, want.Allow) {
					t.Errorf("%s: allows %q, want %q", said, allow, want.Allow)
				}
				got := answer.Body.String()
				switch {
				case want.Digest != nil:
					if sum := sha256.Sum256([]byte(got)); hex.EncodeToString(sum[:]) != *want.Digest {
						t.Errorf("%s: the file served is not the Python server's", said)
					}
				case oneTimeToken.ReplaceAllString(got, `"token":"<token>"`) != *want.Body:
					t.Errorf("%s:\n got %s\nwant %s", said, got, *want.Body)
				}
			}

			var audit [][]any
			for _, e := range must(state.AuditEntries(""))[seeded:] {
				audit = append(audit, []any{e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail})
			}
			if got, want := must(json.Marshal(asAny(t, audit))), must(json.Marshal(asAny(t, c.Audit))); string(got) != string(want) && len(audit)+len(c.Audit) > 0 {
				t.Errorf("the audit log holds\n%s\nwant\n%s", got, want)
			}
			for _, change := range changes {
				approvers := must(state.Approvals(change))
				if !slices.Equal(approvers, c.Approvals[change]) && len(approvers)+len(c.Approvals[change]) > 0 {
					t.Errorf("%s was approved by %q, want %q", change, approvers, c.Approvals[change])
				}
			}
			var reviews [][]any
			for _, r := range must(state.Reviews(0, "")) {
				reviews = append(reviews, []any{r.ChangeID, r.Operator, r.Channel, r.Risk, r.Words, r.ShownAt, r.DecidedAt})
			}
			if got, want := must(json.Marshal(asAny(t, reviews))), must(json.Marshal(asAny(t, c.Reviews))); string(got) != string(want) && len(reviews)+len(c.Reviews) > 0 {
				t.Errorf("the reviews kept are\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// --- the page's own files ---------------------------------------------------------------

func TestThePagesFilesAreThePythonServersOwn(t *testing.T) {
	theirs := "../../src/ticketmcp/approval_assets"
	names := []string{}
	for _, entry := range must(os.ReadDir(theirs)) {
		names = append(names, entry.Name())
	}
	ours := []string{}
	for _, entry := range must(os.ReadDir("assets")) {
		ours = append(ours, entry.Name())
	}
	if !slices.Equal(names, ours) {
		t.Fatalf("the Go server has %q, the Python server %q", ours, names)
	}
	for _, name := range names {
		if string(must(os.ReadFile(filepath.Join(theirs, name)))) != string(must(os.ReadFile(filepath.Join("assets", name)))) {
			t.Errorf("%s differs from the Python server's: copy it from %s", name, theirs)
		}
	}
}

// --- a server with the page, and operators to use it ------------------------------------

const (
	carol      = "00u-carol-5b1e"
	dana       = "00u-dana-c4d0"
	erin       = "00u-erin-0a9f"
	pageClient = "approval-page"
	approve    = "tickets:approve"
	operators  = "\n[users.carol]\nsubject = \"" + carol + "\"\nmay_approve = true\n" +
		"\n[users.dana]\nsubject = \"" + dana + "\"\nmay_approve = true\n" +
		"\n[users.erin]\nsubject = \"" + erin + "\"\n"
)

func newPageRig(t *testing.T, extra string) *rig {
	t.Helper()
	return newRigWith(t, operators+extra, func(c *remote.Config) { c.ApprovalClientID = pageClient })
}

// operatorToken is a token as the approval page gets one for an operator.
func operatorToken(subject string) string {
	return signed(with(claims{"sub": subject, "scope": approve, "client_id": pageClient}))
}

func (r *rig) page(method, path, bearer, body string) (reply, map[string]any) {
	r.Helper()
	header := map[string]string{}
	if bearer != "" {
		header["Authorization"] = "Bearer " + bearer
	}
	got := r.send(method, path, body, header)
	var said map[string]any
	if strings.HasPrefix(got.header.Get("Content-Type"), "application/json") && got.body != "" {
		if err := json.Unmarshal([]byte(got.body), &said); err != nil {
			r.Fatalf("%s: %v", got.body, err)
		}
	}
	return got, said
}

// preview has alice's agent propose a change, and returns its id.
func (r *rig) preview(arguments map[string]any) string {
	r.Helper()
	arguments = maps.Clone(arguments)
	arguments["mode"] = "dry_run"
	isError, text := r.call(token(alice, readWrite), "update_ticket", arguments)
	if isError {
		r.Fatal(text)
	}
	var result struct {
		ChangeID string `json:"change_id"`
	}
	if err := json.Unmarshal([]byte(text), &result); err != nil || result.ChangeID == "" {
		r.Fatalf("%s: %v", text, err)
	}
	return result.ChangeID
}

var aNote = map[string]any{"number": "INC0010001", "work_note": "Rebooted the AP."}

// approveShown has an operator look at a change and approve what they saw.
func (r *rig) approveShown(change, subject string) (reply, map[string]any) {
	r.Helper()
	_, shown := r.page("GET", "/approve/api/changes/"+change, operatorToken(subject), "")
	return r.page("POST", "/approve/api/changes/"+change, operatorToken(subject),
		string(must(json.Marshal(map[string]any{"fingerprint": shown["fingerprint"]}))))
}

func TestWithoutAClientIDThereIsNoPage(t *testing.T) {
	r := newRig(t, operators)
	for _, path := range []string{"/approve", "/approve/app.js", "/approve/config.json", "/approve/api/overview",
		"/approve/api/changes/chg_x", "/approve/"} {
		for _, method := range []string{"GET", "POST"} {
			got, _ := r.page(method, path, operatorToken(carol), "{}")
			equal(t, got.status, 404)
		}
	}
	equal(t, len(r.audit()), 0)
}

func TestThePageIsServedWithAStrictPolicy(t *testing.T) {
	r := newRigWith(t, operators, func(c *remote.Config) {
		c.ApprovalClientID = pageClient
		c.ApprovalConnectOrigins = []string{"https://tokens.example.test", "https://a.example.test", issuer}
	})
	for path, kind := range map[string]string{"/approve": "text/html", "/approve/app.js": "text/javascript",
		"/approve/dashboard.js": "text/javascript", "/approve/charts.js": "text/javascript",
		"/approve/app.css": "text/css", "/approve/config.json": "application/json"} {
		got, _ := r.page("GET", path, "", "")
		equal(t, got.status, 200)
		contains(t, got.header.Get("Content-Type"), kind)
		equal(t, got.header.Get("Content-Security-Policy"), "default-src 'none'; script-src 'self'; style-src 'self'; "+
			"connect-src 'self' https://a.example.test "+issuer+" https://tokens.example.test; img-src 'self'; "+
			"base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		equal(t, got.header.Get("X-Content-Type-Options"), "nosniff")
		equal(t, got.header.Get("Referrer-Policy"), "no-referrer")
		equal(t, got.header.Get("X-Frame-Options"), "DENY")
		equal(t, got.header.Get("Cache-Control"), "no-cache")
		equal(t, len(got.header.Values("Set-Cookie")), 0)
		head, _ := r.page("HEAD", path, "", "")
		equal(t, head.status, 200)
		equal(t, head.body, "")
		equal(t, head.header.Get("Content-Length"), fmt.Sprint(len(got.body)))
	}
}

func TestThePolicyNamesTheIssuersOriginAndNoMore(t *testing.T) {
	// An issuer under a path, as Keycloak's and Entra's are, and on a port of its own.
	r := newRigWith(t, operators, func(c *remote.Config) {
		c.ApprovalClientID = pageClient
		c.Issuer = "https://idp.example.test:8443/realms/desk"
		c.ApprovalConnectOrigins = []string{"https://idp.example.test:8443"}
	})
	got, _ := r.page("GET", "/approve", "", "")
	contains(t, got.header.Get("Content-Security-Policy"), "; connect-src 'self' https://idp.example.test:8443; img-src")
	told, _ := r.page("GET", "/approve/config.json", "", "")
	contains(t, told.body, `"issuer":"https://idp.example.test:8443/realms/desk"`)
}

func TestThePageHasNoInlineScriptOrHTMLInjectionSink(t *testing.T) {
	r := newPageRig(t, "")
	html, _ := r.page("GET", "/approve", "", "")
	for _, banned := range []string{"<script>", "onclick", " style="} {
		if strings.Contains(html.body, banned) {
			t.Errorf("the page has %q, which its policy forbids", banned)
		}
	}
	for _, name := range []string{"app.js", "dashboard.js", "charts.js"} {
		script, _ := r.page("GET", "/approve/"+name, "", "")
		// The token is kept in memory only, and the policy forbids inline style.
		for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
			"localStorage", `setAttribute("style"`, "cssText"} {
			if strings.Contains(script.body, sink) {
				t.Errorf("%s uses %s", name, sink)
			}
		}
	}
}

func TestOnlyThePagesOwnFilesAreServed(t *testing.T) {
	r := newPageRig(t, "")
	for _, path := range []string{"/approve/../go.mod", "/approve/%2e%2e/go.mod", "/approve/index.html",
		"/approve/nothing.js", "/approve/assets/app.js", "/approve/page.go", "/approve/app.js%0A", "/approve%0A",
		"/approve/app.js%00", "/approve/APP.JS"} {
		got, _ := r.page("GET", path, "", "")
		equal(t, got.status, 404)
	}
}

func TestATrailingSlashIsSentToThePathWithoutIt(t *testing.T) {
	r := newPageRig(t, "")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for path, to := range map[string]string{"/approve/": "/approve", "/approve//?change=chg_a&x=%20": "/approve?change=chg_a&x=%20",
		"/approve/app.js/": "/approve/app.js", "/approve/api/overview/?tz=60": "/approve/api/overview?tz=60"} {
		for _, method := range []string{"GET", "HEAD", "POST"} {
			response := must(client.Do(must(http.NewRequest(method, r.URL+path, nil))))
			_ = response.Body.Close()
			equal(t, response.StatusCode, 307)
			equal(t, response.Header.Get("Location"), to)
			equal(t, response.Header.Get("Content-Length"), "0")
		}
	}
	for _, path := range []string{"/approve/nothing/", "/approve/api/", "/approved/"} {
		response := must(client.Do(must(http.NewRequest("GET", r.URL+path, nil))))
		_ = response.Body.Close()
		equal(t, response.StatusCode, 404)
	}
}

func TestThePageIsToldHowToSignIn(t *testing.T) {
	r := newPageRig(t, "")
	got, said := r.page("GET", "/approve/config.json", "", "")
	equal(t, got.body, `{"issuer":"`+issuer+`","client_id":"approval-page","resource":"`+publicURL+`","scope":"tickets:approve"}`)
	equal(t, len(said), 4)
}

// --- who may use it ---------------------------------------------------------------------

func TestTheAPINeedsASignIn(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	for _, path := range []string{"/approve/api/changes/" + change, "/approve/api/overview"} {
		got, said := r.page("GET", path, "", "")
		equal(t, got.status, 401)
		equal(t, said["error"], any("sign in to approve changes"))
		equal(t, got.header.Get("Www-Authenticate"), `Bearer resource="`+publicURL+`", scope="tickets:approve"`)
		equal(t, got.header.Get("Cache-Control"), "no-store")
	}
}

func TestThePageChecksATokenAsTheServerChecksAnyOther(t *testing.T) {
	r := newPageRig(t, "")
	path := "/approve/api/changes/" + r.preview(aNote)
	good := with(claims{"sub": carol, "scope": approve, "client_id": pageClient})
	at := good["iat"].(int64)
	for name, bearer := range map[string]string{
		"for another server":  signed(with(claims{"sub": carol, "scope": approve, "client_id": pageClient, "aud": "https://other"})),
		"from another issuer": signed(with(claims{"sub": carol, "scope": approve, "client_id": pageClient, "iss": "https://evil.example.test"})),
		"expired":             signed(with(claims{"sub": carol, "scope": approve, "client_id": pageClient, "exp": at - 60})),
		"another key":         sign(good, jose.RS256, "k1", otherKey),
		"no subject":          signed(with(claims{"sub": nil, "scope": approve, "client_id": pageClient})),
		"not a token":         "carol",
	} {
		got, said := r.page("GET", path, bearer, "")
		if got.status != 401 || said["error"] != "the sign-in is not valid; sign in again" {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
		equal(t, got.header.Get("Cache-Control"), "no-store")
	}
	equal(t, len(r.audit()), 1) // the preview, and nothing of a token that was never anyone's
	for name, change := range map[string]claims{
		"as it is":                {},
		"with its scopes a list":  {"scope": nil, "scp": []string{"openid", approve}},
		"its client named by azp": {"client_id": nil, "azp": pageClient},
		"its client named by cid": {"client_id": nil, "cid": pageClient},
		"another azp beside it":   {"azp": "agent-client"},
	} {
		these := with(claims{"sub": carol, "scope": approve, "client_id": pageClient})
		maps.Copy(these, change)
		maps.DeleteFunc(these, func(_ string, value any) bool { return value == nil })
		got, said := r.page("GET", path, signed(these), "")
		if got.status != 200 || said["you"] != "carol" {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
}

func TestATokenWithoutTheApproveScopeIsRefused(t *testing.T) {
	r := newPageRig(t, "")
	path := "/approve/api/changes/" + r.preview(aNote)
	for _, scope := range []string{readWrite, "", "tickets:approve2", "TICKETS:APPROVE"} {
		got, said := r.page("GET", path, signed(with(claims{"sub": carol, "scope": scope, "client_id": pageClient})), "")
		equal(t, got.status, 403)
		equal(t, said["error"], any("the sign-in lacks the tickets:approve scope"))
		equal(t, got.header.Get("Www-Authenticate"), `Bearer error="insufficient_scope", scope="tickets:approve"`)
	}
	equal(t, len(r.audit()), 1)
}

func TestATokenIssuedToAnotherClientOrToAProgramCannotApprove(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	path := "/approve/api/changes/" + change
	_, shown := r.page("GET", path, operatorToken(carol), "")
	body := string(must(json.Marshal(map[string]any{"fingerprint": shown["fingerprint"]})))
	for name, c := range map[string]struct {
		change claims
		client string
	}{
		"an agent's client":     {claims{"client_id": "agent-client"}, "agent-client"},
		"no client":             {claims{"client_id": nil}, "unknown"},
		"a program's own token": {claims{"gty": "client-credentials"}, pageClient},
		"a program named app":   {claims{"idtyp": "app"}, pageClient},
		"the page as itself":    {claims{"sub": pageClient}, pageClient},
		"a client hard to read": {claims{"client_id": "evil\nclient"}, `evil\nclient`},
		// What client_id says counts before azp, as in the Python server.
		"an agent's client with the page's azp": {claims{"client_id": "agent-client", "azp": pageClient}, "agent-client"},
	} {
		these := with(claims{"sub": carol, "scope": approve + " " + readWrite, "client_id": pageClient})
		maps.Copy(these, c.change)
		maps.DeleteFunc(these, func(_ string, value any) bool { return value == nil })
		for _, method := range []string{"GET", "POST"} {
			got, said := r.page(method, path, signed(these), body)
			if got.status != 403 || said["error"] != "this sign-in was not made by the approval page" {
				t.Errorf("%s: %d %s", name, got.status, got.body)
			}
			entry := r.audit()[len(r.audit())-1]
			equal(t, entry.Detail, "approval page: the token is a program's, or was issued to another client ("+c.client+")")
			equal(t, entry.Session+" "+entry.Tool+" "+entry.Outcome, "approval-page approve refused")
		}
	}
	equal(t, len(must(r.state.Approvals(change))), 0)
}

func TestSomeoneWhoIsNotAnOperatorIsRefusedAndLogged(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	for subject, user := range map[string]string{erin: "erin", bob: "bob", "00u-nobody": "unmapped:00u-nobody",
		"carol": "unmapped:carol", strings.Repeat("ü", 70): "unmapped:" + strings.Repeat("ü", 64)} {
		for _, path := range []string{"/approve/api/changes/" + change, "/approve/api/overview"} {
			got, said := r.page("GET", path, operatorToken(subject), "")
			equal(t, got.status, 403)
			equal(t, said["error"], any("you are not an operator on this server"))
			equal(t, r.last(user, "approve", "refused"), "approval page: not an operator")
		}
	}
}

func TestAnUnknownOrMalformedChangeIDIsNotFound(t *testing.T) {
	r := newPageRig(t, "")
	r.preview(aNote)
	for _, id := range []string{"chg_unknown", "not-a-change", "chg_" + strings.Repeat("x", 80), "chg_%00", "chg_%FF"} {
		for _, method := range []string{"GET", "POST"} {
			got, said := r.page(method, "/approve/api/changes/"+id, operatorToken(carol), `{"fingerprint": "x"}`)
			equal(t, got.status, 404)
			equal(t, said["error"], any("no pending change with this id"))
		}
	}
	equal(t, len(r.audit()), 1)
}

// --- showing and approving --------------------------------------------------------------

func TestTheOperatorSeesTheTerminalsScreen(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	_, shown := r.page("GET", "/approve/api/changes/"+change, operatorToken(carol), "")
	pending := must(r.state.Pending(change))
	equal(t, shown["screen"], any(service.Describe(*pending, nil)))
	contains(t, shown["screen"].(string), "Change      "+change+"\n", "Add note    Rebooted the AP.")
	equal(t, shown["you"], any("carol"))
	equal(t, shown["status"], any("awaiting approval"))
	equal(t, shown["risk"], any("normal"))
	equal(t, shown["approvals_needed"], any(1.0))
	equal(t, shown["fingerprint"], any(pending.Fingerprint))
	if _, has := shown["token"]; has {
		t.Fatal("a change is shown with a token")
	}
}

func TestAnApprovalReturnsTheTokenOnceAndTheAgentCommitsWithIt(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	got, said := r.approveShown(change, carol)
	equal(t, got.status, 200)
	equal(t, got.header.Get("Cache-Control"), "no-store")
	equal(t, fmt.Sprint(said["approved_by"]), "[carol]")
	approval, _ := said["token"].(string)
	if len(approval) != 24 {
		t.Fatalf("no token: %s", got.body)
	}
	isError, text := r.call(token(alice, readWrite), "update_ticket",
		map[string]any{"number": "INC0010001", "mode": "commit", "change_id": change, "approval_token": approval})
	if isError || !strings.Contains(text, `"written":true`) {
		t.Fatal(text)
	}
	_, shown := r.page("GET", "/approve/api/changes/"+change, operatorToken(carol), "")
	equal(t, shown["status"], any("committed"))
	again, said := r.approveShown(change, carol)
	equal(t, again.status, 409)
	contains(t, said["error"].(string), "already approved or committed")
	logged := false
	for _, e := range r.audit() {
		logged = logged || (e.User == "carol" && e.Tool == "approve" && e.Outcome == "approved" &&
			e.Detail == change+" on INC0010001 for 'alice'")
		if strings.Contains(e.Detail, approval) {
			t.Fatal("the token is in the audit log")
		}
	}
	if !logged || strings.Contains(r.logs.String(), approval) {
		t.Fatal("the approval is not logged, or its token is")
	}
}

func TestAChangeDifferentFromTheOneShownIsNotApproved(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	got, said := r.page("POST", "/approve/api/changes/"+change, operatorToken(carol),
		`{"fingerprint": "`+strings.Repeat("0", 64)+`"}`)
	equal(t, got.status, 409)
	contains(t, said["error"].(string), "differs from the one you were shown")
	equal(t, len(must(r.state.Approvals(change))), 0)
	equal(t, r.last("carol", "approve", "refused"), "approval page: "+change+" differs from the change shown; not approved")
}

func TestAMalformedApprovalIsRefused(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	fingerprint := must(r.state.Pending(change)).Fingerprint
	right := `{"fingerprint": "` + fingerprint + `"}`
	utf16LE := func(text string) string {
		var out []byte
		for _, unit := range utf16.Encode([]rune(text)) {
			out = binary.LittleEndian.AppendUint16(out, unit)
		}
		return string(out)
	}
	for name, body := range map[string]string{
		"nothing": "", "not JSON": "not json", "a number": `{"fingerprint": 5}`, "a list": "[]",
		"another name": `{"other": "x"}`,
		// The Python server reads these four. The page's own script sends none of them.
		"behind a byte order mark": "\ufeff" + right, "UTF-16": utf16LE(right), "UTF-16 with its mark": "\xff\xfe" + utf16LE(right),
		"nested past 200 levels":   `{"fingerprint": "` + fingerprint + `", "x": ` + strings.Repeat("[", 201) + strings.Repeat("]", 201) + `}`,
		"bytes that are not UTF-8": `{"fingerprint": "` + fingerprint + `", "x": "` + "\xff" + `"}`,
		"text after it":            right + "x",
	} {
		got, said := r.page("POST", "/approve/api/changes/"+change, operatorToken(carol), body)
		if got.status != 400 || said["error"] != "send the fingerprint of the change you were shown" {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
	equal(t, len(must(r.state.Approvals(change))), 0)
	equal(t, len(r.audit()), 1)
}

func TestAnOversizedApprovalIsRefusedHoweverItIsSent(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	body := `{"fingerprint": "` + strings.Repeat("a", 5000) + `"}`
	got, said := r.page("POST", "/approve/api/changes/"+change, operatorToken(carol), body)
	equal(t, got.status, 413)
	equal(t, said["error"], any("the request is too large"))
	// With no length given, in pieces.
	request := must(http.NewRequest("POST", r.URL+"/approve/api/changes/"+change, io.MultiReader(
		strings.NewReader(body[:100]), strings.NewReader(body[100:]))))
	request.Header.Set("Authorization", "Bearer "+operatorToken(carol))
	response := must(http.DefaultClient.Do(request))
	defer func() { _ = response.Body.Close() }()
	equal(t, response.StatusCode, 413)
	equal(t, len(must(r.state.Approvals(change))), 0)
}

func TestAnApprovalThatIsTooSlowToArriveApprovesNothing(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	sent := `{"fingerprint": "` + must(r.state.Pending(change)).Fingerprint + `"}`
	server := remote.NewServer(r.handler)
	server.ReadHeaderTimeout, server.ReadTimeout = 100*time.Millisecond, 200*time.Millisecond
	front := httptest.NewUnstartedServer(nil)
	front.Config = server
	front.Start()
	defer front.Close()
	address := front.Listener.Addr().String()
	head := "POST /approve/api/changes/" + change + " HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n" +
		"Content-Type: application/json\r\nContent-Length: " + fmt.Sprint(len(sent)) + "\r\n"
	bearer := "Authorization: Bearer " + operatorToken(carol) + "\r\n"

	// All of it but the last byte, and then nothing.
	answer := raw(t, address, head+bearer+"\r\n"+sent[:len(sent)-1])
	contains(t, answer, "HTTP/1.1 408 Request Timeout", "Cache-Control: no-store",
		`{"error":"the request took too long to arrive"}`)
	// Without a sign-in nothing of the body is waited for.
	contains(t, raw(t, address, head+"\r\n{"), "HTTP/1.1 401 Unauthorized")
	equal(t, len(must(r.state.Approvals(change))), 0)
	equal(t, len(r.audit()), 1)
	// The same bytes, whole, approve it.
	contains(t, raw(t, address, head+bearer+"Connection: close\r\n\r\n"+sent), "HTTP/1.1 200 OK", `"approved_by":["carol"]`)
}

func TestAHighRiskChangeTakesTwoOperatorsAndNeverTheRequester(t *testing.T) {
	r := newRigWith(t, operators+"\n[approvals]\nhigh_risk_states = [\"On Hold\"]\n", func(c *remote.Config) {
		c.ApprovalClientID = pageClient
	})
	// Alice is an operator too, and asked for this change.
	asked := r.policy.Users["alice"]
	asked.MayApprove = true
	r.policy.Users["alice"] = asked
	change := r.preview(map[string]any{"number": "INC0010001", "work_note": "Rebooted the AP.", "state": "On Hold"})
	refused, said := r.approveShown(change, alice)
	equal(t, refused.status, 409)
	contains(t, said["error"].(string), "you asked for this change")
	_, first := r.approveShown(change, carol)
	equal(t, fmt.Sprint(first["approved_by"], first["approvals_needed"], first["token"]), "[carol] 2 <nil>")
	again, _ := r.approveShown(change, carol)
	equal(t, again.status, 409)
	_, shown := r.page("GET", "/approve/api/changes/"+change, operatorToken(dana), "")
	equal(t, fmt.Sprint(shown["approved_by"]), "[carol]")
	contains(t, shown["screen"].(string), "so far 'carol'")
	_, second := r.approveShown(change, dana)
	equal(t, fmt.Sprint(second["approved_by"]), "[carol dana]")
	approval, _ := second["token"].(string)
	isError, text := r.call(token(alice, readWrite), "update_ticket",
		map[string]any{"number": "INC0010001", "mode": "commit", "change_id": change, "approval_token": approval})
	if isError || !strings.Contains(text, `"written":true`) {
		t.Fatal(text)
	}
}

func TestTwoOperatorsApprovingAtTheSameMomentAreBothRecorded(t *testing.T) {
	r := newRigWith(t, operators+"\n[approvals]\nhigh_risk_states = [\"On Hold\"]\n", func(c *remote.Config) {
		c.ApprovalClientID = pageClient
	})
	for round := 0; round < 8; round++ {
		change := r.preview(map[string]any{"number": "INC0010001", "work_note": fmt.Sprint("Round ", round), "state": "On Hold"})
		body := string(must(json.Marshal(map[string]any{"fingerprint": must(r.state.Pending(change)).Fingerprint})))
		before := len(r.audit())
		var together sync.WaitGroup
		tokens := make(chan string, 8)
		statuses := make(chan int, 8)
		for _, subject := range []string{carol, dana, carol, dana} { // each of them presses twice
			together.Add(1)
			go func() {
				defer together.Done()
				got, said := r.page("POST", "/approve/api/changes/"+change, operatorToken(subject), body)
				statuses <- got.status
				if text, _ := said["token"].(string); text != "" {
					tokens <- text
				}
			}()
		}
		together.Wait()
		close(tokens)
		close(statuses)
		approved := 0
		for status := range statuses {
			if status == 200 {
				approved++
			}
		}
		approvers := must(r.state.Approvals(change))
		slices.Sort(approvers)
		if !slices.Equal(approvers, []string{"carol", "dana"}) || approved != 2 || len(tokens) != 1 {
			t.Fatalf("round %d: approved by %q, %d approvals taken, %d tokens", round, approvers, approved, len(tokens))
		}
		outcomes := map[string]int{}
		for _, e := range r.audit()[before:] {
			outcomes[e.Outcome]++
		}
		equal(t, fmt.Sprint(outcomes), "map[approval-recorded:1 approved:1]")
		isError, text := r.call(token(alice, readWrite), "update_ticket",
			map[string]any{"number": "INC0010001", "mode": "commit", "change_id": change, "approval_token": <-tokens})
		if isError {
			t.Fatal(text)
		}
	}
}

func TestAProposalToTheTrackerIsNotApprovedOnThePage(t *testing.T) {
	r := newPageRig(t, "")
	note := domain.Proposal{Workspace: "w1", Agent: "agent-1", AgentName: "Agent", Kind: domain.ProposalKinds[0]}.Encode()
	stored := domain.PendingChange{ChangeID: "chg_proposal", User: "alice", TicketNumber: "T-1", TicketSysID: "1",
		TicketVersion: "1", Change: domain.Change{WorkNote: &note}, CreatedAt: now(), ExpiresAt: now() + 600,
		Risk: "normal", ApprovalsNeeded: 1}
	stored.Fingerprint = domain.Fingerprint(stored.User, stored.TicketNumber, stored.TicketVersion, stored.Change, 1)
	if err := r.state.AddPending(stored); err != nil {
		t.Fatal(err)
	}
	if _, isProposal := domain.DecodeProposal(&note); !isProposal {
		t.Fatal("this is not how a proposal is stored")
	}
	got, said := r.approveShown("chg_proposal", carol)
	equal(t, got.status, 409)
	contains(t, said["error"].(string), "a person approves it in the tracker's own inbox")
	equal(t, len(must(r.state.Approvals("chg_proposal"))), 0)
}

// --- the console ------------------------------------------------------------------------

func TestTheConsoleListsWaitingChangesAndNeverANoteOrAToken(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	_, view := r.page("GET", "/approve/api/overview", operatorToken(carol), "")
	queue := view["queue"].([]any)
	equal(t, len(queue), 1)
	row := queue[0].(map[string]any)
	equal(t, fmt.Sprintln(row["change_id"], row["ticket"], row["requested_by"], row["approved_by"], row["status"]),
		change+" INC0010001 alice [] awaiting approval\n")
	_, issued := r.approveShown(change, carol)
	got, view := r.page("GET", "/approve/api/overview?range=24h&tz=-300", operatorToken(dana), "")
	row = view["queue"].([]any)[0].(map[string]any)
	equal(t, fmt.Sprintln(row["approved_by"], row["status"]), "[carol] approved, not yet committed\n")
	for _, secret := range []string{"Rebooted the AP.", issued["token"].(string), "fingerprint"} {
		if strings.Contains(got.body, secret) {
			t.Errorf("the console holds %q", secret)
		}
	}
	equal(t, got.header.Get("Cache-Control"), "no-store")
	equal(t, view["you"], any("dana"))
	// The change was shown to carol, then approved: that is what her review is timed by.
	operatorsSeen := view["reviews"].(map[string]any)["operators"].([]any)
	equal(t, len(operatorsSeen), 1)
	carolsReview := operatorsSeen[0].(map[string]any)
	equal(t, fmt.Sprintln(carolsReview["operator"], carolsReview["shown"], carolsReview["approved"], carolsReview["flagged"]),
		"carol 1 1 false\n")
	decision := carolsReview["decisions"].([]any)[0].([]any)
	if decision[0].(float64) < 0 || decision[0].(float64) > 60 || decision[1].(float64) < 2 || decision[2] != "normal" {
		t.Fatalf("%v", decision)
	}
	calls := view["limits"].(map[string]any)
	equal(t, fmt.Sprint(calls["window_seconds"], calls["per_user"]), fmt.Sprint(60, r.policy.Limits.CallsPerMinute))
}

func TestOnlySignedInOperatorsSeeTheConsole(t *testing.T) {
	r := newPageRig(t, "")
	for bearer, status := range map[string]int{
		"": 401, signed(with(claims{"sub": carol, "scope": "tickets:read", "client_id": pageClient})): 403,
		operatorToken("00u-nobody"): 403, operatorToken(bob): 403, operatorToken(carol): 200,
	} {
		got, _ := r.page("GET", "/approve/api/overview", bearer, "")
		equal(t, got.status, status)
	}
}

func TestABadQueryIsRefusedPlainly(t *testing.T) {
	r := newPageRig(t, "")
	for query, message := range map[string]string{
		"?range=1y": "range must be one of: 24h, 7d, 30d", "?tz=east": "tz must be minutes east of UTC",
		"?tz=9999": "the time zone offset is out of range",
		// The Python server reads digits of any script. The page sends 0 to 9.
		"?tz=%D9%A3": "tz must be minutes east of UTC",
	} {
		got, said := r.page("GET", "/approve/api/overview"+query, operatorToken(carol), "")
		equal(t, got.status, 400)
		equal(t, said["error"], any(message))
	}
}

func TestAQueryIsReadAsThePythonServerReadsOne(t *testing.T) {
	for raw, want := range map[string]string{
		"":              "map[]",
		"tz=5":          "map[tz:5]",
		"tz=5&tz=6":     "map[tz:6]",
		"tz":            "map[tz:]",
		"=x&&tz=%2B1":   "map[:x tz:+1]",
		"tz=+1+":        "map[tz: 1 ]",
		"t%7A=%zz%4":    "map[tz:%zz%4]",
		"a=1;tz=2":      "map[a:1;tz=2]",
		"tz=%D9%A3":     "map[tz:٣]",
		"tz=%FF":        "map[tz:\ufffd]",
		"tz=\xa0" + "5": "map[tz:\u00a05]",
		"tz=1=2":        "map[tz:1=2]",
	} {
		equal(t, fmt.Sprint(remote.QueryOf(raw)), want)
	}
	for text, want := range map[string]any{
		"0": 0, "-0": 0, "+60": 60, " 60\t": 60, "\u00a0-5\u2003": -5, "007": 7, "1_0": 10, "-1_2_0": -120,
		"": nil, " ": nil, "+": nil, "-": nil, "east": nil, "1.0": nil, "1e2": nil, "0x10": nil, "_1": nil, "1_": nil,
		"1__0": nil, "--1": nil, "+-1": nil, "1 2": nil, "- 1": nil, "٣": nil, "1\x00": nil, "１": nil,
		strings.Repeat("9", 4300): 1 << 30, "-" + strings.Repeat("9", 400): -(1 << 30), strings.Repeat("9", 4301): nil,
	} {
		got, isNumber := remote.WholeNumber(text)
		if want == nil && isNumber || want != nil && (!isNumber || got != want) {
			t.Errorf("%q is read as %d, %v", text, got, isNumber)
		}
	}
	for header, want := range map[string]string{
		"Bearer x": "x", "bearer  x ": "x", "BEARER x\xa0": "x", "Bearer \x85x": "x", "Bearer x y": "x y",
		"": "", "Bearer": "", "Bearer ": "", "Bearer \t ": "", "Basic x": "", " Bearer x": "", "Bearer\tx": "",
		"Digest x": "", "Bearex x": "", "Bearer \x1cx\x1f": "x", "Bearer \x1bx": "\x1bx",
		"Bearerx x": "", "Beare\u0280 x": "",
	} {
		equal(t, remote.BearerOf(header), want)
	}
}

// --- configuration ----------------------------------------------------------------------

func TestUnsafePageSettingsAreRefused(t *testing.T) {
	base := remote.Config{PublicURL: publicURL, Issuer: issuer, JWKSURL: issuer + "/keys", ApprovalClientID: pageClient}
	origin := func(value string) func(*remote.Config) {
		return func(c *remote.Config) { c.ApprovalConnectOrigins = []string{"https://login.example.com", value} }
	}
	for name, c := range map[string]struct {
		change  func(*remote.Config)
		message string
	}{
		"a blank client id":        {func(c *remote.Config) { c.ApprovalClientID = " " }, "client id must be a non-empty string"},
		"a client id hard to read": {func(c *remote.Config) { c.ApprovalClientID = "page\x1b[2J" }, "client id must be a non-empty string"},
		"an origin not https":      {origin("http://login.example.com"), "approval page origin 'http://login.example.com' must be https and a host only, such as https://login.example.com"},
		"an origin with a path":    {origin("https://login.example.com/path"), "must be https and a host only"},
		"an origin with a slash":   {origin("https://login.example.com/"), "must be https and a host only"},
		"no host":                  {origin("https://"), "must be https and a host only"},
		"a bare host":              {origin("login.example.com"), "must be https and a host only"},
		// The Python server takes these. Each would add to the policy more than an origin.
		"an origin with a query":      {origin("https://login.example.com?x"), "must be https and a host only"},
		"an origin with a fragment":   {origin("https://login.example.com#x"), "must be https and a host only"},
		"an origin with a user":       {origin("https://user@login.example.com"), "must be https and a host only"},
		"an origin with a directive":  {origin("https://login.example.com;script-src"), "must be https and a host only"},
		"an origin with two":          {origin("https://a.example.com,https://b.example.com"), "must be https and a host only"},
		"an origin with a quote":      {origin("https://'unsafe-inline'"), "must be https and a host only"},
		"an origin with a comma":      {origin("https://a.example.com,b.example.com"), "must be https and a host only"},
		"an origin in other letters":  {origin("https://bücher.example"), "must be https and a host only"},
		"an issuer with a user":       {func(c *remote.Config) { c.Issuer = "https://user@idp.example.test" }, "the issuer's address is not one the approval page's security policy can name"},
		"an issuer with a directive":  {func(c *remote.Config) { c.Issuer = "https://idp.example.test;sandbox" }, "the issuer's address is not one the approval page's security policy can name"},
		"an origin without a page on": {func(c *remote.Config) { c.ApprovalClientID = ""; origin("http://x.example.com")(c) }, "must be https and a host only"},
	} {
		config := base
		c.change(&config)
		err := config.Check()
		if err == nil || !strings.Contains(err.Error(), c.message) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*remote.Config){
		"as it is":                    func(*remote.Config) {},
		"a port and a wildcard":       origin("https://*.example.com:8443"),
		"capitals":                    origin("HTTPS://Login.Example.COM"),
		"an address in brackets":      origin("https://[2001:db8::1]:443"),
		"an issuer on this machine":   func(c *remote.Config) { c.Issuer = "http://localhost:9000/realms/x" },
		"an odd issuer and no page":   func(c *remote.Config) { c.ApprovalClientID, c.Issuer = "", "https://user@idp.example.test" },
		"a client id in other script": func(c *remote.Config) { c.ApprovalClientID = "страница-одобрения" },
	} {
		config := base
		change(&config)
		if err := config.Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEveryPageRequestIsLoggedWithoutItsToken(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	bearer := operatorToken(carol)
	r.approveShown(change, carol)
	r.page("GET", "/approve/api/overview?tz=60", bearer, "")
	r.page("GET", "/approve/api/changes/"+change, operatorToken("00u-nobody"), "")
	r.page("GET", "/approve/api/changes/"+change, "not.a.token", "")
	logs := r.logs.String()
	contains(t, logs, "path=/approve/api/changes/"+change, "user=carol", "user=unmapped", "status=403", "status=401")
	for _, secret := range []string{bearer, strings.Split(bearer, ".")[2], "not.a.token", "00u-nobody", "tz=60"} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

func TestAStoreThatFailsIsAnsweredWithNothingOfIt(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	if err := r.state.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/approve/api/changes/" + change, "/approve/api/overview"} {
		got, _ := r.page("GET", path, operatorToken(carol), "")
		equal(t, got.status, 500)
		equal(t, got.body, "Internal Server Error")
	}
	// What cannot be a change's id is never looked up: not its shape, or longer than one.
	for _, id := range []string{"not-a-change", "chg_" + strings.Repeat("x", 61), "chg_" + strings.Repeat("%C3%BC", 61)} {
		for _, method := range []string{"GET", "POST"} {
			unknown, said := r.page(method, "/approve/api/changes/"+id, operatorToken(carol), `{"fingerprint": "x"}`)
			equal(t, unknown.status, 404)
			equal(t, said["error"], any("no pending change with this id"))
		}
	}
	// Sixty-four characters is not too long, whatever they take to write.
	looked, _ := r.page("GET", "/approve/api/changes/chg_"+strings.Repeat("%C3%BC", 60), operatorToken(carol), "")
	equal(t, looked.status, 500)
	got, _ := r.page("GET", "/approve/api/changes/"+change, operatorToken(erin), "")
	equal(t, got.status, 500) // a refusal that cannot be logged is not given as one
	static, _ := r.page("GET", "/approve", "", "")
	equal(t, static.status, 200)
}
