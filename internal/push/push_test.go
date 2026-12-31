package push

// Approval by push, as tests/test_push_approvals.py tests the Python server's. What the
// Python server pushes, how long it waits and what it records is replayed from
// evals/vectors.json; what a replay cannot show has tests of its own below.

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/ciba"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

type recordedChange struct {
	ChangeID        string  `json:"change_id"`
	User            string  `json:"user"`
	TicketNumber    string  `json:"ticket_number"`
	TicketSysID     string  `json:"ticket_sys_id"`
	TicketVersion   string  `json:"ticket_version"`
	WorkNote        *string `json:"work_note"`
	State           *string `json:"state"`
	Fingerprint     string  `json:"fingerprint"`
	CreatedAt       float64 `json:"created_at"`
	ExpiresAt       float64 `json:"expires_at"`
	Risk            string  `json:"risk"`
	ApprovalsNeeded int     `json:"approvals_needed"`
}

func (c recordedChange) pending() domain.PendingChange {
	return domain.PendingChange{
		ChangeID: c.ChangeID, User: c.User, TicketNumber: c.TicketNumber, TicketSysID: c.TicketSysID,
		TicketVersion: c.TicketVersion, Change: domain.Change{WorkNote: c.WorkNote, State: c.State},
		Fingerprint: c.Fingerprint, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, Risk: c.Risk,
		ApprovalsNeeded: c.ApprovalsNeeded,
	}
}

type recordedStep struct {
	Do           string
	Change       string
	At           *float64
	Answers      [][]any
	PendingFirst int `json:"pending_first"`
	Meanwhile    [][]json.RawMessage
	Asked        int
	Polls        int
	Sent         [][]any
	Waited       []float64
	Ended        float64
}

type recordedLeft struct {
	Approvals      []string `json:"approvals"`
	ApprovedBy     *string  `json:"approved_by"`
	TokenHash      *string  `json:"token_hash"`
	TokenExpiresAt *float64 `json:"token_expires_at"`
	Released       bool     `json:"released"`
	UsedAt         *float64 `json:"used_at"`
	Outcome        *string  `json:"outcome"`
}

type recorded struct {
	Issuer, Resource, Client string
	ClientKey                string `json:"client_key"`
	Document                 string
	Scopes, People           map[string]string
	Messages                 []struct {
		Name        string
		Change      recordedChange
		Binding     *string
		WithDetails []any `json:"with_details"`
	}
	Releases []struct{ Secret, Change, Token string }
	Cases    []struct {
		Name, Scopes string
		Details      bool
		Seed         [][]json.RawMessage
		Steps        []recordedStep
		Audit        [][]any
		Changes      map[string]recordedLeft
		Held         *float64
		Reviews      [][]any
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

var vectors = sync.OnceValue(func() recorded {
	var all struct {
		Push recorded `json:"push"`
	}
	if err := json.Unmarshal(must(os.ReadFile("../../evals/vectors.json")), &all); err != nil {
		panic(err)
	}
	if len(all.Push.Cases) < 35 || len(all.Push.Messages) < 20 || len(all.Push.Releases) < 6 {
		panic("the push vectors are missing")
	}
	return all.Push
})

// plain is a value as JSON holds it.
func plain(value any) any {
	var read any
	if err := json.Unmarshal(must(json.Marshal(value)), &read); err != nil {
		panic(err)
	}
	return read
}

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	if g, w := string(must(json.Marshal(plain(got)))), string(must(json.Marshal(plain(want)))); g != w && (g != "null" || w != "[]") {
		t.Errorf("%s:\n%s\nwant\n%s", what, g, w)
	}
}

func TestAChangeIsPushedWholeOrNotAtAll(t *testing.T) {
	for _, c := range vectors().Messages {
		t.Run(c.Name, func(t *testing.T) {
			binding, details, shown := message(c.Change.pending(), false)
			if shown != (c.Binding != nil) || details != nil || (shown && binding != *c.Binding) {
				t.Errorf("without details: %q, %v; want %v", binding, shown, c.Binding)
			}
			binding, details, shown = message(c.Change.pending(), true)
			if shown != (c.WithDetails != nil) {
				t.Fatalf("with details: %v, want %v", shown, !shown)
			}
			if !shown {
				return
			}
			sent := must(domain.Decode([]byte(domain.Result.Encode(details))))
			var got any
			if err := json.Unmarshal([]byte(domain.Canonical.Encode(sent)), &got); err != nil {
				t.Fatal(err)
			}
			same(t, "with details", []any{binding, got}, c.WithDetails)
		})
	}
}

func TestAReleaseTokenIsTheOneThePythonServerMakes(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range vectors().Releases {
		p := New(Config{Settings: ciba.Settings{ClientSecret: c.Secret}})
		got := p.ReleaseToken(c.Change)
		if got != c.Token {
			t.Errorf("%s: %s, want %s", c.Change, got, c.Token)
		}
		seen[got] = true
	}
	if len(seen) != len(vectors().Releases) {
		t.Error("two changes, or two secrets, share a token")
	}
}

// --- a stand-in provider -------------------------------------------------------------------

// provider answers with what it is given, and keeps what it was sent.
type provider struct {
	mu      sync.Mutex
	answers [][]any
	sent    [][]any
	before  func(poll int)
	polls   int
	empty   func() [][]any // what it answers when it has nothing left
	starts  func()         // while it takes a push on
}

func said(status int, body string) []any { return []any{float64(status), body} }

func begun(id string, more string) []any {
	return said(200, `{"auth_req_id":"`+id+`","expires_in":300,"interval":5`+more+`}`)
}

func code(name string) []any { return said(400, `{"error":"`+name+`"}`) }

func approvedBy(name string) []any { return said(200, `{"id_token":"id-token-`+name+`"}`) }

func (p *provider) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(vectors().Document))}, nil
	}
	form := must(url.ParseQuery(string(must(io.ReadAll(r.Body)))))
	form.Del("client_id")
	form.Del("client_secret")
	fields := map[string]any{}
	for name := range form {
		fields[name] = form.Get(name)
	}
	p.mu.Lock()
	p.sent = append(p.sent, []any{r.Method, r.URL.String(), fields})
	poll, before := p.polls, p.before
	if form.Has("auth_req_id") {
		p.polls++
	}
	if len(p.answers) == 0 && p.empty != nil {
		p.answers = p.empty()
	}
	if len(p.answers) == 0 {
		p.mu.Unlock()
		return nil, errors.New("asked more often than expected")
	}
	next := p.answers[0]
	p.answers = p.answers[1:]
	p.mu.Unlock()
	if p.starts != nil && !form.Has("auth_req_id") {
		p.starts()
	}
	if before != nil && form.Has("auth_req_id") {
		before(poll)
	}
	if next[0] == "fail" {
		failure, known := map[string]error{
			"ConnectError": &net.OpError{Op: "dial", Err: errors.New("refused")},
			"ReadTimeout":  os.ErrDeadlineExceeded,
		}[next[1].(string)]
		if !known {
			panic(next[1])
		}
		return nil, failure
	}
	return &http.Response{StatusCode: int(next[0].(float64)), Body: io.NopCloser(strings.NewReader(next[1].(string)))}, nil
}

// decoded is a request with the fields that hold JSON as the provider reads them.
func decoded(sent [][]any) []any {
	out := []any{}
	for _, request := range sent {
		fields := map[string]any{}
		for name, value := range request[2].(map[string]any) {
			var read any
			if text := value.(string); (name == "login_hint" || name == "authorization_details") &&
				strings.ContainsAny(text[:1], "{[") {
				if err := json.Unmarshal([]byte(text), &read); err != nil {
					panic(err)
				}
				value = read
			}
			fields[name] = value
		}
		out = append(out, []any{request[0], request[1], fields})
	}
	return out
}

// world is push approvals on a clock that moves only by its waits, with the pushes that
// wait to be followed.
type world struct {
	*Approvals
	t      *testing.T
	state  *sqlite.State
	side   *provider
	now    float64
	waited []float64
	jobs   []func()
	log    *strings.Builder
	path   string
}

func newWorld(t *testing.T, scopes string, details bool) *world {
	t.Helper()
	all := vectors()
	path := filepath.Join(t.TempDir(), "state.sqlite")
	w := &world{t: t, side: &provider{}, now: 1_766_300_000, log: &strings.Builder{}, path: path,
		state: must(sqlite.Open(path))}
	t.Cleanup(func() { _ = w.state.Close() })
	settings := ciba.Settings{ClientID: all.Client, ClientSecret: all.ClientKey, ShowsDetails: details}
	w.Approvals = New(Config{
		Settings: settings, Client: must(ciba.NewClient(settings, all.Issuer, all.Resource, w.side)),
		Policy: must(domain.ParsePolicy([]byte(all.Scopes[scopes]))), State: w.state, Issuer: all.Issuer,
		Verify: func(text string, _ float64) (string, error) {
			if subject, known := all.People[text]; known {
				return subject, nil
			}
			return "", errors.New("its signature is wrong")
		},
		Clock: func() float64 { return w.now }, Log: slog.New(slog.NewTextHandler(w.log, nil)),
	})
	w.spawn = func(follow func()) { w.jobs = append(w.jobs, follow) }
	w.shuffle = slices.Sort[[]string]
	w.wait = func(seconds float64) bool {
		w.waited = append(w.waited, seconds)
		w.now += seconds
		return false
	}
	return w
}

// follow follows the oldest push to its end.
func (w *world) followNext() {
	w.t.Helper()
	if len(w.jobs) == 0 {
		w.t.Fatal("there is no push to follow")
	}
	job := w.jobs[0]
	w.jobs = w.jobs[1:]
	job()
}

func text(raw json.RawMessage) string { return read[string](raw) }

func read[T any](raw json.RawMessage) T {
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		panic(err)
	}
	return value
}

func (w *world) seed(steps [][]json.RawMessage) {
	w.t.Helper()
	for _, step := range steps {
		var err error
		stored := func() string { return must(w.state.Pending(text(step[1]))).Fingerprint }
		switch name := text(step[0]); name {
		case "pending":
			err = w.state.AddPending(read[recordedChange](step[1]).pending())
		case "approval":
			_, _, err = w.state.AddApproval(text(step[1]), stored(), text(step[2]), read[float64](step[3]))
		case "approve":
			_, err = w.state.Approve(text(step[1]), stored(), text(step[2]), read[float64](step[3]), text(step[4]))
		case "used":
			_, err = w.state.MarkUsed(text(step[1]), read[float64](step[2]))
		case "shown":
			err = w.state.NoteShown(text(step[1]), text(step[2]), text(step[3]), text(step[4]), read[int](step[5]), read[float64](step[6]))
		default:
			w.t.Fatalf("the seed has a step this test does not know: %s", name)
		}
		if err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *world) pending(changeID string) domain.PendingChange {
	w.t.Helper()
	pending := must(w.state.Pending(changeID))
	if pending == nil {
		w.t.Fatal("no change " + changeID)
	}
	return *pending
}

func (w *world) audit(outcome string) []string {
	var found []string
	for _, e := range must(w.state.AuditEntries("")) {
		if e.Outcome == outcome {
			found = append(found, e.Detail)
		}
	}
	return found
}

// Where this server does something else on purpose. In asksOn the change was decided elsewhere
// when its last push is next asked after, and the Python server lets it go there. This one
// asks after the same request: given the answer here, it writes the line here, if any, and
// all the rest is as recorded. TestANoCountsUntilTheChangeIsCommitted holds what other answers do.
// TestANoCountsUntilTheTimeToAnswerIsOver holds what is done in place of lateNo. In overruled
// the audit log also says that there was an approval.
var asksOn = map[string][3]string{
	"decided elsewhere before the next poll":       {"expired_token", "not answered in time", "req-1"},
	"high risk: the second has approved elsewhere": {"expired_token", "not answered in time", "req-2"},
	"used up before the first poll":                {"authorization_pending", "", "req-1"},
}

const (
	lateNo    = "a rejection as it runs out is not one"
	overruled = "rejected as it was being approved elsewhere"
)

func TestAPushIsSentFollowedAndRecordedAsThePythonServerDoes(t *testing.T) {
	differ := 0
	for _, c := range vectors().Cases {
		if c.Name == lateNo {
			differ++
			continue
		}
		more, oneMore := asksOn[c.Name]
		if oneMore || c.Name == overruled {
			differ++
		}
		t.Run(c.Name, func(t *testing.T) {
			w := newWorld(t, c.Scopes, c.Details)
			w.seed(c.Seed)
			for i, step := range c.Steps {
				w.side.answers, w.side.sent, w.side.polls, w.side.before, w.waited = nil, nil, 0, nil, nil
				for range step.PendingFirst {
					w.side.answers = append(w.side.answers, code("authorization_pending"))
				}
				w.side.answers = append(w.side.answers, step.Answers...)
				polls := step.Polls
				if oneMore && i == len(c.Steps)-1 {
					w.side.answers = append(w.side.answers, code(more[0]))
					polls++
				}
				if step.Do == "send" {
					if step.At != nil {
						w.now = *step.At
					}
					if asked := w.Send(w.pending(step.Change)); asked != step.Asked {
						t.Errorf("step %d asked %d, want %d", i, asked, step.Asked)
					}
					same(t, "sent", decoded(w.side.sent), decoded(step.Sent))
				} else {
					w.side.before = func(poll int) {
						for _, happens := range step.Meanwhile {
							if read[int](happens[0]) == poll {
								w.seed(read[[][]json.RawMessage](happens[1]))
							}
						}
					}
					w.followNext()
					if w.side.polls != polls {
						t.Errorf("step %d polled %d times, want %d", i, w.side.polls, polls)
					}
					for _, sent := range w.side.sent {
						if step.Polls == 0 { // so what it would have sent is not recorded
							if id := sent[2].(map[string]any)["auth_req_id"]; id != more[2] {
								t.Errorf("asked after %v", id)
							}
							continue
						}
						same(t, "polled with", []any{sent}, step.Sent)
					}
					same(t, "waited", w.waited, step.Waited)
				}
				if len(w.side.answers) != 0 {
					t.Errorf("step %d left %d answers nobody asked for", i, len(w.side.answers))
				}
				if w.now != step.Ended {
					t.Errorf("step %d ended at %v, want %v", i, w.now, step.Ended)
				}
			}
			var audit [][]any
			for _, e := range must(w.state.AuditEntries("")) {
				audit = append(audit, []any{e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail})
			}
			want := c.Audit
			if c.Name == overruled {
				last := slices.Clone(want[len(want)-1])
				last[6] = strings.Replace(last[6].(string), "device;", "device, which overrules the approval the change had;", 1)
				want = append(slices.Clone(want[:len(want)-1]), last)
			}
			if more[1] != "" {
				if len(audit) != len(want)+1 || !strings.HasSuffix(audit[len(audit)-1][6].(string), more[1]) {
					t.Fatalf("no line says how the last push ended: %v", audit)
				}
				audit = audit[:len(audit)-1]
			}
			same(t, "the audit log", audit, want)
			left := map[string]recordedLeft{}
			for id := range c.Changes {
				p := w.pending(id)
				left[id] = recordedLeft{Approvals: append([]string{}, must(w.state.Approvals(id))...),
					ApprovedBy: p.ApprovedBy, TokenHash: p.TokenHash, TokenExpiresAt: p.TokenExpiresAt,
					Released: w.Released(p), UsedAt: p.UsedAt, Outcome: p.Outcome}
			}
			same(t, "the changes", left, c.Changes)
			until, held, err := w.state.HeldUntil("push:alice")
			if err != nil || held != (c.Held != nil) || (held && until != *c.Held) {
				t.Errorf("held until %v (%v), want %v", until, held, c.Held)
			}
			var reviews [][]any
			for _, r := range must(w.state.Reviews(0, "")) {
				reviews = append(reviews, []any{r.ChangeID, r.Operator, r.Channel, r.Risk, r.Words, r.ShownAt, r.DecidedAt})
			}
			same(t, "the reviews", reviews, c.Reviews)
			if len(w.asked) != len(w.jobs) {
				t.Errorf("%d operators are left marked as asked", len(w.asked))
			}
		})
	}
	if differ != len(asksOn)+2 {
		t.Errorf("%d recorded cases differ, want %d: a name is not one of a case", differ, len(asksOn)+2)
	}
}

// --- what the vectors cannot hold ----------------------------------------------------------

// proposed puts a state change into the store, with the fingerprint it would have.
func (w *world) proposed(changeID, user string) domain.PendingChange {
	w.t.Helper()
	state := "In Progress"
	p := domain.PendingChange{ChangeID: changeID, User: user, TicketNumber: "INC0010001", TicketSysID: "sys-1",
		TicketVersion: "v1", Change: domain.Change{State: &state}, CreatedAt: w.now, ExpiresAt: w.now + 600,
		Risk: domain.Normal, ApprovalsNeeded: 1}
	p.Fingerprint = domain.Fingerprint(p.User, p.TicketNumber, p.TicketVersion, p.Change, p.ApprovalsNeeded)
	if err := w.state.AddPending(p); err != nil {
		w.t.Fatal(err)
	}
	return p
}

func TestAnyOperatorMayBeDrawnAndTheOneWaitingComesFirst(t *testing.T) {
	w := newWorld(t, "alice herself, and two more", false)
	w.shuffle = New(Config{}).shuffle
	others := map[string]int{}
	for range 200 {
		for _, c := range []struct {
			user, risk string
			want       int
		}{{"alice", domain.Normal, 3}, {"alice", domain.High, 2}, {"bob", domain.Normal, 3}} {
			got := w.candidates(domain.PendingChange{User: c.user, Risk: c.risk})
			sorted := slices.Sorted(slices.Values(got))
			if len(got) != c.want || len(slices.Compact(sorted)) != c.want {
				t.Fatalf("for %s: %q", c.user, got)
			}
			if c.user == "alice" && (got[0] == "alice") != (c.risk != domain.High) {
				t.Fatalf("%s risk: %q", c.risk, got)
			}
			if c.user == "bob" {
				others[got[0]]++
			}
		}
	}
	if len(others) != 3 {
		t.Errorf("the first to be asked was always among %v", others)
	}
}

// broken is a store in which one operation fails.
type broken struct {
	ports.StateStore
	pending, held, count, audit, hold, shown, closing, approval error
	auditAfter, pendingAfter                                    int  // the audit entries and reads that still work
	passes                                                      int  // faults before it is well again, if not 0
	unsaid                                                      bool // it closes a change, and says that it failed
	faults                                                      int
}

// fails counts one more fault, and reports whether the store is still unwell.
func (b *broken) fails(fault error) bool {
	if fault == nil || (b.passes != 0 && b.faults == b.passes) {
		return false
	}
	b.faults++
	return true
}

func (b *broken) Pending(id string) (*domain.PendingChange, error) {
	if b.pending != nil {
		if b.pendingAfter--; b.pendingAfter < 0 && b.fails(b.pending) {
			return nil, b.pending
		}
	}
	return b.StateStore.Pending(id)
}

func (b *broken) HeldUntil(key string) (float64, bool, error) {
	if b.held != nil {
		return 0, false, b.held
	}
	return b.StateStore.HeldUntil(key)
}

func (b *broken) CountCalls(keys []ports.RateKey, start, forget float64) ([]int, error) {
	if b.count != nil {
		return nil, b.count
	}
	return b.StateStore.CountCalls(keys, start, forget)
}

func (b *broken) AppendAudit(at float64, session, user, tool, hash, outcome, detail string) (domain.AuditEntry, error) {
	if b.audit != nil {
		if b.auditAfter--; b.auditAfter < 0 && b.fails(b.audit) {
			return domain.AuditEntry{}, b.audit
		}
	}
	return b.StateStore.AppendAudit(at, session, user, tool, hash, outcome, detail)
}

func (b *broken) Hold(key string, until float64) error {
	if b.fails(b.hold) {
		return b.hold
	}
	return b.StateStore.Hold(key, until)
}

func (b *broken) NoteShown(id, operator, channel, risk string, words int, at float64) error {
	if b.fails(b.shown) {
		return b.shown
	}
	return b.StateStore.NoteShown(id, operator, channel, risk, words, at)
}

func (b *broken) CloseWith(id, outcome string, at float64) (bool, error) {
	if b.fails(b.closing) {
		if b.unsaid {
			must(b.StateStore.CloseWith(id, outcome, at))
		}
		return false, b.closing
	}
	return b.StateStore.CloseWith(id, outcome, at)
}

func (b *broken) AddApproval(id, fingerprint, approver string, at float64) (bool, []string, error) {
	if b.fails(b.approval) {
		return false, nil, b.approval
	}
	return b.StateStore.AddApproval(id, fingerprint, approver, at)
}

var errStore = errors.New("the store is unwell")

func TestAPushIsNotSentWhenTheStoreCannotSayItMayBe(t *testing.T) {
	for name, fault := range map[string]*broken{
		"whether pushes are paused": {held: errStore}, "how many were sent": {count: errStore},
	} {
		w := newWorld(t, "carol and dana", false)
		p := w.proposed("chg_1", "alice")
		fault.StateStore = w.state
		w.State = fault
		if got := w.Send(p); got != 0 || len(w.side.sent) != 0 || len(w.asked) != 0 {
			t.Errorf("%s: asked %d, sent %d, %d marked", name, got, len(w.side.sent), len(w.asked))
		}
		if !strings.Contains(w.log.String(), "push not sent") {
			t.Errorf("%s: nothing was logged", name)
		}
	}
}

// A push with no line in the audit log is not followed, so nothing can come of it.
func TestAPushThatCannotBeWrittenDownIsNotFollowed(t *testing.T) {
	w := newWorld(t, "carol and dana", false)
	p := w.proposed("chg_1", "alice")
	w.State = &broken{StateStore: w.state, audit: errStore}
	w.side.answers = [][]any{begun("req-1", ""), begun("req-2", "")}
	if got := w.Send(p); got != 0 || len(w.jobs) != 0 || len(w.asked) != 0 {
		t.Errorf("asked %d, following %d, %d marked", got, len(w.jobs), len(w.asked))
	}
	if len(w.side.sent) != 1 {
		t.Errorf("%d operators were asked with a store that is unwell", len(w.side.sent))
	}
	w.Close() // which would wait for ever for one left counted
}

// A rejection is recorded as far as it can be. A step that fails is tried again; one that
// goes on failing stops none of the rest, and the audit log claims nothing for it.
func TestARejectionIsNotLostToAFaultInOneOfItsSteps(t *testing.T) {
	const overrules = "rejected on their device, which overrules the approval the change had"
	const paused, whole = "; no pushes for 'alice' for 10 minutes", overrules + "; no pushes for 'alice' for 10 minutes"
	faults := map[string]struct {
		store broken
		says  string // the audit log, if it fails for good
	}{
		"the closing": {broken{closing: errStore}, "rejected on their device, but the change could not be closed" + paused},
		"what it had": {broken{pending: errStore, pendingAfter: 1}, "rejected on their device" + paused},
		"the pause":   {broken{hold: errStore}, overrules + "; pushes for 'alice' could not be paused"},
		"the review":  {broken{shown: errStore}, whole},
		"the log":     {broken{audit: errStore}, ""},
	}
	for name, c := range faults {
		for _, passes := range []int{1, 4, 0} {
			t.Run(fmt.Sprintf("%s, %d faults", name, passes), func(t *testing.T) {
				w := newWorld(t, "carol", false)
				p := w.proposed("chg_1", "alice")
				w.side.answers = [][]any{begun("req-1", ""), code("access_denied")}
				if w.Send(p) != 1 {
					t.Fatal("not sent")
				}
				must(w.state.Approve("chg_1", p.Fingerprint, "hash", w.now+300, "dana"))
				fault := c.store
				fault.StateStore, fault.passes = w.state, passes
				w.State = &fault
				rejectedAt := w.now + 5
				w.followNext()
				lasts := func(step error) bool { return step != nil && passes == 0 }
				after := w.pending("chg_1")
				if (after.UsedAt == nil) != lasts(fault.closing) {
					t.Errorf("closed: %v", after.UsedAt != nil)
				}
				if domain.WasRejected(after.Outcome) == lasts(fault.closing) {
					t.Errorf("rejected: %v", after.Outcome)
				}
				until, held, _ := w.state.HeldUntil("push:alice")
				if held == lasts(fault.hold) || (held && until != rejectedAt+afterRejectionSeconds) {
					t.Errorf("paused: %v until %v", held, until)
				}
				if shown := len(must(w.state.Reviews(0, "carol"))) == 1; shown == lasts(fault.shown) {
					t.Errorf("counted as shown: %v", shown)
				}
				says := []string{"push: chg_1: " + whole}
				if passes == 0 {
					says[0] = "push: chg_1: " + c.says
				}
				if lasts(fault.audit) {
					says = nil
				}
				same(t, "audited", w.audit("refused"), says)
				if logged := strings.Contains(w.log.String(), "following a push failed"); logged != (passes == 0) {
					t.Errorf("logged as failed: %v", logged)
				}
				same(t, "waited", w.waited, append([]float64{5}, []float64{1, 2, 4, 8}[:cmp.Or(passes, 4)]...))
				if len(w.asked) != 0 {
					t.Error("the operator is left marked as asked")
				}
			})
		}
	}
}

// Stopping waits for a rejection to be tried, and not for the time between tries.
func TestStoppingDoesNotCutARejectionShort(t *testing.T) {
	w := newWorld(t, "carol", false)
	p := w.proposed("chg_1", "alice")
	w.State = &broken{StateStore: w.state, closing: errStore, passes: storeTries - 1}
	w.wait = w.waitFor
	w.Close()
	began := time.Now()
	if err := w.reject(request{operator: "carol", shown: p}); err != nil || !domain.WasRejected(w.pending("chg_1").Outcome) {
		t.Errorf("%v, and the outcome is %v", err, w.pending("chg_1").Outcome)
	}
	if took := time.Since(began); took > 900*time.Millisecond {
		t.Errorf("it took %v", took)
	}
}

// slow is a store in which nothing works, and which takes ten seconds to say so each time.
type slow struct {
	ports.StateStore
	pass  func(seconds float64)
	tried []string
}

func (s *slow) fail(what string) error {
	s.pass(10)
	s.tried = append(s.tried, what)
	return errStore
}

func (s *slow) CloseWith(string, string, float64) (bool, error) { return false, s.fail("close") }
func (s *slow) Hold(string, float64) error                      { return s.fail("hold") }
func (s *slow) NoteShown(string, string, string, string, int, float64) error {
	return s.fail("shown")
}
func (s *slow) AppendAudit(float64, string, string, string, string, string, string) (domain.AuditEntry, error) {
	return domain.AuditEntry{}, s.fail("audit")
}

// A store that takes long to fail is not waited for once for every try of every step, and
// least of all by a server that is stopping. Each step still gets its one try.
func TestARejectionEndsInTimeWithAStoreThatIsSlowToFail(t *testing.T) {
	for _, c := range []struct {
		stopping bool
		tried    []string
		took     float64
	}{
		{true, []string{"close", "hold", "shown", "audit"}, 40},
		{false, []string{"close", "close", "close", "hold", "shown", "audit"}, 70},
	} {
		w := newWorld(t, "carol", false)
		p := w.proposed("chg_1", "alice")
		began := time.Unix(70, 0)
		other := began
		pass := func(seconds float64) { other = other.Add(time.Duration(seconds * float64(time.Second))) }
		w.Approvals.now = func() time.Time { return other }
		w.wait = func(seconds float64) bool {
			if !c.stopping {
				pass(seconds)
			}
			return c.stopping
		}
		store := &slow{StateStore: w.state, pass: pass}
		w.State = store
		if err := w.reject(request{operator: "carol", shown: p}); !errors.Is(err, errStore) {
			t.Errorf("it said %v", err)
		}
		same(t, "tried", store.tried, c.tried)
		if took := other.Sub(began).Seconds(); took < c.took || took > c.took+15 {
			t.Errorf("stopping %v: it took %v seconds", c.stopping, took)
		}
	}
}

// A store can close the change and lose the word of it, as a database can that fails over.
// The next try finds the change closed: by this no, and not by a commit.
func TestARejectionKnowsItsOwnClosing(t *testing.T) {
	const overrules, late = "device, which overrules the approval the change had;", "device after the change was committed or closed;"
	for name, c := range map[string]struct {
		store     broken
		unread    bool // from then on
		committed bool
		says      string
	}{
		"closed, and it was not said":     {broken{closing: errStore, passes: 1, unsaid: true}, false, false, overrules},
		"a fault, and a commit was first": {broken{closing: errStore, passes: 1}, false, true, late},
		"closed, and no way to tell": {broken{closing: errStore, unsaid: true, pending: errStore, pendingAfter: 1}, true, false,
			"device, but whether that closed the change is not known;"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "carol", false)
			p := w.proposed("chg_1", "alice")
			w.side.answers = [][]any{begun("req-1", ""), code("access_denied")}
			if w.Send(p) != 1 {
				t.Fatal("not sent")
			}
			must(w.state.Approve("chg_1", p.Fingerprint, "hash", w.now+300, "dana"))
			fault := c.store
			fault.StateStore = w.state
			w.State = &fault
			if c.unread {
				w.State = &unreadable{broken: &fault}
			}
			w.side.before = func(int) {
				if c.committed {
					must(w.state.MarkUsed("chg_1", w.now))
				}
			}
			w.followNext()
			if said := w.audit("refused"); len(said) != 1 || !strings.Contains(said[0], c.says) {
				t.Errorf("audited %q", said)
			}
			if after := w.pending("chg_1"); domain.WasRejected(after.Outcome) == c.committed || after.UsedAt == nil {
				t.Errorf("rejected %v", domain.WasRejected(after.Outcome))
			}
		})
	}
}

// unreadable is a store that closes a change without saying so the first time, and in which
// the change cannot be read after that.
type unreadable struct {
	*broken
	closed int
}

func (u *unreadable) CloseWith(id, outcome string, at float64) (bool, error) {
	if u.closed++; u.closed == 1 {
		return u.broken.CloseWith(id, outcome, at)
	}
	return u.StateStore.CloseWith(id, outcome, at)
}

// The provider gives an answer once. What the store misses of it at first is not lost.
func TestAnAnswerIsNotLostToAPassingFault(t *testing.T) {
	const elsewhere = "it is for someone other than the person asked"
	for name, c := range map[string]struct {
		store    broken
		answer   []any
		outcome  string // the audit line it ends with
		approved bool
		logged   string
	}{
		"a yes, and a read":           {broken{pending: errStore, pendingAfter: 1}, approvedBy("carol"), "approved", true, ""},
		"a yes, and a write":          {broken{approval: errStore}, approvedBy("carol"), "approved", true, ""},
		"a yes, and it is half done":  {broken{audit: errStore}, approvedBy("carol"), "", true, "following a push failed"},
		"someone else's, and the log": {broken{audit: errStore}, approvedBy("dana"), "refused", false, elsewhere},
		"it ran out, and the log":     {broken{audit: errStore}, code("expired_token"), "push-expired", false, ""},
		"a refusal, and the log":      {broken{audit: errStore}, code("invalid_grant"), "push-failed", false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "carol", false)
			p := w.proposed("chg_1", "alice")
			w.side.answers = [][]any{begun("req-1", ""), c.answer}
			if w.Send(p) != 1 {
				t.Fatal("not sent")
			}
			fault := c.store
			fault.StateStore, fault.passes = w.state, 1
			w.State = &fault
			w.followNext()
			if after := w.pending("chg_1"); w.Released(after) != c.approved {
				t.Errorf("approved: %v", after.TokenHash != nil)
			}
			if entries := must(w.state.AuditEntries("")); (c.outcome != "" && entries[len(entries)-1].Outcome != c.outcome) ||
				(c.outcome == "" && len(entries) != 1) {
				t.Errorf("audited %+v", entries)
			}
			if !strings.Contains(w.log.String(), c.logged) || strings.Contains(w.log.String(), "following a push failed") != (c.outcome == "") {
				t.Errorf("logged %s", w.log)
			}
		})
	}
}

// The operator's yes is to what their phone showed. Whoever can write the store can give a
// change another state and the fingerprint that fits it, while the phone is asking.
func TestAChangeAlteredWhileThePhoneAsksIsNotApproved(t *testing.T) {
	w := newWorld(t, "carol", false)
	p := w.proposed("chg_1", "alice")
	w.side.answers = [][]any{begun("req-1", ""), approvedBy("carol")}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	closed := "Closed"
	altered := domain.Fingerprint(p.User, p.TicketNumber, p.TicketVersion, domain.Change{State: &closed}, 1)
	db := must(sql.Open("sqlite", w.path))
	defer func() { _ = db.Close() }()
	must(db.Exec("UPDATE pending SET state = ?, fingerprint = ? WHERE change_id = 'chg_1'", closed, altered))
	w.followNext()
	after := w.pending("chg_1")
	if *after.Change.State != closed || after.Fingerprint != altered {
		t.Fatal("the change was not altered")
	}
	if after.TokenHash != nil || len(must(w.state.Approvals("chg_1"))) != 0 || w.Released(after) {
		t.Error("a change nobody was shown is approved")
	}
	if len(w.audit("refused")) != 1 || !strings.Contains(w.log.String(), "push approval not recorded") {
		t.Errorf("audited %q, logged %s", w.audit("refused"), w.log)
	}
}

// A commit that has begun when the no arrives keeps its own outcome, which it has yet to
// write: the ticket may have been changed by it.
func TestARejectionDoesNotSpeakForACommitUnderWay(t *testing.T) {
	w := newWorld(t, "carol", false)
	p := w.proposed("chg_1", "alice")
	w.side.answers = [][]any{begun("req-1", ""), code("access_denied")}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	w.side.before = func(int) {
		if !must(w.state.MarkUsed("chg_1", w.now)) {
			t.Error("not claimed")
		}
	}
	w.followNext()
	if after := w.pending("chg_1"); after.Outcome != nil {
		t.Errorf("its outcome is %q", *after.Outcome)
	}
	if _, held, _ := w.state.HeldUntil("push:alice"); !held {
		t.Error("the rejection does not pause pushes")
	}
}

// Who completes an approval elsewhere does not outvote a no given on a device: the device is
// asked until the change is committed, and then once more.
func TestANoCountsUntilTheChangeIsCommitted(t *testing.T) {
	const pending, no = "authorization_pending", "access_denied"
	unwell, written := said(503, ""), domain.KeptResult(domain.Object{{Key: "written", Value: true}})
	const overrules = "rejected on their device, which overrules the approval the change had; no pushes for 'alice' for 10 minutes"
	const tooLate = "rejected on their device after the change was committed or closed; no pushes for 'alice' for 10 minutes"
	const notValid = "the ID token is not valid, or is for someone other than the person asked"
	const ranOut, givenUp = "not answered in time", "given up: the authorization server answered "
	for _, c := range []struct {
		name    string
		commit  bool // it was committed as well
		answers [][]any
		waited  []float64
		audited []string // after push-sent
		again   int      // faults it was asked past, each of them logged
		logged  string
	}{
		{"a no", false, [][]any{code(no)}, []float64{5, 5}, []string{"refused", overrules}, 0, ""},
		{"a no after a while", false, [][]any{code(pending), code(pending), code(pending), code(no)}, []float64{5, 5, 5, 5, 5}, []string{"refused", overrules}, 0, ""},
		{"a fault, then a no", false, [][]any{unwell, code(no)}, []float64{5, 5, 5}, []string{"refused", overrules}, 1, ""},
		{"asked too soon, then a no", false, [][]any{code("slow_down"), code(no)}, []float64{5, 5, 10}, []string{"refused", overrules}, 0, ""},
		{"a yes", false, [][]any{approvedBy("carol")}, []float64{5, 5}, nil, 0, "push approval not needed"},
		{"a yes from someone else", false, [][]any{approvedBy("dana")}, []float64{5, 5}, []string{"refused", notValid}, 0, ""},
		{"a yes that proves nothing", false, [][]any{approvedBy("nobody")}, []float64{5, 5}, []string{"refused", notValid}, 0, "an ID token was refused"},
		{"it ran out", false, [][]any{code(pending), code("expired_token")}, []float64{5, 5, 5}, []string{"push-expired", ranOut}, 0, ""},
		{"nothing but faults", false, [][]any{unwell, unwell, unwell}, []float64{5, 5, 5, 5}, []string{"push-failed", givenUp + "503 (no error code)"}, 2, "push given up"},
		{"a refusal", false, [][]any{code("invalid_grant")}, []float64{5, 5}, []string{"push-failed", givenUp + "400 (invalid_grant)"}, 0, "push given up"},
		{"committed, and a no", true, [][]any{code(no)}, []float64{5, 5}, []string{"refused", tooLate}, 0, ""},
		{"committed, and no answer yet", true, [][]any{code(pending)}, []float64{5, 5}, nil, 0, "a push was let go"},
		{"committed, a fault, then a no", true, [][]any{unwell, code(no)}, []float64{5, 5, 5}, []string{"refused", tooLate}, 1, ""},
		{"committed, asked too soon, then a no", true, [][]any{code("slow_down"), code(no)}, []float64{5, 5, 10}, []string{"refused", tooLate}, 0, ""},
		{"committed, and a yes from someone else", true, [][]any{approvedBy("dana")}, []float64{5, 5}, []string{"refused", notValid}, 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, "carol", false)
			p := w.proposed("chg_1", "alice")
			w.side.answers = append([][]any{begun("req-1", ""), code(pending)}, c.answers...)
			if w.Send(p) != 1 {
				t.Fatal("not sent")
			}
			hash := domain.HashToken("the page's token", p.Fingerprint)
			w.side.before = func(poll int) {
				if poll != 0 {
					return
				}
				must(w.state.Approve("chg_1", p.Fingerprint, hash, w.now+300, "dana"))
				if c.commit {
					must(w.state.MarkUsed("chg_1", w.now))
					must(w.state.RecordOutcome("chg_1", written))
				}
			}
			w.followNext()
			after, rejected := w.pending("chg_1"), slices.Contains(c.audited, overrules)
			if domain.WasRejected(after.Outcome) != rejected || (after.UsedAt != nil) != (rejected || c.commit) {
				t.Errorf("rejected %v, closed %v", domain.WasRejected(after.Outcome), after.UsedAt != nil)
			}
			if c.commit && *after.Outcome != written {
				t.Errorf("the commit's outcome is now %q", *after.Outcome)
			}
			no := rejected || slices.Contains(c.audited, tooLate)
			if _, held, _ := w.state.HeldUntil("push:alice"); held != no {
				t.Errorf("paused %v", held)
			}
			// The operator was asked about a change still open, and did not approve it.
			if shown := len(must(w.state.Reviews(0, "carol"))) == 1; shown != no {
				t.Errorf("counted as shown: %v", shown)
			}
			var audited []string
			for _, e := range must(w.state.AuditEntries(""))[1:] {
				audited = append(audited, e.Outcome, strings.TrimPrefix(e.Detail, "push: chg_1: "))
			}
			same(t, "audited", audited, c.audited)
			if again := strings.Count(w.log.String(), "will be again"); again != c.again {
				t.Errorf("%d faults logged, want %d: %s", again, c.again, w.log)
			}
			if !strings.Contains(w.log.String(), c.logged) {
				t.Errorf("logged %s", w.log)
			}
			if *after.TokenHash != hash || *after.ApprovedBy != "dana" || len(must(w.state.Approvals("chg_1"))) != 0 {
				t.Error("the approval given elsewhere is not as it was")
			}
			same(t, "waited", w.waited, c.waited)
			if len(w.side.answers) != 0 || len(w.asked) != 0 {
				t.Errorf("%d answers left, %d operators marked", len(w.side.answers), len(w.asked))
			}
		})
	}
}

// The provider can take ten seconds to answer. An approval given meanwhile is overruled too,
// and the audit log says so.
func TestANoOverrulesAnApprovalGivenWhileTheDeviceIsAsked(t *testing.T) {
	w := newWorld(t, "carol", false)
	p := w.proposed("chg_1", "alice")
	w.side.answers = [][]any{begun("req-1", ""), code("access_denied")}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	w.side.before = func(int) { must(w.state.Approve("chg_1", p.Fingerprint, "hash", w.now+300, "dana")) }
	w.followNext()
	if said := w.audit("refused"); !domain.WasRejected(w.pending("chg_1").Outcome) || len(said) != 1 ||
		!strings.Contains(said[0], "device, which overrules the approval the change had;") {
		t.Errorf("audited %q", said)
	}
}

// An approval that has expired can no longer be committed, so a no overrules nothing.
func TestANoDoesNotOverruleAnApprovalThatHasExpired(t *testing.T) {
	for left, overrules := range map[float64]bool{4: false, 5: false, 6: true} {
		w := newWorld(t, "carol", false)
		p := w.proposed("chg_1", "alice")
		w.side.answers = [][]any{begun("req-1", ""), code("access_denied")}
		if w.Send(p) != 1 {
			t.Fatal("not sent")
		}
		must(w.state.Approve("chg_1", p.Fingerprint, "hash", w.now+left, "dana"))
		w.followNext()
		if said := w.audit("refused"); !domain.WasRejected(w.pending("chg_1").Outcome) || len(said) != 1 ||
			strings.Contains(said[0], "overrules") != overrules {
			t.Errorf("%v seconds: audited %q", left, said)
		}
	}
}

// Nothing is left to learn from a device once another operator's no has closed the change, or
// once the time to answer is over: what comes then may be about a request nobody answered.
func TestADeviceIsNotAskedAgainForNothing(t *testing.T) {
	for name, c := range map[string]struct {
		happens func(w *world, p domain.PendingChange)
		expired int
	}{
		"another operator rejected it": {func(w *world, _ domain.PendingChange) {
			must(w.state.MarkUsed("chg_1", w.now))
			must(w.state.RecordOutcome("chg_1", domain.KeptRefusal(domain.Rejected)))
		}, 0},
		"approved elsewhere, and the time is over": {func(w *world, p domain.PendingChange) {
			must(w.state.Approve("chg_1", p.Fingerprint, "hash", w.now+300, "dana"))
			w.now += 290
		}, 1},
		"it is no longer kept": {func(w *world, p domain.PendingChange) {
			if err := w.state.PurgePending(p.ExpiresAt + 1); err != nil {
				panic(err)
			}
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "carol", false)
			p := w.proposed("chg_1", "alice")
			w.side.answers = [][]any{begun("req-1", ""), code("authorization_pending")}
			if w.Send(p) != 1 {
				t.Fatal("not sent")
			}
			w.side.before = func(int) { c.happens(w, p) }
			w.followNext()
			if entries := must(w.state.AuditEntries("")); w.side.polls != 1 || len(entries) != 1+c.expired ||
				len(w.audit("push-expired")) != c.expired || len(w.asked) != 0 || strings.Contains(w.log.String(), "failed") ||
				strings.Contains(w.log.String(), "a push was let go") == (c.expired == 1) {
				t.Errorf("%d polls, %d audit entries, logged %s", w.side.polls, len(entries), w.log)
			}
		})
	}
}

// The provider's time to answer begins when it receives the request, so no earlier than this
// server's, or a little earlier if its clocks differ or count in whole seconds. An
// access_denied that is back before that can have ended is not about its end; after it, some
// providers say the same of a request that nobody answered.
func TestANoCountsUntilTheTimeToAnswerIsOver(t *testing.T) {
	for _, c := range []struct {
		name     string
		interval string
		first    int     // polls that find no answer
		takes    float64 // seconds the last answer takes to come
		decided  bool    // elsewhere, before the last poll
		rejected bool
	}{
		{"at the last poll", "5", 58, 0, false, true},
		{"at the last poll, back just in time", "5", 58, 1.9, false, true},
		{"at the last poll, back in the last seconds", "5", 58, 2, false, false},
		{"at the last poll, back too late", "5", 58, 9, false, false},
		{"at the last poll, after it was decided", "5", 58, 1.9, true, true},
		{"back too late, after it was decided", "5", 58, 2, true, false},
		{"with an interval of half the time", "150", 0, 0, false, true},
		{"with an interval of most of it", "296", 0, 0, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, "carol", false)
			p := w.proposed("chg_1", "alice")
			w.side.answers = [][]any{said(200, `{"auth_req_id":"r","expires_in":300,"interval":`+c.interval+`}`)}
			for range c.first {
				w.side.answers = append(w.side.answers, code("authorization_pending"))
			}
			w.side.answers = append(w.side.answers, code("access_denied"))
			if w.Send(p) != 1 {
				t.Fatal("not sent")
			}
			w.side.before = func(poll int) {
				if poll == c.first-1 && c.decided {
					must(w.state.Approve("chg_1", p.Fingerprint, "hash", w.now+300, "dana"))
				}
				if poll == c.first {
					w.now += c.takes
				}
			}
			w.followNext()
			after := w.pending("chg_1")
			if domain.WasRejected(after.Outcome) != c.rejected || (after.UsedAt != nil) != c.rejected {
				t.Errorf("rejected %v, closed %v", domain.WasRejected(after.Outcome), after.UsedAt != nil)
			}
			_, held, _ := w.state.HeldUntil("push:alice")
			if held != c.rejected || (len(w.audit("refused")) == 1) != c.rejected ||
				(len(w.audit("push-expired")) == 1) == c.rejected {
				t.Errorf("paused %v, refused %q, expired %q", held, w.audit("refused"), w.audit("push-expired"))
			}
			if w.side.polls != c.first+1 || len(w.asked) != 0 {
				t.Errorf("%d polls, %d operators marked", w.side.polls, len(w.asked))
			}
		})
	}
}

// This server's time runs from before it asks: were it to run from the answer, a provider's
// request would end first, and its access_denied for one nobody answered would count.
func TestTheTimeToAnswerRunsFromBeforeTheProviderIsAsked(t *testing.T) {
	w := newWorld(t, "carol", false)
	p := w.proposed("chg_1", "alice")
	w.side.answers = [][]any{said(200, `{"auth_req_id":"r","expires_in":300,"interval":146}`),
		code("authorization_pending"), code("access_denied")}
	w.side.starts = func() { w.now += 8 }
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	w.followNext() // 8 and twice 146 seconds: 300 since it was asked, 292 since it answered
	if after := w.pending("chg_1"); after.UsedAt != nil || w.side.polls != 1 || len(w.audit("push-expired")) != 1 {
		t.Errorf("closed %v, %d polls, %q", after.UsedAt != nil, w.side.polls, w.audit("push-expired"))
	}
}

// Set back while a push waits, the server's clock would leave time on a push that the
// provider has ended, and its access_denied for one nobody answered would count.
func TestAClockThatIsSetGivesAPushNoMoreTime(t *testing.T) {
	for _, c := range []struct {
		name     string
		set      float64 // seconds, at the second poll
		first    int     // polls that find no answer
		sleeps   bool    // the machine, so that the other clock stands still
		polls    int
		rejected bool
		takes    float64 // seconds the no takes to come
		sending  float64 // seconds the provider takes to take the push on
	}{
		{"not set", 0, 58, false, 59, true, 0, 0},
		{"back, and a no in time", -200, 58, false, 59, true, 0, 0},
		{"back, and a no that is back too late", -200, 58, false, 59, false, 2, 0},
		{"back, and nothing until the provider ended it", -200, 59, false, 59, false, 0, 0},
		{"back by an hour", -3600, 59, false, 59, false, 0, 0},
		{"back, and the push was slow to send", -200, 57, false, 58, true, 0, 5},
		{"back, and the push was slow to send, and the no comes too late", -200, 58, false, 58, false, 0, 5},
		{"forward", 200, 59, false, 19, false, 0, 0},
		{"the machine sleeps", 0, 59, true, 59, false, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, "carol", false)
			other, advance := time.Unix(70, 0), w.wait
			pass := func(seconds float64) { other = other.Add(time.Duration(seconds * float64(time.Second))) }
			w.Approvals.now = func() time.Time { return other }
			w.wait = func(seconds float64) bool {
				if !c.sleeps {
					pass(seconds)
				}
				return advance(seconds)
			}
			w.side.starts = func() { w.now += c.sending; pass(c.sending) }
			p := w.proposed("chg_1", "alice")
			w.side.answers = [][]any{begun("req-1", "")}
			for range c.first {
				w.side.answers = append(w.side.answers, code("authorization_pending"))
			}
			w.side.answers = append(w.side.answers, code("access_denied"))
			if w.Send(p) != 1 {
				t.Fatal("not sent")
			}
			w.side.before = func(poll int) {
				if poll == 1 {
					w.now += c.set
				}
				if poll == c.first {
					w.now += c.takes
					pass(c.takes)
				}
			}
			w.followNext()
			if after := w.pending("chg_1"); domain.WasRejected(after.Outcome) != c.rejected || w.side.polls != c.polls ||
				(len(w.audit("push-expired")) == 1) == c.rejected {
				t.Errorf("rejected %v after %d polls, %q", domain.WasRejected(after.Outcome), w.side.polls, w.audit("push-expired"))
			}
		})
	}
	// Outside a test it is Go's own, whose readings hold one that nobody can set.
	p := New(Config{})
	if reflect.ValueOf(p.now).Pointer() != reflect.ValueOf(time.Now).Pointer() || !strings.Contains(p.now().String(), " m=") {
		t.Error("the time between two moments is taken from a clock that can be set")
	}
}

// A push the provider gives no time for ends at once, and is written down once.
func TestAPushWithNoTimeToAnswerIsNotAskedAfter(t *testing.T) {
	for _, lifetime := range []string{"0", "-1", "5"} {
		w := newWorld(t, "carol", false)
		p := w.proposed("chg_1", "alice")
		w.side.answers = [][]any{said(200, `{"auth_req_id":"r","expires_in":`+lifetime+`,"interval":5}`)}
		if w.Send(p) != 1 {
			t.Fatal("not sent")
		}
		w.followNext()
		if w.side.polls != 0 || len(w.audit("push-expired")) != 1 || len(w.audit("refused")) != 0 || len(w.asked) != 0 {
			t.Errorf("%s seconds: %d polls, %q, %q", lifetime, w.side.polls, w.audit("push-expired"), w.audit("refused"))
		}
	}
}

// Asking on ends with the push, however often the provider says to slow down, and each time
// is asked later than the one before.
func TestAskingOnEndsWithThePush(t *testing.T) {
	w := newWorld(t, "carol", false)
	p := w.proposed("chg_1", "alice")
	w.side.empty = func() [][]any { return [][]any{code("slow_down")} }
	w.side.answers = [][]any{begun("req-1", "")}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	must(w.state.Approve("chg_1", p.Fingerprint, "hash", w.now+300, "dana"))
	w.followNext()
	same(t, "waited", w.waited, []float64{5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55})
	if w.side.polls != 10 || len(must(w.state.AuditEntries(""))) != 2 || len(w.audit("push-expired")) != 1 || len(w.asked) != 0 {
		t.Errorf("%d polls, %d audit entries, %d marked", w.side.polls, len(must(w.state.AuditEntries(""))), len(w.asked))
	}
}

// A read that fails costs the provider nothing, so the change is read until the push is over.
// Faults of the store and of the provider do not add up.
func TestAChangeThatCannotBeReadIsReadAgain(t *testing.T) {
	const no, unwell = "access_denied", 503
	for _, c := range []struct {
		name     string
		interval string
		passes   int
		answers  [][]any
		polls    int
		lasted   float64
	}{
		{"once", "5", 1, [][]any{code(no)}, 1, 10},
		{"for half a minute", "5", 6, [][]any{code(no)}, 1, 35},
		{"twice, and then two faults of the provider", "5", 2, [][]any{said(unwell, ""), said(unwell, ""), code(no)}, 3, 25},
		{"to the end", "5", 0, nil, 0, 300},
		{"to the end, with a long interval", "150", 0, nil, 0, 300},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, "carol", false)
			p, sentAt := w.proposed("chg_1", "alice"), w.now
			w.side.answers = append([][]any{said(200, `{"auth_req_id":"r","expires_in":300,"interval":`+c.interval+`}`)}, c.answers...)
			if w.Send(p) != 1 {
				t.Fatal("not sent")
			}
			w.State = &broken{StateStore: w.state, pending: errStore, passes: c.passes}
			w.followNext()
			if w.side.polls != c.polls || domain.WasRejected(w.pending("chg_1").Outcome) != (c.polls > 0) || len(w.asked) != 0 {
				t.Errorf("%d polls, %d marked: %s", w.side.polls, len(w.asked), w.log)
			}
			if w.now-sentAt != c.lasted {
				t.Errorf("it lasted %v seconds", w.now-sentAt)
			}
			if failed := w.audit("push-failed"); (len(failed) == 1 && strings.HasSuffix(failed[0], "given up: the state store cannot be read")) != (c.polls == 0) {
				t.Errorf("audited %q", failed)
			}
			if again := strings.Count(w.log.String(), "could not be read, and will be again"); c.passes > 0 && again != c.passes {
				t.Errorf("%d logged", again)
			}
			if strings.Contains(w.log.String(), "following a push failed") != (c.polls == 0) {
				t.Errorf("logged %s", w.log)
			}
		})
	}
}

// An ID token holds nothing of the change. It answers this request because the provider gives
// it for this request's id, and because it was made since.
func TestAnIDTokenIsCheckedAgainstWhenItsOperatorWasAsked(t *testing.T) {
	w := newWorld(t, "carol", false)
	p := w.proposed("chg_1", "alice")
	sentAt, checked := w.now, 0.0
	w.Verify = func(_ string, asked float64) (string, error) {
		checked = asked
		return "", errors.New("it was issued before the person was asked")
	}
	w.side.answers = [][]any{begun("req-1", ""), code("authorization_pending"), approvedBy("carol")}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	w.followNext()
	if checked != sentAt || w.now == sentAt {
		t.Errorf("checked against %v, asked at %v", checked, sentAt)
	}
	if w.pending("chg_1").TokenHash != nil || len(w.audit("refused")) != 1 {
		t.Errorf("approved, or not audited: %q", w.audit("refused"))
	}
}

// The limits and the pause are in the state store, so neither another server process nor a
// restart begins them anew. Only the push that awaits an answer is known to one process.
func TestTheLimitsAndThePauseOutliveAProcessAndAreSharedByAll(t *testing.T) {
	w := newWorld(t, "carol", false)
	another := func() *Approvals { // on its own connection to the same store
		state := must(sqlite.Open(w.path))
		t.Cleanup(func() { _ = state.Close() })
		config := w.Config
		config.State = state
		made := New(config)
		made.spawn = w.spawn
		return made
	}
	w.now -= math.Mod(w.now, 60)
	w.side.empty = func() [][]any { return [][]any{begun("req", "")} }
	sent := 0
	for i := range 6 {
		sent += another().Send(w.proposed("chg_"+strings.Repeat("x", i+1), "alice"))
	}
	if sent != perOperatorAMinute {
		t.Errorf("six processes sent one operator %d pushes in a minute", sent)
	}
	w.now += 60
	w.side.empty = nil
	w.side.answers = [][]any{begun("req", ""), code("access_denied")}
	w.jobs = nil
	if another().Send(w.proposed("chg_no", "alice")) != 1 {
		t.Fatal("not sent")
	}
	w.wait(5)
	first := another()
	first.wait = w.wait
	if err := first.reject(request{operator: "carol", shown: w.pending("chg_no")}); err != nil {
		t.Fatal(err)
	}
	asked := len(w.side.sent)
	w.now += afterRejectionSeconds - 1
	if another().Send(w.proposed("chg_paused", "alice")) != 0 || len(w.side.sent) != asked {
		t.Error("a new process pushes during the pause")
	}
	w.now++
	w.side.answers = [][]any{begun("req", "")}
	if another().Send(w.proposed("chg_after", "alice")) != 1 {
		t.Error("the pause does not end")
	}
}

// The longest note there can be, in the characters that take most room, is still a request
// of an ordinary size, and it is sent whole.
func TestTheLargestChangeIsAnOrdinaryRequest(t *testing.T) {
	w := newWorld(t, "carol", true)
	p := w.proposed("chg_1", "alice")
	note := strings.Repeat("\U0001F512", domain.MaxNoteChars)
	p.Change.WorkNote = &note
	w.side.answers = [][]any{said(413, "too large"), begun("req-1", "")}
	if w.Send(p) != 0 || len(w.audit("push-failed")) != 1 ||
		!strings.Contains(w.audit("push-failed")[0], "answered 413 (no error code)") {
		t.Errorf("a refusal for its length: %q", w.audit("push-failed"))
	}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	form := url.Values{}
	for name, value := range w.side.sent[1][2].(map[string]any) {
		form.Set(name, value.(string))
	}
	if !strings.Contains(string(must(json.Marshal(decoded(w.side.sent[1:])))), note) {
		t.Error("the note was not sent whole")
	}
	if size := len(form.Encode()); size > 64<<10 {
		t.Errorf("%d bytes", size)
	} else {
		t.Logf("%d bytes", size)
	}
}

func TestAPanicWhileFollowingIsLoggedWithoutWhatItSaid(t *testing.T) {
	w := newWorld(t, "carol", false)
	p := w.proposed("chg_1", "alice")
	w.side.answers = [][]any{begun("req-1", ""), approvedBy("carol")}
	w.Verify = func(string, float64) (string, error) { panic("holding a secret note") }
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	w.followNext()
	if said := w.log.String(); !strings.Contains(said, "following a push failed") || strings.Contains(said, "note") {
		t.Errorf("logged %s", said)
	}
	if len(w.asked) != 0 || w.pending("chg_1").TokenHash != nil {
		t.Error("the operator is left marked, or the change approved")
	}
	w.Close()
}

// The Python server would wait for as long as it is told to. No poll could come in time,
// and the operator could be asked nothing else until then.
func TestAnIntervalLongerThanAnyPushEndsWithThePush(t *testing.T) {
	for _, interval := range []string{"301", "86400", "1" + strings.Repeat("0", 400)} {
		w := newWorld(t, "carol", false)
		p := w.proposed("chg_1", "alice")
		w.side.answers = [][]any{said(200, `{"auth_req_id":"r","expires_in":9999,"interval":`+interval+`}`)}
		if w.Send(p) != 1 {
			t.Fatal("not sent")
		}
		w.followNext()
		if !reflect.DeepEqual(w.waited, []float64{300}) || w.side.polls != 0 || len(w.audit("push-expired")) != 1 {
			t.Errorf("an interval of %.8s: waited %v, %d polls, %q", interval, w.waited, w.side.polls, w.audit("push-expired"))
		}
	}
}

func TestNothingLoggedHoldsTheSecretOrATokenOrTheNote(t *testing.T) {
	w := newWorld(t, "carol", true)
	w.side.empty = func() [][]any { return [][]any{approvedBy("nobody")} }
	note := "a note of confidence"
	p := w.proposed("chg_1", "alice")
	p.Change.WorkNote = &note
	w.side.answers = [][]any{begun("req-hidden", "")}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	w.followNext()
	w.side.answers = [][]any{code("invalid_request")}
	w.Send(p)
	said := w.log.String()
	if strings.Count(said, "\n") != 2 {
		t.Errorf("logged %s", said)
	}
	for _, hidden := range []string{vectors().ClientKey, "id-token", "req-hidden", note, "example.test"} {
		if strings.Contains(said, hidden) {
			t.Errorf("the log holds %q", hidden)
		}
	}
}

// --- in its own goroutines -----------------------------------------------------------------

// running is a world that follows in the background, waiting a moment for each interval.
func running(t *testing.T) *world {
	w := newWorld(t, "carol and dana", false)
	fresh := New(w.Config)
	fresh.wait = func(float64) bool { return fresh.waitFor(0.001) }
	fresh.Clock = func() float64 { return 1_766_300_000 }
	w.Approvals = fresh
	return w
}

func TestStoppingTheServerStopsFollowing(t *testing.T) {
	w := running(t)
	w.wait = w.waitFor // five seconds, which nobody waits for
	p := w.proposed("chg_1", "alice")
	w.side.answers = [][]any{begun("req-1", "")}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	started := time.Now()
	w.Close()
	w.Close() // twice is no different
	if waited := time.Since(started); waited > 3*time.Second {
		t.Errorf("stopping took %v", waited)
	}
	if w.side.polls != 0 || w.pending("chg_1").TokenHash != nil {
		t.Error("something came of a push nobody answered")
	}
	if w.Send(w.proposed("chg_2", "alice")) != 0 || len(w.side.sent) != 1 {
		t.Error("a server that has stopped still pushes")
	}
}

// The state is closed after this, so nothing may be using it by then.
func TestStoppingWaitsForThePollUnderWay(t *testing.T) {
	w := running(t)
	p := w.proposed("chg_1", "alice")
	polling, let := make(chan struct{}), make(chan struct{})
	w.side.answers = [][]any{begun("req-1", ""), approvedBy("carol")}
	w.side.before = func(int) {
		close(polling)
		<-let
	}
	w.shuffle = slices.Sort[[]string]
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	<-polling
	stopped := make(chan struct{})
	go func() {
		w.Close()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Error("stopped with a poll under way")
	case <-time.After(100 * time.Millisecond):
	}
	close(let)
	<-stopped
	if !w.Released(w.pending("chg_1")) { // answered before the end, so written down by the end
		t.Error("the answer that came is lost")
	}
}

// Many previews at once: no operator has two pushes, and the limits hold.
func TestPreviewsAtTheSameMomentAskEachOperatorOnce(t *testing.T) {
	w := running(t)
	defer w.Close()
	w.side.empty = func() [][]any { return [][]any{begun("req", "")} } // an answer to a poll is nonsense
	w.wait = w.waitFor
	var changes []domain.PendingChange
	for i := range 20 {
		changes = append(changes, w.proposed("chg_"+strings.Repeat("x", i+1), "alice"))
	}
	var group sync.WaitGroup
	asked := make([]int, len(changes))
	for i, p := range changes {
		group.Go(func() { asked[i] = w.Send(p) })
	}
	group.Wait()
	total := 0
	for _, n := range asked {
		total += n
	}
	if total != 2 || len(w.side.sent) != 2 {
		t.Errorf("%d pushes counted and %d sent, for two operators", total, len(w.side.sent))
	}
}

func TestTheWholeWayInTheBackground(t *testing.T) {
	w := running(t)
	p := w.proposed("chg_1", "alice")
	w.shuffle = slices.Sort[[]string]
	w.side.answers = [][]any{begun("req-1", ""), code("authorization_pending"), approvedBy("carol")}
	if w.Send(p) != 1 {
		t.Fatal("not sent")
	}
	for deadline := time.Now().Add(10 * time.Second); w.pending("chg_1").TokenHash == nil; {
		if time.Now().After(deadline) {
			t.Fatal("the approval was not recorded")
		}
		time.Sleep(time.Millisecond)
	}
	w.Close()
	if !w.Released(w.pending("chg_1")) {
		t.Error("approved, and not released")
	}
	// Another secret's server did not release it, and one altered since is not released.
	other := New(Config{Settings: ciba.Settings{ClientSecret: "another"}})
	altered := w.pending("chg_1")
	altered.Fingerprint = strings.Repeat("0", 64)
	if other.Released(w.pending("chg_1")) || w.Released(altered) {
		t.Error("taken for a change this server released")
	}
}
