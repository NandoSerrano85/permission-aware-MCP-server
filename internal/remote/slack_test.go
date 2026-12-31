package remote_test

// Approving in Slack, as tests/test_slack.py tests the Python server's. What the Python
// server's endpoint answered, and what it then sent to Slack, is replayed from
// evals/vectors.json; what a replay cannot show has tests of its own below. Slack is a
// stand-in that records what it is sent: no test here reaches the network.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/slack"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const (
	slackBot     = "xoxb-test-token"
	slackSigning = "slack-signing-secret-for-tests"
	slackTeam    = "T0TEAM001"
	slackChannel = "C0OPS0001"
	slackActions = "/slack/actions"
	answerAt     = "https://hooks.slack.com/actions/T0TEAM001/1/abc"
	memberAlice  = "U0ALICE01"
	memberCarol  = "U0CAROL01"
	memberDana   = "U0DANA001"
	memberErin   = "U0ERIN001"
	slackPeople  = "\n[users.carol]\nslack_user = \"" + memberCarol + "\"\nmay_approve = true\n" +
		"\n[users.dana]\nslack_user = \"" + memberDana + "\"\nmay_approve = true\n" +
		"\n[users.erin]\nslack_user = \"" + memberErin + "\"\n"
)

var slackSettings = slack.Settings{BotToken: slackBot, SigningSecret: slackSigning, Channel: slackChannel, TeamID: slackTeam}

// slackCall is one call the server made to Slack.
type slackCall struct {
	url    string
	header http.Header
	body   map[string]any
}

// slackSide is Slack's side: it records every call and answers as it is told to.
type slackSide struct {
	mu     sync.Mutex
	calls  []slackCall
	status int                       // of an answer to a press; 200 when 0
	post   func() (int, string)      // how a post to the channel is answered; ok when nil
	fail   func(*http.Request) error // when set, no call gets through
}

func (s *slackSide) RoundTrip(r *http.Request) (*http.Response, error) {
	sent, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(sent, &body)
	s.mu.Lock()
	s.calls = append(s.calls, slackCall{r.URL.String(), r.Header.Clone(), body})
	status, post, fail := s.status, s.post, s.fail
	s.mu.Unlock()
	if fail != nil {
		return nil, fail(r)
	}
	text := "ok"
	switch {
	case r.URL.Host == "slack.com" && post != nil:
		status, text = post()
	case r.URL.Host == "slack.com":
		status, text = 200, `{"ok": true}`
	case status == 0:
		status = 200
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text))}, nil
}

func (s *slackSide) made() []slackCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// posted is what was posted to the channel, and answers what a press was answered.
func (s *slackSide) posted() (out []slackCall) {
	for _, made := range s.made() {
		if made.url == "https://slack.com/api/chat.postMessage" {
			out = append(out, made)
		}
	}
	return out
}

func (s *slackSide) answers() (out []slackCall) {
	for _, made := range s.made() {
		if made.url != "https://slack.com/api/chat.postMessage" {
			out = append(out, made)
		}
	}
	return out
}

func (s *slackSide) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
}

func slackSignature(secret, stamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + stamp + ":"))
	mac.Write(body)
	return "v0=" + hex.EncodeToString(mac.Sum(nil))
}

// --- what the Python server's endpoint answered, replayed --------------------------------

type recordedPress struct {
	At        float64
	Method    string
	Path      string
	SlackSays int     `json:"slack_says"`
	Body      *string `json:"body"`
	BodyHex   *string `json:"body_hex"`
	Pad       []any
	Timestamp *string
	Signature *string
	Answer    struct {
		Status   int
		Body     string
		Allow    []string
		Location *string
	}
	Sent [][]any
}

func (p recordedPress) body(t *testing.T) []byte {
	t.Helper()
	var body []byte
	switch {
	case p.BodyHex != nil:
		body = must(hex.DecodeString(*p.BodyHex))
	case p.Body != nil:
		body = []byte(*p.Body)
	}
	if p.Pad != nil {
		body = append(body, strings.Repeat(p.Pad[0].(string), int(p.Pad[1].(float64)))...)
	}
	return body
}

type recordedSlack struct {
	Scopes  string
	Team    string
	Channel string
	Signing string
	Cases   []struct {
		Name      string
		Seed      [][]json.RawMessage
		Steps     []recordedPress
		Audit     [][]any
		Approvals map[string][]string
		Tokens    map[string]bool
		Reviews   [][]any
	}
}

func recordedSlackCases(t *testing.T) recordedSlack {
	t.Helper()
	var vectors struct {
		Slack recordedSlack `json:"slack"`
	}
	if err := json.Unmarshal(must(os.ReadFile("../../evals/vectors.json")), &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Slack.Cases) < 6 {
		t.Fatal("the Slack vectors are missing")
	}
	return vectors.Slack
}

var tokenInAMessage = regexp.MustCompile("`[A-Za-z0-9_-]{24}`")

// withoutTokens is the calls as the vectors hold them: where, and what, with each
// one-time token written as a stand-in.
func withoutTokens(calls []slackCall) [][]any {
	var out [][]any
	for _, made := range calls {
		if text, isText := made.body["text"].(string); isText {
			made.body["text"] = tokenInAMessage.ReplaceAllString(text, "`<token>`")
		}
		out = append(out, []any{made.url, made.body})
	}
	return out
}

func TestThePressEndpointAnswersAsThePythonServersDoes(t *testing.T) {
	vectors := recordedSlackCases(t)
	policy := must(domain.ParsePolicy([]byte(vectors.Scopes)))
	steps := 0
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			state := must(sqlite.Open(filepath.Join(t.TempDir(), "state.sqlite")))
			defer func() { _ = state.Close() }()
			changes, seeded := seed(t, state, c.Seed)
			at := 0.0
			side := &slackSide{}
			settings := slack.Settings{BotToken: slackBot, SigningSecret: vectors.Signing, Channel: vectors.Channel, TeamID: vectors.Team}
			handler, err := remote.New(remote.Config{
				PublicURL: "https://tickets.example.test/mcp", Issuer: "https://login.example.test",
				JWKSURL: "https://login.example.test/keys",
				Slack:   &remote.Slack{Settings: settings, Answers: slack.NewClient(slackBot, side)},
			}, service.Config{
				Backend: must(fake.New(samples.Tickets)), Policy: policy, State: state,
				Clock: func() float64 { return at },
			}, slog.New(slog.NewTextHandler(io.Discard, nil)), 0)
			if err != nil {
				t.Fatal(err)
			}
			defer handler.Close()
			for i, step := range c.Steps {
				steps++
				at = step.At
				side.forget()
				side.mu.Lock()
				side.status = step.SlackSays
				side.mu.Unlock()
				request := httptest.NewRequest(step.Method, "http://127.0.0.1:8000/", strings.NewReader(string(step.body(t))))
				request.URL.Path = step.Path
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if step.Timestamp != nil {
					request.Header.Set("X-Slack-Request-Timestamp", *step.Timestamp)
				}
				if step.Signature != nil {
					request.Header.Set("X-Slack-Signature", *step.Signature)
				}
				answer := httptest.NewRecorder()
				handler.ServeHTTP(answer, request)
				handler.Finish()
				said := fmt.Sprintf("step %d, %s %q", i, step.Method, step.Path)
				if step.Body != nil {
					said += " " + domain.Truncate(must(url.QueryUnescape(*step.Body)), 200)
				}
				want := step.Answer
				if answer.Code != want.Status || answer.Body.String() != want.Body {
					t.Errorf("%s: answered %d %q, want %d %q", said, answer.Code, answer.Body, want.Status, want.Body)
					continue
				}
				var allow []string
				if sent := answer.Header().Get("Allow"); sent != "" {
					allow = strings.Split(sent, ", ")
					slices.Sort(allow)
				}
				if !slices.Equal(allow, want.Allow) {
					t.Errorf("%s: allows %q, want %q", said, allow, want.Allow)
				}
				// The Python server names the whole address to go to, and this one its path.
				if location := answer.Header().Get("Location"); (want.Location == nil) != (location == "") ||
					(want.Location != nil && must(url.Parse(*want.Location)).Path != location) {
					t.Errorf("%s: sent on to %q, want %v", said, location, want.Location)
				}
				if answer.Header().Get("Set-Cookie") != "" || answer.Header().Get("Access-Control-Allow-Origin") != "" {
					t.Errorf("%s: a cookie or leave to another site: %v", said, answer.Header())
				}
				for _, made := range side.made() {
					if made.header.Get("Authorization") != "" {
						t.Errorf("%s: the bot token went with an answer to a press", said)
					}
				}
				got := must(json.Marshal(asAny(t, withoutTokens(side.made()))))
				if wanted := must(json.Marshal(asAny(t, step.Sent))); string(got) != string(wanted) && len(side.made())+len(step.Sent) > 0 {
					t.Errorf("%s: Slack was sent\n%s\nwant\n%s", said, got, wanted)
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
				if hasToken := must(state.Pending(change)).TokenHash != nil; hasToken != c.Tokens[change] {
					t.Errorf("%s has a token: %v, want %v", change, hasToken, c.Tokens[change])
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
	if steps < 150 {
		t.Errorf("only %d requests were replayed", steps)
	}
}

// --- a server with Slack set up ------------------------------------------------------------

type slackRig struct {
	*rig
	side     *slackSide
	notifier *slack.Notifier
}

// newSlackRig serves with Slack approvals set up. Carol and dana are operators there, erin
// is in the workspace and no operator, and alice, whose agent asks for the changes, is an
// operator too.
func newSlackRig(t *testing.T, extra string) *slackRig {
	t.Helper()
	made := &slackRig{side: &slackSide{}}
	made.rig = newRigOf(t, slackPeople+extra, func(config *remote.Config, base *service.Config, log *slog.Logger) {
		client := slack.NewClient(slackBot, made.side)
		made.notifier = slack.NewNotifier(client, slackChannel, log)
		base.Notifier = made.notifier
		config.Slack = &remote.Slack{Settings: slackSettings, Answers: client}
	})
	asked := made.policy.Users["alice"]
	asked.MayApprove, asked.SlackUser = true, memberAlice
	made.policy.Users["alice"] = asked
	return made
}

// proposed has alice's agent propose a change, and returns its id once Slack was told.
func (r *slackRig) proposed(arguments map[string]any) string {
	r.Helper()
	change := r.preview(arguments)
	r.notifier.Wait()
	return change
}

// button is the value of the Approve button in the newest message posted to the channel.
func (r *slackRig) button() string {
	r.Helper()
	posted := r.side.posted()
	if len(posted) == 0 {
		r.Fatal("nothing was posted to the channel")
	}
	for _, block := range posted[len(posted)-1].body["blocks"].([]any) {
		if block := block.(map[string]any); block["type"] == "actions" {
			return block["elements"].([]any)[0].(map[string]any)["value"].(string)
		}
	}
	r.Fatal("the newest message has no button")
	return ""
}

func pressOf(member, value string) map[string]any {
	return map[string]any{
		"type": "block_actions", "team": map[string]any{"id": slackTeam}, "user": map[string]any{"id": member},
		"response_url": answerAt,
		"actions":      []any{map[string]any{"action_id": slack.ApproveAction, "value": value}},
	}
}

func formOf(payload any) string {
	return url.Values{"payload": {string(must(json.Marshal(payload)))}}.Encode()
}

// signedAt sends a body signed with secret at a time, and waits until Slack has been told
// what came of it.
func (r *slackRig) signedAt(body, secret string, sentAt time.Time) reply {
	r.Helper()
	stamp := fmt.Sprint(sentAt.Unix())
	got := r.send("POST", r.prefix+slackActions, body, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": stamp,
		"X-Slack-Signature": slackSignature(secret, stamp, []byte(body)),
	})
	r.handler.Finish()
	return got
}

// press is a signed press of the Approve button by a member, as Slack sends one.
func (r *slackRig) press(member, value string) reply {
	r.Helper()
	return r.signedAt(formOf(pressOf(member, value)), slackSigning, time.Now())
}

// told is the texts of the answers to presses, in the order they were sent.
func (r *slackRig) told() []string {
	var texts []string
	for _, answer := range r.side.answers() {
		texts = append(texts, answer.body["text"].(string))
	}
	return texts
}

// pressedAgain is who the audit log says pressed a change's button to no effect, in order.
func (r *slackRig) pressedAgain(change string) (who []string) {
	for _, e := range r.audit() {
		if e.Session == "slack" && e.Tool == "approve" && e.Outcome == "refused" &&
			strings.HasPrefix(e.Detail, "slack: "+change) && strings.HasSuffix(e.Detail, " pressed again; nothing more was approved") {
			who = append(who, e.User)
		}
	}
	return who
}

func (r *slackRig) outcomes(change string) (out []string) {
	for _, e := range r.audit() {
		if strings.Contains(e.Detail, change) && e.Tool == "approve" {
			out = append(out, e.User+" "+e.Outcome)
		}
	}
	return out
}

func kindsOf(message map[string]any) (out []string) {
	for _, block := range message["blocks"].([]any) {
		out = append(out, block.(map[string]any)["type"].(string))
	}
	return out
}

// --- the channel message -------------------------------------------------------------------

func TestEachChangeAwaitingApprovalIsPostedWithItsScreen(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	posted := r.side.posted()
	equal(t, len(posted), 1)
	message := posted[0].body
	equal(t, message["channel"], any(slackChannel))
	equal(t, message["unfurl_links"], any(false))
	equal(t, posted[0].header.Get("Authorization"), "Bearer "+slackBot)
	var sections []string
	for _, block := range message["blocks"].([]any) {
		if block := block.(map[string]any); block["type"] == "section" {
			sections = append(sections, block["text"].(map[string]any)["text"].(string))
		}
	}
	pending := must(r.state.Pending(change))
	equal(t, strings.Join(sections[1:], "\n"), service.Describe(*pending, nil))
	contains(t, sections[1], "Change      "+change, "Add note    Rebooted the AP.")
	equal(t, r.button(), change+":"+pending.Fingerprint)
}

func TestAChangeApprovedAutomaticallyIsNotPosted(t *testing.T) {
	r := newSlackRig(t, "\n[approvals]\nlow_risk_priorities = [\"3 - Moderate\"]\n")
	if _, err := service.SetAutoApproval(r.state, true, "ops-lead", now); err != nil {
		t.Fatal(err)
	}
	isError, text := r.call(token(alice, readWrite), "update_ticket",
		map[string]any{"mode": "dry_run", "number": "INC0010001", "work_note": "Rebooted the AP."})
	r.notifier.Wait()
	if isError || !strings.Contains(text, `"approval_token"`) {
		t.Fatal(text)
	}
	equal(t, len(r.side.made()), 0)
}

func TestASlackOutageCostsThePreviewNothing(t *testing.T) {
	for name, down := range map[string]func(*slackSide){
		"Slack refuses": func(s *slackSide) {
			s.post = func() (int, string) { return 200, `{"ok": false, "error": "channel_not_found"}` }
		},
		"Slack is unreachable": func(s *slackSide) {
			s.fail = func(r *http.Request) error { return fmt.Errorf("dial %s: refused", r.URL) }
		},
		"Slack answers with an error page": func(s *slackSide) {
			s.post = func() (int, string) { return 502, "<html>Bad Gateway</html>" }
		},
	} {
		r := newSlackRig(t, "")
		down(r.side)
		change := r.proposed(aNote)
		if must(r.state.Pending(change)) == nil {
			t.Errorf("%s: the change was not kept", name)
		}
		equal(t, len(r.side.posted()), 1)
		contains(t, r.logs.String(), "change not posted to Slack", "change="+change)
		// The page and the terminal still approve it.
		if _, err := service.Approve(context.Background(), r.state, change, "carol", r.policy.Limits, now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// --- approving -----------------------------------------------------------------------------

func TestAnOperatorsPressSendsTheTokenToThemAloneAndUpdatesTheChannel(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	equal(t, r.press(memberCarol, r.button()).status, 200)
	answers := r.side.answers()
	equal(t, len(answers), 2)
	private, public := answers[0], answers[1]
	equal(t, private.url, answerAt)
	equal(t, public.url, answerAt)
	equal(t, private.body["response_type"], any("ephemeral"))
	equal(t, private.body["replace_original"], any(false))
	text := private.body["text"].(string)
	contains(t, text, "Approved by carol", "Only you can see this message.")
	approval := strings.Split(text, "`")[1]
	equal(t, public.body["replace_original"], any(true))
	whole := string(must(json.Marshal(public.body)))
	if strings.Contains(whole, approval) {
		t.Fatal("the channel was shown the token")
	}
	if slices.Contains(kindsOf(public.body), "actions") {
		t.Error("the change still has its button once approved")
	}
	contains(t, whole, "Approved by carol. The token was sent to the last of them.")
	for _, made := range answers {
		equal(t, made.header.Get("Authorization"), "")
	}

	isError, result := r.call(token(alice, readWrite), "update_ticket",
		map[string]any{"number": "INC0010001", "mode": "commit", "change_id": change, "approval_token": approval})
	if isError || !strings.Contains(result, `"written":true`) {
		t.Fatal(result)
	}
	if !slices.Contains(r.outcomes(change), "carol approved") {
		t.Errorf("the approval was logged as %q", r.outcomes(change))
	}
	// It counts as an approval from Slack, which is not timed: nobody was shown it here.
	reviews := must(r.state.Reviews(0, ""))
	if len(reviews) != 1 || reviews[0].Channel != "slack" || reviews[0].Operator != "carol" || reviews[0].ShownAt != nil {
		t.Errorf("kept as %+v", reviews)
	}
	contains(t, r.logs.String(), "path=/slack/actions status=200 user=carol")
}

// A press that Slack signed stays good for five minutes, and Slack's signature has nothing
// in it that is used up. Sent again, it is the same operator approving the same change:
// nothing more is approved, no second token is made, and each copy is in the audit log.
func TestACopyOfARealPressApprovesNothingMoreAndIsLogged(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	value := r.button()
	body, sentAt := formOf(pressOf(memberCarol, value)), time.Now()
	equal(t, r.signedAt(body, slackSigning, sentAt).status, 200)
	equal(t, len(r.told()), 2)
	r.side.forget()
	for range 3 {
		equal(t, r.signedAt(body, slackSigning, sentAt).status, 200)
	}
	equal(t, fmt.Sprint(r.told()), fmt.Sprint([]string{
		"Not approved: this change was already approved or committed.",
		"Not approved: this change was already approved or committed.",
		"Not approved: this change was already approved or committed."}))
	equal(t, fmt.Sprint(must(r.state.Approvals(change))), "[carol]")
	equal(t, fmt.Sprint(r.outcomes(change)), "[carol approved carol refused carol refused carol refused]")
	equal(t, fmt.Sprint(r.pressedAgain(change)), "[carol carol carol]")
	// By another operator it is a press of a change that is approved already.
	r.side.forget()
	equal(t, r.press(memberDana, value).status, 200)
	equal(t, fmt.Sprint(r.told()), "[Not approved: this change was already approved or committed.]")
	equal(t, fmt.Sprint(r.pressedAgain(change)), "[carol carol carol dana]")
	equal(t, fmt.Sprint(must(r.state.Approvals(change))), "[carol]")
	// A press of a change that was never one, or of another than was shown, is not this.
	r.press(memberDana, "chg_gone:"+strings.Repeat("a", 64))
	r.press(memberDana, change+":"+strings.Repeat("a", 64))
	equal(t, len(r.pressedAgain("chg_")), 4)

	// And many copies of one press at once, of a change nobody has approved yet.
	for round := range 5 {
		r.side.forget()
		change := r.proposed(map[string]any{"number": "INC0010001", "work_note": fmt.Sprint("Round ", round)})
		body, sentAt := formOf(pressOf(memberCarol, r.button())), time.Now()
		stamp := fmt.Sprint(sentAt.Unix())
		header := map[string]string{"Content-Type": "application/x-www-form-urlencoded",
			"X-Slack-Request-Timestamp": stamp, "X-Slack-Signature": slackSignature(slackSigning, stamp, []byte(body))}
		var together sync.WaitGroup
		for range 8 {
			together.Add(1)
			go func() {
				defer together.Done()
				if got := r.send("POST", r.prefix+slackActions, body, header); got.status != 200 {
					t.Errorf("answered %d %s", got.status, got.body)
				}
			}()
		}
		together.Wait()
		r.handler.Finish()
		tokens := 0
		for _, text := range r.told() {
			if strings.Contains(text, "One-time token") {
				tokens++
			}
		}
		equal(t, tokens, 1)
		equal(t, fmt.Sprint(must(r.state.Approvals(change))), "[carol]")
		outcomes := r.outcomes(change)
		slices.Sort(outcomes)
		equal(t, fmt.Sprint(outcomes), "[carol approved"+strings.Repeat(" carol refused", 7)+"]")
		equal(t, len(r.pressedAgain(change)), 7)
	}
}

func TestAHighRiskChangeTakesTwoOperatorsInSlack(t *testing.T) {
	r := newSlackRig(t, "\n[approvals]\nhigh_risk_states = [\"On Hold\"]\n")
	change := r.proposed(map[string]any{"number": "INC0010001", "work_note": "Rebooted the AP.", "state": "On Hold"})
	value := r.button()
	last := func() string { texts := r.told(); return texts[len(texts)-1] }

	r.press(memberAlice, value)
	contains(t, last(), "you asked for this change")
	r.side.forget()
	r.press(memberCarol, value)
	answers := r.side.answers()
	equal(t, len(answers), 2)
	contains(t, answers[0].body["text"].(string), "Your approval is recorded (1 of 2)")
	if !slices.Contains(kindsOf(answers[1].body), "actions") {
		t.Error("the change is closed to the second operator")
	}
	contains(t, string(must(json.Marshal(answers[1].body))), "Approved so far: carol.", "so far 'carol'")
	r.side.forget()
	r.press(memberCarol, value)
	contains(t, last(), "already approved this change")
	equal(t, fmt.Sprint(r.pressedAgain(change)), "[carol]")
	r.side.forget()
	r.press(memberDana, value)
	answers = r.side.answers()
	equal(t, len(answers), 2)
	contains(t, answers[0].body["text"].(string), "Approved by carol and dana.")
	approval := strings.Split(answers[0].body["text"].(string), "`")[1]
	isError, result := r.call(token(alice, readWrite), "update_ticket",
		map[string]any{"number": "INC0010001", "mode": "commit", "change_id": change, "approval_token": approval})
	if isError || !strings.Contains(result, `"written":true`) {
		t.Fatal(result)
	}
}

func TestTwoOperatorsPressingAtTheSameMomentAreBothRecorded(t *testing.T) {
	r := newSlackRig(t, "\n[approvals]\nhigh_risk_states = [\"On Hold\"]\n")
	for round := range 6 {
		r.side.forget()
		change := r.proposed(map[string]any{"number": "INC0010001", "work_note": fmt.Sprint("Round ", round), "state": "On Hold"})
		value := r.button()
		var together sync.WaitGroup
		for _, member := range []string{memberCarol, memberDana, memberCarol, memberDana} {
			together.Add(1)
			go func() {
				defer together.Done()
				body := formOf(pressOf(member, value))
				stamp := fmt.Sprint(time.Now().Unix())
				got := r.send("POST", r.prefix+slackActions, body, map[string]string{
					"Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": stamp,
					"X-Slack-Signature": slackSignature(slackSigning, stamp, []byte(body))})
				if got.status != 200 {
					t.Errorf("answered %d %s", got.status, got.body)
				}
			}()
		}
		together.Wait()
		r.handler.Finish()
		approvers := must(r.state.Approvals(change))
		slices.Sort(approvers)
		equal(t, fmt.Sprint(approvers), "[carol dana]")
		approval, recordedOnly := "", 0
		for _, text := range r.told() {
			switch {
			case strings.Contains(text, "One-time token"):
				if approval != "" {
					t.Fatal("two tokens were given for one change")
				}
				approval = strings.Split(text, "`")[1]
			case strings.Contains(text, "Your approval is recorded (1 of 2)"):
				recordedOnly++
			}
		}
		equal(t, recordedOnly, 1)
		outcomes := r.outcomes(change)
		slices.Sort(outcomes)
		// Each pressed twice: the second press of each approved nothing, and is logged too.
		if got := fmt.Sprint(outcomes); got != "[carol approval-recorded carol refused dana approved dana refused]" &&
			got != "[carol approved carol refused dana approval-recorded dana refused]" {
			t.Errorf("logged %s", got)
		}
		again := r.pressedAgain(change)
		slices.Sort(again)
		equal(t, fmt.Sprint(again), "[carol dana]")
		isError, result := r.call(token(alice, readWrite), "update_ticket",
			map[string]any{"number": "INC0010001", "mode": "commit", "change_id": change, "approval_token": approval})
		if isError || !strings.Contains(result, `"written":true`) {
			t.Fatal(result)
		}
	}
}

// --- who may press, and what -----------------------------------------------------------------

func TestSomeoneWhoIsNotAnOperatorIsRefusedPrivatelyAndLoggedInSlack(t *testing.T) {
	for member, name := range map[string]string{memberErin: "erin", "U0STRANGER": "slack:U0STRANGER"} {
		r := newSlackRig(t, "")
		change := r.proposed(aNote)
		equal(t, r.press(member, r.button()).status, 200)
		equal(t, len(must(r.state.Approvals(change))), 0)
		answers := r.side.answers()
		equal(t, len(answers), 1)
		equal(t, answers[0].url, answerAt)
		equal(t, fmt.Sprint(answers[0].body), fmt.Sprint(map[string]any{
			"response_type": "ephemeral", "replace_original": false, "text": "You are not an operator on this server."}))
		equal(t, r.last(name, "approve", "refused"), "slack: not an operator")
		equal(t, r.audit()[len(r.audit())-1].Session, "slack")
	}
}

func TestAPressFromAnotherWorkspaceIsRefused(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	payload := pressOf(memberCarol, r.button())
	payload["team"] = map[string]any{"id": "T0OTHER01"}
	equal(t, r.signedAt(formOf(payload), slackSigning, time.Now()).status, 200)
	equal(t, len(must(r.state.Approvals(change))), 0)
	equal(t, r.last("slack:"+memberCarol, "approve", "refused"), "slack: a press from another Slack workspace")
	equal(t, fmt.Sprint(r.told()), "[This workspace cannot approve changes here.]")
}

func TestAChangeAlteredSinceItWasPostedIsNotApproved(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	r.press(memberCarol, change+":"+strings.Repeat("0", 64))
	equal(t, len(must(r.state.Approvals(change))), 0)
	contains(t, r.told()[0], "Not approved: this change differs from the one you were shown")
	equal(t, r.last("carol", "approve", "refused"), "slack: "+change+" differs from the change shown; not approved")
	r.side.forget()
	r.press(memberCarol, "chg_gone:abc")
	equal(t, fmt.Sprint(r.told()), "[Not approved: no pending change with this id.]")
}

func TestOtherKindsOfInteractionAreIgnored(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	before := len(r.audit())
	payload := pressOf(memberCarol, r.button())
	payload["type"] = "view_submission"
	equal(t, r.signedAt(formOf(payload), slackSigning, time.Now()).status, 200)
	equal(t, len(r.side.answers()), 0)
	equal(t, len(must(r.state.Approvals(change))), 0)
	equal(t, len(r.audit()), before)
}

func TestAPressToBeAnsweredAnywhereButSlackIsRefusedBeforeItApproves(t *testing.T) {
	for _, address := range []string{
		"http://hooks.slack.com/actions/x",
		"https://hooks.slack.com.evil.example/x",
		"https://evil.example/x",
		"https://hooks.slack.com:8443/x",
		"https://user" + ":word" + "@hooks.slack.com/x", // a user name and what goes with one
		"https://hooks.slack.com:/x",
		"https://hooks.slack.com@evil.example/x",
		"https://hooks.slack.com./x",
		"https://hooksxslack.com/x",
		"https://hooks.slack.com/x%zz",
		"https://hooks.slack.com/x?a=%2",
		"https://hooks.slac\u212a.com/x", // a letter that folds to a k, and is none
		"https://hooks.slack.com/a b",
		"",
	} {
		r := newSlackRig(t, "")
		change := r.proposed(aNote)
		before := len(r.audit())
		payload := pressOf(memberCarol, r.button())
		payload["response_url"] = address
		equal(t, r.signedAt(formOf(payload), slackSigning, time.Now()).status, 400)
		r.handler.Finish()
		// Nothing is approved for a press whose token could be sent nowhere, and nothing is sent.
		equal(t, len(r.side.answers()), 0)
		equal(t, len(must(r.state.Approvals(change))), 0)
		equal(t, must(r.state.Pending(change)).TokenHash == nil, true)
		equal(t, len(r.audit()), before)
		logs := r.logs.String()
		equal(t, strings.Count(logs, `level=WARN msg="Slack action refused: a press to be answered somewhere that is not Slack's"`), 1)
		if strings.Contains(logs, "evil.example") || strings.Contains(logs, "word@") {
			t.Errorf("%s: the address is in the log", address)
		}
		// The same operator's press, with Slack's own address, still approves.
		payload["response_url"] = answerAt
		equal(t, r.signedAt(formOf(payload), slackSigning, time.Now()).status, 200)
		r.handler.Finish()
		equal(t, fmt.Sprint(must(r.state.Approvals(change))), "[carol]")
	}
}

// Finish may be called while presses are still arriving: neither waits on the other for
// long, and every answer that was started is sent.
func TestWaitingForAnswersWhilePressesArrive(t *testing.T) {
	r := newSlackRig(t, "")
	r.proposed(aNote)
	body := formOf(pressOf(memberCarol, r.button()))
	var pressing sync.WaitGroup
	for i := 0; i < 8; i++ {
		pressing.Add(2)
		go func() {
			defer pressing.Done()
			equal(t, r.signedAt(body, slackSigning, time.Now()).status, 200)
		}()
		go func() {
			defer pressing.Done()
			r.handler.Finish()
		}()
	}
	pressing.Wait()
	r.handler.Finish()
	// One press approved and was answered twice; each of the others was told so once.
	equal(t, len(r.side.answers()), 9)
}

// --- requests that are not Slack's -----------------------------------------------------------

func TestAnUnsignedForgedOrOldPressApprovesNothingAndIsLogged(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	before := len(r.audit())
	body := formOf(pressOf(memberCarol, r.button()))
	equal(t, r.signedAt(body, "guessed", time.Now()).status, 401)
	equal(t, r.signedAt(body, slackSigning, time.Now().Add(-10*time.Minute)).status, 401)
	equal(t, r.signedAt(body, slackSigning, time.Now().Add(10*time.Minute)).status, 401)
	unsigned := r.send("POST", slackActions, "payload={}", nil)
	equal(t, unsigned.status, 401)
	equal(t, unsigned.body, "")
	// Signed, and then changed on the way.
	stamp := fmt.Sprint(time.Now().Unix())
	altered := r.send("POST", slackActions, strings.Replace(body, memberCarol, memberDana, 1), map[string]string{
		"X-Slack-Request-Timestamp": stamp, "X-Slack-Signature": slackSignature(slackSigning, stamp, []byte(body))})
	equal(t, altered.status, 401)
	r.handler.Finish()
	equal(t, len(must(r.state.Approvals(change))), 0)
	equal(t, len(r.side.answers()), 0)
	equal(t, len(r.audit()), before)
	equal(t, strings.Count(r.logs.String(), `msg="Slack action refused: bad or old signature"`), 5)
	contains(t, r.logs.String(), "path=/slack/actions status=401")
}

// Until a request is known to be Slack's, the server reads its length and two of its
// headers, and nothing it holds: not the store, and not what the body says.
func TestNothingIsReadOfARequestThatIsNotSlacks(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	body := formOf(pressOf(memberCarol, r.button()))
	if err := r.state.Close(); err != nil {
		t.Fatal(err)
	}
	// With the store gone, anything that looked into it would fail.
	equal(t, r.signedAt(body, "guessed", time.Now()).status, 401)
	equal(t, r.signedAt("payload=%7B", "guessed", time.Now()).status, 401)
	equal(t, r.send("POST", r.prefix+slackActions, body, nil).status, 401)
	// Too long is refused by its length alone, signed or not, however it is sent.
	long := "payload=" + strings.Repeat("x", 70_000)
	equal(t, r.send("POST", slackActions, long, nil).status, 413)
	equal(t, r.signedAt(long, slackSigning, time.Now()).status, 413)
	request := must(http.NewRequest("POST", r.URL+slackActions, io.MultiReader(strings.NewReader(long)))) // of no stated length
	response := must(http.DefaultClient.Do(request))
	_ = response.Body.Close()
	equal(t, response.StatusCode, 413)
	// As long as a request may be, and no longer.
	equal(t, r.send("POST", slackActions, strings.Repeat("x", 64<<10), nil).status, 401)
	equal(t, r.send("POST", slackActions, strings.Repeat("x", 64<<10+1), nil).status, 413)
	equal(t, strings.Count(r.logs.String(), `level=WARN msg="Slack action refused: longer than a press is read"`), 4)
	// What is Slack's, and is no press, does not look into the store either.
	equal(t, r.signedAt("no-payload-here", slackSigning, time.Now()).status, 400)
	equal(t, r.signedAt("payload=not-json", slackSigning, time.Now()).status, 400)
	equal(t, r.signedAt("payload=%7B%7D", slackSigning, time.Now()).status, 400)
	equal(t, r.signedAt(formOf(map[string]any{"type": "view_submission"}), slackSigning, time.Now()).status, 200)
	// Nor does an operator's press of what cannot be a change's id: not its shape, or longer than one.
	for _, id := range []string{"not-a-change", "chg_" + strings.Repeat("x", 61), "CHG_1", ""} {
		r.side.forget()
		equal(t, r.press(memberCarol, id+":"+strings.Repeat("a", 64)).status, 200)
		equal(t, fmt.Sprint(r.told()), "[Not approved: no pending change with this id.]")
	}
	// A real press does, and a store that fails is answered with nothing of it.
	r.side.forget()
	failed := r.signedAt(body, slackSigning, time.Now())
	equal(t, failed.status, 500)
	equal(t, failed.body, "Internal Server Error")
	equal(t, len(r.side.answers()), 0)
	_ = change
}

func TestAPressThatIsTooSlowToArriveApprovesNothing(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	body := formOf(pressOf(memberCarol, r.button()))
	server := remote.NewServer(r.handler)
	server.ReadHeaderTimeout, server.ReadTimeout = 100*time.Millisecond, 200*time.Millisecond
	front := httptest.NewUnstartedServer(nil)
	front.Config = server
	front.Start()
	defer front.Close()
	stamp := fmt.Sprint(time.Now().Unix())
	head := "POST /slack/actions HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"X-Slack-Request-Timestamp: " + stamp + "\r\nX-Slack-Signature: " + slackSignature(slackSigning, stamp, []byte(body)) +
		"\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n"
	// All of it but the last byte, and then nothing.
	contains(t, raw(t, front.Listener.Addr().String(), head+"\r\n"+body[:len(body)-1]), "HTTP/1.1 408 Request Timeout")
	r.handler.Finish()
	equal(t, len(must(r.state.Approvals(change))), 0)
	equal(t, len(r.side.answers()), 0)
	// The same bytes, whole, approve it.
	contains(t, raw(t, front.Listener.Addr().String(), head+"Connection: close\r\n\r\n"+body), "HTTP/1.1 200 OK")
	r.handler.Finish()
	equal(t, fmt.Sprint(must(r.state.Approvals(change))), "[carol]")
}

// What Slack signed and does not send is refused and said in the log, so that a change in
// what Slack sends, or a fault in what sends it, is seen. Nothing is approved or stored,
// and no line of the log holds what the request said.
func TestASignedRequestOfAnotherShapeIsRefusedAndLogged(t *testing.T) {
	r := newSlackRig(t, "")
	change := r.proposed(aNote)
	value := r.button()
	shaped := func(name string, part any) string {
		payload := pressOf(memberCarol, value)
		payload[name] = part
		return formOf(payload)
	}
	before := len(r.audit())
	for _, c := range []struct {
		body string
		why  string
	}{
		{"payload=%5B%5D", "not an interaction"},
		{"payload=7", "not an interaction"},
		{"payload=%7B%7D", "not an interaction"},
		{shaped("type", nil), "not an interaction"},
		{shaped("type", 7), "not an interaction"},
		{shaped("actions", 7), "a press of another shape"},
		{shaped("actions", true), "a press of another shape"},
		{shaped("actions", nil), "a press of another shape"},
		{shaped("actions", map[string]any{"action_id": "ticketmcp_approve", "value": value}), "a press of another shape"},
		{shaped("actions", []any{"ticketmcp_approve"}), "a press of another shape"},
		{shaped("actions", []any{map[string]any{"action_id": "ticketmcp_approve", "value": value}, 7}), "a press of another shape"},
		{shaped("response_url", nil), "a press of another shape"},
		{shaped("response_url", 7), "a press of another shape"},
		{shaped("response_url", []any{answerAt}), "a press of another shape"},
		{shaped("team", slackTeam), "a press of another shape"},
		{shaped("team", 7), "a press of another shape"},
		{shaped("team", []any{slackTeam}), "a press of another shape"},
		{shaped("team", false), "a press of another shape"},
		{shaped("user", memberCarol), "a press of another shape"},
		{shaped("user", 7), "a press of another shape"},
		{shaped("user", []any{map[string]any{"id": memberCarol}}), "a press of another shape"},
		{"no-payload-here", "no payload that can be read"},
		{"payload=not-json", "no payload that can be read"},
		{"payload=" + url.QueryEscape(strings.Repeat("[", 5000)+strings.Repeat("]", 5000)), "no payload that can be read"},
		{"payload=" + url.QueryEscape(`{"type": "block_actions", "n": 1`+strings.Repeat("0", 5000)+`}`), "no payload that can be read"},
	} {
		mark := len(r.logs.String())
		got := r.signedAt(c.body, slackSigning, time.Now())
		said := domain.Truncate(must(url.QueryUnescape(c.body)), 120)
		if got.status != 400 || got.body != "" {
			t.Errorf("%s: answered %d %q", said, got.status, got.body)
		}
		logs := r.logs.String()[mark:]
		if strings.Count(logs, `level=WARN msg="Slack action refused: `+c.why+`"`) != 1 {
			t.Errorf("%s: logged %s", said, logs)
		}
		if strings.Contains(logs, value) || strings.Contains(logs, memberCarol) || strings.Contains(logs, "hooks.slack.com") {
			t.Errorf("%s: the log holds what the request said: %s", said, logs)
		}
	}
	r.handler.Finish()
	equal(t, len(must(r.state.Approvals(change))), 0)
	equal(t, len(r.audit()), before)
	equal(t, len(r.side.answers()), 0)

	// What Slack does send, and is no press of this button, is answered and noted.
	for body, note := range map[string]string{
		shaped("type", "view_submission"): "Slack interaction ignored: not a press of a button",
		shaped("type", "shortcut"):        "Slack interaction ignored: not a press of a button",
		shaped("actions", []any{}):        "Slack interaction ignored: a press of another button",
		shaped("actions", []any{map[string]any{"action_id": "another", "value": value}}): "Slack interaction ignored: a press of another button",
	} {
		mark := len(r.logs.String())
		equal(t, r.signedAt(body, slackSigning, time.Now()).status, 200)
		contains(t, r.logs.String()[mark:], `level=INFO msg="`+note+`"`)
	}
	equal(t, len(r.audit()), before)
	// A press whose workspace or presser has no id that is text is refused as one from
	// elsewhere, in private and in the audit log.
	for _, body := range []string{shaped("team", nil), shaped("team", map[string]any{"id": 7}),
		shaped("user", nil), shaped("user", map[string]any{"id": 7})} {
		equal(t, r.signedAt(body, slackSigning, time.Now()).status, 200)
	}
	r.handler.Finish()
	equal(t, len(r.audit()), before+4)
	for _, e := range r.audit()[before:] {
		equal(t, e.Outcome+" "+e.Detail, "refused slack: a press from another Slack workspace")
	}
	equal(t, len(must(r.state.Approvals(change))), 0)
	// A timestamp or a signature written as Slack writes neither is not Slack's.
	body := shaped("type", "block_actions")
	stamp := " " + fmt.Sprint(time.Now().Unix())
	for _, header := range []map[string]string{
		{"X-Slack-Request-Timestamp": "+" + stamp[1:], "X-Slack-Signature": slackSignature(slackSigning, "+"+stamp[1:], []byte(body))},
		{"X-Slack-Request-Timestamp": stamp[1:4] + "_" + stamp[4:], "X-Slack-Signature": slackSignature(slackSigning, stamp[1:4]+"_"+stamp[4:], []byte(body))},
		{"X-Slack-Request-Timestamp": stamp[1:], "X-Slack-Signature": "v0=\u00e9"},
		{"X-Slack-Request-Timestamp": stamp[1:], "X-Slack-Signature": strings.ToUpper(slackSignature(slackSigning, stamp[1:], []byte(body)))},
	} {
		equal(t, r.send("POST", r.prefix+slackActions, body, header).status, 401)
	}
	r.handler.Finish()
	equal(t, len(must(r.state.Approvals(change))), 0)
}

// --- what is written down, and where the endpoint is ------------------------------------------

func TestNoLogLineHoldsASecretATokenANoteOrAnAddress(t *testing.T) {
	r := newSlackRig(t, "\n[approvals]\nhigh_risk_states = [\"On Hold\"]\n")
	note := "Rebooted the AP in the north wing."
	change := r.proposed(map[string]any{"number": "INC0010001", "work_note": note, "state": "On Hold"})
	value := r.button()
	fingerprint := must(r.state.Pending(change)).Fingerprint
	r.press(memberErin, value)
	r.press("U0STRANGER", value)
	r.press(memberCarol, change+":"+strings.Repeat("0", 64))
	r.signedAt(formOf(pressOf(memberCarol, value)), "guessed", time.Now())
	r.press(memberCarol, value)
	r.side.mu.Lock()
	r.side.status = 500 // the token cannot be delivered
	r.side.mu.Unlock()
	r.press(memberDana, value)
	var approval string
	for _, text := range r.told() {
		if strings.Contains(text, "One-time token") {
			approval = strings.Split(text, "`")[1]
		}
	}
	if approval == "" {
		t.Fatal("no token was sent")
	}
	logs := r.logs.String()
	contains(t, logs, "Slack answer not sent", "Slack refused the answer: 500", "user=carol", "user=dana")
	for name, private := range map[string]string{
		"the signing secret": slackSigning, "the bot token": slackBot, "the token": approval, "the note": "north wing",
		"the fingerprint": fingerprint, "the answer's address": "/actions/T0TEAM001", "a member id": memberErin,
		"a stranger's member id": "U0STRANGER", "the body": "payload",
	} {
		if strings.Contains(logs, private) {
			t.Errorf("the log holds %s", name)
		}
	}
	// And the audit log holds who and what came of it, and no more than that either.
	for _, e := range r.audit() {
		line := fmt.Sprint(e.User, e.Detail, e.Session)
		for _, private := range []string{slackSigning, slackBot, approval, "north wing", fingerprint, answerAt} {
			if strings.Contains(line, private) {
				t.Errorf("the audit log holds %q in %q", private, line)
			}
		}
	}
}

func TestWithoutSlacksSettingsThereIsNoEndpoint(t *testing.T) {
	r := newPageRig(t, "")
	stamp := fmt.Sprint(time.Now().Unix())
	body := formOf(pressOf(memberCarol, "chg_x:y"))
	for _, path := range []string{slackActions, slackActions + "/"} {
		got := r.send("POST", path, body, map[string]string{
			"X-Slack-Request-Timestamp": stamp, "X-Slack-Signature": slackSignature(slackSigning, stamp, []byte(body))})
		equal(t, got.status, 404)
		equal(t, got.body, "Not Found")
	}
}

func TestSlacksSettingsMustBeWhole(t *testing.T) {
	policy := must(domain.ParsePolicy([]byte(samples.Scopes)))
	client := slack.NewClient(slackBot, &slackSide{})
	whole := remote.Slack{Settings: slackSettings, Answers: client}
	for name, lacking := range map[string]func(*remote.Slack){
		"the bot token":      func(s *remote.Slack) { s.Settings.BotToken = "" },
		"the signing secret": func(s *remote.Slack) { s.Settings.SigningSecret = "" },
		"the channel":        func(s *remote.Slack) { s.Settings.Channel = "" },
		"the workspace":      func(s *remote.Slack) { s.Settings.TeamID = "" },
		"a client":           func(s *remote.Slack) { s.Answers = nil },
	} {
		given := whole
		lacking(&given)
		_, err := remote.New(remote.Config{PublicURL: publicURL, Issuer: issuer, JWKSURL: issuer + "/keys", Slack: &given},
			service.Config{Policy: policy, Clock: now}, slog.New(slog.NewTextHandler(io.Discard, nil)), 0)
		if err == nil || strings.Contains(err.Error(), slackBot) || strings.Contains(err.Error(), slackSigning) {
			t.Errorf("without %s: %v", name, err)
		}
	}
}

func TestTheEndpointTakesOnlyAPost(t *testing.T) {
	r := newSlackRig(t, "")
	for _, method := range []string{"GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		got := r.send(method, slackActions, "", map[string]string{"Origin": "https://evil.example"})
		equal(t, got.status, 405)
		equal(t, got.header.Get("Allow"), "POST")
		equal(t, got.header.Get("Access-Control-Allow-Origin"), "")
	}
	sentOn := r.send("POST", slackActions+"/", "", nil)
	equal(t, sentOn.status, 307)
	equal(t, sentOn.header.Get("Location"), slackActions)
	equal(t, r.send("POST", slackActions+"/x", "", nil).status, 404)
}

// FuzzAPressThatSlackSigned sends whatever it is given as a body that Slack signed. The
// endpoint answers it as a press, as no press, or as malformed, and never fails on it.
func FuzzAPressThatSlackSigned(f *testing.F) {
	f.Add(formOf(pressOf(memberCarol, "chg_1:"+strings.Repeat("a", 64))))
	f.Add("payload=%7B%22type%22%3A%22block_actions%22%2C%22actions%22%3A7%7D")
	f.Add("payload=&payload=%5B%5D")
	f.Add("a=1&payload=" + strings.Repeat("%5B", 300))
	f.Add("payload=%ff%fe")
	f.Add(`payload={"type":"block_actions","response_url":"x","team":"T","user":{"id":[1,{"a":NaN}]},"actions":[{"action_id":"ticketmcp_approve","value":{"a":1e999}}]}`)
	policy := must(domain.ParsePolicy([]byte(samples.Scopes)))
	state := must(sqlite.Open(filepath.Join(f.TempDir(), "state.sqlite")))
	f.Cleanup(func() { _ = state.Close() })
	side := &slackSide{}
	handler := must(remote.New(remote.Config{PublicURL: publicURL, Issuer: issuer, JWKSURL: issuer + "/keys",
		Slack: &remote.Slack{Settings: slackSettings, Answers: slack.NewClient(slackBot, side)}},
		service.Config{Backend: must(fake.New(samples.Tickets)), Policy: policy, State: state, Clock: func() float64 { return 1e9 }},
		slog.New(slog.NewTextHandler(io.Discard, nil)), 0))
	f.Fuzz(func(t *testing.T, body string) {
		request := httptest.NewRequest("POST", "http://127.0.0.1:8000"+slackActions, strings.NewReader(body))
		request.Header.Set("X-Slack-Request-Timestamp", "1000000000")
		request.Header.Set("X-Slack-Signature", slackSignature(slackSigning, "1000000000", []byte(body)))
		answer := httptest.NewRecorder()
		handler.ServeHTTP(answer, request)
		handler.Finish()
		if answer.Code != 200 && answer.Code != 400 && answer.Code != 413 {
			t.Fatalf("answered %d %s", answer.Code, answer.Body)
		}
		for _, made := range side.made() {
			if !strings.HasPrefix(made.url, "https://hooks.slack.com") {
				t.Fatalf("called %s", made.url)
			}
		}
		side.forget()
	})
}
