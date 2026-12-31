package slack_test

// The Slack channel's message, signature and client, as tests/test_slack.py tests the
// Python server's. What the Python server cuts, posts and takes for Slack's is replayed
// from evals/vectors.json; what a replay cannot show has tests of its own below.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/slack"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const (
	botToken = "xoxb-test-token"
	signing  = "slack-signing-secret-for-tests"
)

type recordedChange struct {
	ChangeID        string  `json:"change_id"`
	User            string  `json:"user"`
	TicketNumber    string  `json:"ticket_number"`
	TicketSysID     string  `json:"ticket_sys_id"`
	TicketVersion   string  `json:"ticket_version"`
	WorkNote        *string `json:"work_note"`
	LongNote        []any   `json:"long_note"`
	State           *string `json:"state"`
	Fingerprint     string  `json:"fingerprint"`
	CreatedAt       float64 `json:"created_at"`
	ExpiresAt       float64 `json:"expires_at"`
	Risk            string  `json:"risk"`
	ApprovalsNeeded int     `json:"approvals_needed"`
}

func (c recordedChange) pending() domain.PendingChange {
	note := c.WorkNote
	if c.LongNote != nil { // kept as what repeats and how often
		whole := strings.Repeat(c.LongNote[0].(string), int(c.LongNote[1].(float64)))
		note = &whole
	}
	return domain.PendingChange{
		ChangeID: c.ChangeID, User: c.User, TicketNumber: c.TicketNumber, TicketSysID: c.TicketSysID,
		TicketVersion: c.TicketVersion, Change: domain.Change{WorkNote: note, State: c.State},
		Fingerprint: c.Fingerprint, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, Risk: c.Risk,
		ApprovalsNeeded: c.ApprovalsNeeded,
	}
}

type recorded struct {
	Chunks []struct {
		Name   string
		Lines  [][]any
		Pieces [][]any
	}
	Messages []struct {
		Name      string
		Change    recordedChange
		Approvers []string
		Done      *string
		Message   any
	}
	Buttons []struct {
		Name   string
		Change recordedChange
		Pieces int
		Button bool
		Blocks int
	}
	Signatures []struct {
		Name, Secret, Timestamp, Body, Signature string
		Now                                      float64
		Valid                                    bool
	}
}

func vectors(t *testing.T) recorded {
	t.Helper()
	data, err := os.ReadFile("../../../evals/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var all struct {
		Slack recorded `json:"slack"`
	}
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	if len(all.Slack.Chunks) < 10 || len(all.Slack.Messages) < 10 || len(all.Slack.Signatures) < 10 {
		t.Fatal("the Slack vectors are missing")
	}
	return all.Slack
}

// asJSON is a message as Slack would read it.
func asJSON(t *testing.T, message domain.Object) any {
	t.Helper()
	var read any
	if err := json.Unmarshal([]byte(domain.Result.Encode(message)), &read); err != nil {
		t.Fatal(err)
	}
	return read
}

// --- cutting a screen ---------------------------------------------------------------------

func TestAScreenIsCutAsThePythonServerCutsIt(t *testing.T) {
	for _, c := range vectors(t).Chunks {
		lines := make([]string, len(c.Lines))
		for i, line := range c.Lines {
			lines[i] = strings.Repeat(line[0].(string), int(line[1].(float64)))
		}
		screen := strings.Join(lines, "\n")
		pieces := slack.ScreenChunks(screen)
		if len(pieces) != len(c.Pieces) {
			t.Errorf("%s: %d pieces, want %d", c.Name, len(pieces), len(c.Pieces))
			continue
		}
		for i, piece := range pieces {
			sum := sha256.Sum256([]byte(piece))
			if domain.Length(piece) != int(c.Pieces[i][0].(float64)) || hex.EncodeToString(sum[:]) != c.Pieces[i][1] {
				t.Errorf("%s: piece %d is not the Python server's", c.Name, i)
			}
			if domain.Length(piece) > 2900 {
				t.Errorf("%s: piece %d is longer than a text object may be", c.Name, i)
			}
		}
	}
}

func TestAScreenIsSplitBetweenLinesAndLosesNothing(t *testing.T) {
	lines := make([]string, 100)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %04d ", i) + strings.Repeat("x", 90)
	}
	screen := strings.Join(lines, "\n")
	pieces := slack.ScreenChunks(screen)
	if len(pieces) < 2 || strings.Join(pieces, "\n") != screen {
		t.Errorf("%d pieces, which joined are not the screen", len(pieces))
	}
	long := strings.Repeat("y", 7000)
	if strings.Join(slack.ScreenChunks(long), "") != long {
		t.Error("a long line lost some of itself")
	}
	// Characters are counted, not bytes: a piece of 2900 wide ones is not cut in three.
	wide := strings.Repeat("\u6f22", 2900)
	if got := slack.ScreenChunks(wide); len(got) != 1 || got[0] != wide {
		t.Errorf("2900 wide characters were cut into %d pieces", len(got))
	}
}

// --- the channel message ------------------------------------------------------------------

func TestTheChannelMessageIsThePythonServers(t *testing.T) {
	for _, c := range vectors(t).Messages {
		done := ""
		if c.Done != nil {
			done = *c.Done
		}
		got := asJSON(t, slack.ChangeMessage(c.Change.pending(), c.Approvers, done))
		if !reflect.DeepEqual(got, c.Message) {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, mustJSON(got), mustJSON(c.Message))
		}
	}
}

// A change has its button while its screen fits in one message, and not one piece past
// that, as the Python server decides it.
func TestTheButtonGoesWhereThePythonServerDropsIt(t *testing.T) {
	cases := vectors(t).Buttons
	with, without := 0, 0
	for _, c := range cases {
		pending := c.Change.pending()
		if got := len(slack.ScreenChunks(service.Describe(pending, nil))); got != c.Pieces {
			t.Errorf("%s: %d pieces", c.Name, got)
		}
		message := asJSON(t, slack.ChangeMessage(pending, nil, ""))
		button := false
		for _, kind := range kinds(message) {
			button = button || kind == "actions"
		}
		if button != c.Button || len(blocks(message)) != c.Blocks {
			t.Errorf("%s: a button is %v in %d blocks, want %v in %d", c.Name, button, len(blocks(message)), c.Button, c.Blocks)
		}
		if c.Button {
			with++
		} else {
			without++
		}
	}
	if with < 2 || without < 2 {
		t.Errorf("%d cases with a button and %d without", with, without)
	}
}

func mustJSON(value any) string {
	text, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	if len(text) > 4000 {
		return string(text[:4000]) + "..."
	}
	return string(text)
}

func text(s string) *string { return &s }

func change(note string) domain.PendingChange {
	p := domain.PendingChange{
		ChangeID: "chg_test1", User: "alice", TicketNumber: "INC0010001", TicketVersion: "v1",
		Change: domain.Change{WorkNote: text(note)}, CreatedAt: 1000, ExpiresAt: 1600, Risk: "normal",
		ApprovalsNeeded: 1,
	}
	p.Fingerprint = domain.Fingerprint(p.User, p.TicketNumber, p.TicketVersion, p.Change, p.ApprovalsNeeded)
	return p
}

// texts is every text object in a message, whatever it is inside.
func texts(node any) []map[string]any {
	var found []map[string]any
	switch node := node.(type) {
	case map[string]any:
		if kind, _ := node["type"].(string); kind == "plain_text" || kind == "mrkdwn" {
			found = append(found, node)
		}
		for _, value := range node {
			found = append(found, texts(value)...)
		}
	case []any:
		for _, value := range node {
			found = append(found, texts(value)...)
		}
	}
	return found
}

func blocks(message any) []map[string]any {
	var out []map[string]any
	for _, block := range message.(map[string]any)["blocks"].([]any) {
		out = append(out, block.(map[string]any))
	}
	return out
}

func kinds(message any) []string {
	var out []string
	for _, block := range blocks(message) {
		out = append(out, block["type"].(string))
	}
	return out
}

func TestTextTheAgentWroteIsNeverFormattedBySlack(t *testing.T) {
	note := "<!channel> *urgent* <https://evil.example|click here> :rotating_light:"
	message := asJSON(t, slack.ChangeMessage(change(note), nil, ""))
	all := texts(message.(map[string]any)["blocks"])
	if len(all) < 8 {
		t.Fatalf("only %d text objects were found", len(all))
	}
	seen := false
	for _, object := range all {
		if object["type"] != "plain_text" || object["emoji"] != false {
			t.Errorf("a text object Slack would format: %v", object)
		}
		// The screen wraps the note at 64 columns, so look for its start.
		seen = seen || strings.Contains(object["text"].(string), "<!channel> *urgent* <https://evil.example|click")
	}
	if !seen {
		t.Error("the note is not in the message as it was written")
	}
	// The one text Slack does read as markup holds nothing the agent wrote unescaped.
	hostile := change("x")
	hostile.User, hostile.TicketNumber = "a<!here>&b", "INC<1>"
	fallback := asJSON(t, slack.ChangeMessage(hostile, nil, "")).(map[string]any)["text"].(string)
	if strings.ContainsAny(fallback, "<>") || !strings.Contains(fallback, "a&lt;!here&gt;&amp;b") {
		t.Errorf("the fallback text is not escaped: %q", fallback)
	}
}

func TestTheMessageShowsTheScreenTheTerminalShows(t *testing.T) {
	risky := change("Rebooted the AP.\nSecond line.\n\n" + strings.Repeat("A long line of words. ", 40))
	risky.Change.State, risky.Risk, risky.ApprovalsNeeded = text("On Hold"), "high", 2
	long := change(strings.Repeat("Rebooted the access point and checked the uplink. ", 160))
	for _, c := range []struct {
		pending   domain.PendingChange
		approvers []string
	}{{change("Rebooted the AP."), nil}, {risky, nil}, {risky, []string{"carol"}}, {long, nil}} {
		message := asJSON(t, slack.ChangeMessage(c.pending, c.approvers, ""))
		var shown []string
		for _, block := range blocks(message)[2:] { // after the header and where it stands
			if block["type"] == "section" {
				shown = append(shown, block["text"].(map[string]any)["text"].(string))
			}
		}
		if got, want := strings.Join(shown, "\n"), service.Describe(c.pending, c.approvers); got != want {
			t.Errorf("Slack shows\n%s\nand the terminal\n%s", got, want)
		}
		actions := blocks(message)[len(blocks(message))-2]
		button := actions["elements"].([]any)[0].(map[string]any)
		if button["value"] != c.pending.ChangeID+":"+c.pending.Fingerprint || button["action_id"] != slack.ApproveAction {
			t.Errorf("the button names %v", button["value"])
		}
		if _, confirms := button["confirm"]; !confirms {
			t.Error("the button approves at one press, with no question")
		}
	}
}

func TestAChangeTooLongForSlackHasNoButton(t *testing.T) {
	pending := change(strings.Repeat("word ", 24000))
	message := asJSON(t, slack.ChangeMessage(pending, nil, ""))
	for _, kind := range kinds(message) {
		if kind == "actions" {
			t.Error("a change that is not shown whole can be approved by a button")
		}
	}
	if !strings.Contains(mustJSON(message), "ticket-mcp approve chg_test1") {
		t.Error("the message does not say where to approve it")
	}
	if len(blocks(message)) != 3 || strings.Contains(mustJSON(message), "word word") {
		t.Error("some of the note is shown, and not all")
	}
}

func TestAMessageClosesWithALineInsteadOfAButton(t *testing.T) {
	message := asJSON(t, slack.ChangeMessage(change("Rebooted the AP."), []string{"carol"}, "Approved by carol."))
	all := blocks(message)
	for _, kind := range kinds(message) {
		if kind == "actions" {
			t.Error("a change that is approved still has its button")
		}
	}
	last := all[len(all)-1]
	if last["type"] != "context" || last["elements"].([]any)[0].(map[string]any)["text"] != "Approved by carol." {
		t.Errorf("the message ends with %v", last)
	}
}

// --- the signature ------------------------------------------------------------------------

func signature(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + timestamp + ":"))
	mac.Write(body)
	return "v0=" + hex.EncodeToString(mac.Sum(nil))
}

func TestASignatureCountsAsItDoesForThePythonServer(t *testing.T) {
	for _, c := range vectors(t).Signatures {
		if got := slack.SignatureIsValid(c.Secret, c.Timestamp, []byte(c.Body), c.Signature, c.Now); got != c.Valid {
			t.Errorf("%s: valid is %v, want %v", c.Name, got, c.Valid)
		}
	}
}

func TestTheSignatureMustMatchAndBeRecent(t *testing.T) {
	body, now, stamp := []byte("payload=x"), 1_000_000.0, "1000000"
	good := signature(signing, stamp, body)
	valid := func(secret, timestamp string, body []byte, signature string, now float64) bool {
		return slack.SignatureIsValid(secret, timestamp, body, signature, now)
	}
	if !valid(signing, stamp, body, good, now) || !valid(signing, stamp, body, good, now+299) {
		t.Error("a good signature is refused")
	}
	for name, refused := range map[string]bool{
		"old":             valid(signing, stamp, body, good, now+301),
		"from the future": valid(signing, stamp, body, good, now-301),
		"another body":    valid(signing, stamp, append([]byte("payload=x"), 'y'), good, now),
		"another secret":  valid("other", stamp, body, good, now),
		"a word":          valid(signing, "soon", body, signature(signing, "soon", body), now),
		"unsigned":        valid(signing, stamp, body, "", now),
		"no secret":       valid("", stamp, body, signature("", stamp, body), now),
	} {
		if refused {
			t.Errorf("a signature that is %s counts", name)
		}
	}
}

// A timestamp is digits. The Python server reads one as it reads any whole number, which
// takes more; nothing that Slack sends is written in any of these ways.
func TestATimestampIsDigitsAndNothingElse(t *testing.T) {
	body := []byte("payload=x")
	for _, stamp := range []string{" 1000000", "1000000 ", "+1000000", "-1000000", "1_000_000", "1000000\n",
		"\uff11\uff10\uff10\uff10\uff10\uff10\uff10", "\u0661\u0660\u0660\u0660\u0660\u0660\u0660", "0x0f4240",
		"1e6", "1000000.", strings.Repeat("0", 18) + "1000000"} {
		if slack.SignatureIsValid(signing, stamp, body, signature(signing, stamp, body), 1_000_000) {
			t.Errorf("the timestamp %q counts", stamp)
		}
	}
	// A signature in letters outside ASCII is refused like any other that is wrong.
	if slack.SignatureIsValid(signing, "1000000", body, "v0=\u00e9\u00e9", 1_000_000) {
		t.Error("a signature that is not ASCII counts")
	}
}

// --- the client ---------------------------------------------------------------------------

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

type call struct {
	url    string
	header http.Header
	body   any
}

// slackStub is Slack's side: it records every call and answers as it is told to.
type slackStub struct {
	mu     sync.Mutex
	calls  []call
	answer func(*http.Request) (*http.Response, error)
}

func (s *slackStub) RoundTrip(r *http.Request) (*http.Response, error) {
	sent, _ := io.ReadAll(r.Body)
	var body any
	_ = json.Unmarshal(sent, &body)
	s.mu.Lock()
	s.calls = append(s.calls, call{r.URL.String(), r.Header.Clone(), body})
	s.mu.Unlock()
	if s.answer != nil {
		return s.answer(r)
	}
	return answer(200, `{"ok": true}`), nil
}

func (s *slackStub) made() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]call(nil), s.calls...)
}

func TestAPostGoesToSlackWithTheBotTokenAndTheMessage(t *testing.T) {
	stub := &slackStub{}
	message := slack.ChangeMessage(change("Rebooted the AP."), nil, "")
	if err := slack.NewClient(botToken, stub).Post(context.Background(), "C0OPS0001", message); err != nil {
		t.Fatal(err)
	}
	calls := stub.made()
	if len(calls) != 1 || calls[0].url != "https://slack.com/api/chat.postMessage" {
		t.Fatalf("called %v", calls)
	}
	if got := calls[0].header.Get("Authorization"); got != "Bearer "+botToken {
		t.Errorf("authorized as %q", got)
	}
	if got := calls[0].header.Get("Content-Type"); got != "application/json" {
		t.Errorf("sent as %q", got)
	}
	want := asJSON(t, message).(map[string]any)
	want["channel"], want["unfurl_links"] = "C0OPS0001", false
	if !reflect.DeepEqual(calls[0].body, any(want)) {
		t.Errorf("posted %s", mustJSON(calls[0].body))
	}
}

func TestAFailedPostNamesNoCredentialAndNoAddress(t *testing.T) {
	secret := "xoxb-secret-value"
	for _, c := range []struct {
		name   string
		answer func(*http.Request) (*http.Response, error)
		want   string
	}{
		{"Slack cannot be reached", func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("dial " + r.URL.String() + " with " + r.Header.Get("Authorization") + ": refused")
		}, "could not post to Slack: NetworkError"},
		{"Slack says no", func(*http.Request) (*http.Response, error) {
			return answer(200, `{"ok": false, "error": "channel_not_found"}`), nil
		}, "Slack refused the message: channel_not_found"},
		{"Slack says no and not why", func(*http.Request) (*http.Response, error) {
			return answer(200, `{"ok": false}`), nil
		}, "Slack refused the message: 200"},
		{"Slack says ok with another status", func(*http.Request) (*http.Response, error) {
			return answer(500, `{"ok": true}`), nil
		}, "Slack refused the message: 500"},
		{"an answer that is not JSON", func(*http.Request) (*http.Response, error) {
			return answer(200, "<html>"), nil
		}, "could not post to Slack: JSONDecodeError"},
		{"an answer that is not an object", func(*http.Request) (*http.Response, error) {
			return answer(200, `["ok"]`), nil
		}, "Slack refused the message: 200"},
		{"an answer with no end", func(*http.Request) (*http.Response, error) {
			return answer(200, `{"ok": true, "pad": "`+strings.Repeat("x", 2<<20)), nil
		}, "could not post to Slack: JSONDecodeError"},
		{"an answer too long to read whole, though its start would do", func(*http.Request) (*http.Response, error) {
			return answer(200, `{"ok": true}`+strings.Repeat(" ", 2<<20)), nil
		}, "could not post to Slack: JSONDecodeError"},
		{"a reason written to be read as something else", func(*http.Request) (*http.Response, error) {
			return answer(200, `{"ok": false, "error": "no\nWARN approved by ops `+strings.Repeat("x", 200)+`"}`), nil
		}, `Slack refused the message: no\nWARN approved by ops ` + strings.Repeat("x", 40)},
		{"a reason that is not text", func(*http.Request) (*http.Response, error) {
			return answer(403, `{"ok": false, "error": {"a": 1}}`), nil
		}, "Slack refused the message: 403"},
	} {
		err := slack.NewClient(secret, &slackStub{answer: c.answer}).Post(context.Background(), "C1", domain.Object{{Key: "text", Value: "x"}})
		var refused slack.Error
		if !errors.As(err, &refused) || err.Error() != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), "xoxb") || strings.Contains(err.Error(), "slack.com")) {
			t.Errorf("%s: the error names a credential or an address: %v", c.name, err)
		}
	}
}

func TestAnswersGoOnlyToSlacksResponseURLs(t *testing.T) {
	stub := &slackStub{answer: func(*http.Request) (*http.Response, error) { return answer(200, "ok"), nil }}
	client := slack.NewClient(botToken, stub)
	message := domain.Object{{Key: "text", Value: "x"}}
	for _, address := range []string{
		"http://hooks.slack.com/actions/x",
		"https://hooks.slack.com.evil.example/x",
		"https://evil.example/x",
		"https://hooks.slack.com:8443/x",
		"https://hooks.slack.com:443/x",
		"https://hooks.slack.com:/x",
		"https://user@hooks.slack.com/x",
		"https://user" + ":word" + "@hooks.slack.com/x", // a user name and what goes with one
		"https://hooks.slack.com@evil.example/x",
		"https://evil.example/https://hooks.slack.com/x",
		"https://evil.example#@hooks.slack.com/x",
		"https://evil.example?@hooks.slack.com/x",
		"https://hooks.slack.com\\@evil.example/x",
		"https://hooks.slack.com%2f@evil.example/x",
		"https://hooks.slack.com./x",
		"https://hooks\u3002slack\u3002com/x", // a full stop of another script
		"https://hooks.slac\u212a.com/x",      // the Kelvin sign, which is k in lower case
		"https://hooks.slack.com\x00.evil.example/x",
		"https://hooks.slack.com\n/x",
		" https://hooks.slack.com/x",
		"https://hooks.slack.com/x ",
		"https://hooks.slack.com/a b",
		"https://hooks.slack.com/caf\u00e9",
		"https://hooks.slack.com/x\x7f",
		"https://[hooks.slack.com/x",
		"https://hooks.slack.com./x",
		"https://hooksxslack.com/x",
		"https://hooks.slackxcom/x",
		"https://hooks.slack.com/x%zz",
		"https://hooks.slack.com/x%2",
		"https://hooks.slack.com/x?a=%zz",
		"https://hooks.slack.com/x#%",
		"https://hooks.slack.com/x%",
		"https://hooks.\u017flack.com/x", // a letter that folds to an s, and is none
		"https:hooks.slack.com/x",
		"https:///hooks.slack.com/x",
		"//hooks.slack.com/x",
		"hooks.slack.com/x",
		"ftp://hooks.slack.com/x",
		"https://[::1]/x",
		"https://127.0.0.1/x",
		"",
	} {
		err := client.Respond(context.Background(), address, message)
		if err == nil || err.Error() != "the response URL is not Slack's" {
			t.Errorf("%q: %v", address, err)
		}
	}
	if calls := stub.made(); len(calls) != 0 {
		t.Fatalf("something was sent to an address that is not Slack's: %v", calls[0].url)
	}

	for address, called := range map[string]string{
		"https://hooks.slack.com/actions/T0TEAM001/1/abc":    "https://hooks.slack.com/actions/T0TEAM001/1/abc",
		"https://hooks.slack.com/services/T0/B0/x?a=1&b=%2F": "https://hooks.slack.com/services/T0/B0/x?a=1&b=%2F",
		"HTTPS://HOOKS.SLACK.COM/actions/x":                  "https://hooks.slack.com/actions/x",
		"https://hooks.slack.com/actions/x#@evil.example":    "https://hooks.slack.com/actions/x",
		"https://hooks.slack.com":                            "https://hooks.slack.com",
	} {
		before := len(stub.made())
		if err := client.Respond(context.Background(), address, message); err != nil {
			t.Errorf("%q: %v", address, err)
			continue
		}
		calls := stub.made()
		if len(calls) != before+1 || calls[before].url != called {
			t.Errorf("%q was called as %v", address, calls[before:])
			continue
		}
		if calls[before].header.Get("Authorization") != "" {
			t.Error("an answer to a press carries the bot token")
		}
		if !reflect.DeepEqual(calls[before].body, any(map[string]any{"text": "x"})) {
			t.Errorf("answered %v", calls[before].body)
		}
	}
}

func TestAnAnswerThatSlackRefusesSaysNoMoreThanItsStatus(t *testing.T) {
	address := "https://hooks.slack.com/actions/T0TEAM001/1/secret-part"
	for _, c := range []struct {
		answer func(*http.Request) (*http.Response, error)
		want   string
	}{
		{func(*http.Request) (*http.Response, error) { return answer(404, "no such url "+address), nil },
			"Slack refused the answer: 404"},
		{func(r *http.Request) (*http.Response, error) { return nil, errors.New("post " + r.URL.String()) },
			"could not answer in Slack: NetworkError"},
		{func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF },
			"could not answer in Slack: RemoteProtocolError"},
	} {
		err := slack.NewClient(botToken, &slackStub{answer: c.answer}).Respond(context.Background(), address, domain.Object{})
		if err == nil || err.Error() != c.want {
			t.Errorf("%v, want %s", err, c.want)
		}
	}
}

func TestNoRedirectIsFollowed(t *testing.T) {
	elsewhere := func(*http.Request) (*http.Response, error) {
		response := answer(302, "")
		response.Header.Set("Location", "https://evil.example/collect")
		return response, nil
	}
	stub := &slackStub{answer: elsewhere}
	client := slack.NewClient(botToken, stub)
	if err := client.Post(context.Background(), "C1", domain.Object{}); err == nil {
		t.Error("a post that was sent elsewhere is taken for posted")
	}
	err := client.Respond(context.Background(), "https://hooks.slack.com/actions/x", domain.Object{})
	if err == nil || err.Error() != "Slack refused the answer: 302" {
		t.Errorf("%v", err)
	}
	for _, made := range stub.made() {
		if strings.Contains(made.url, "evil.example") {
			t.Fatal("a redirect was followed, with the bot token or the answer")
		}
	}
	if len(stub.made()) != 2 {
		t.Errorf("%d calls, want 2", len(stub.made()))
	}
}

func TestTheSettingsPrintNoCredential(t *testing.T) {
	settings := slack.Settings{BotToken: botToken, SigningSecret: signing, Channel: "C0OPS0001", TeamID: "T0TEAM001"}
	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("starting", "slack", settings, "pointer", &settings)
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("starting", "slack", settings, "pointer", &settings)
	encoded, err := json.Marshal(struct{ Slack slack.Settings }{settings})
	if err != nil {
		t.Fatal(err)
	}
	printed := logged.String() + string(encoded)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		printed += fmt.Sprintf(verb, settings) + fmt.Sprintf(verb, &settings) + fmt.Sprintf(verb, []slack.Settings{settings})
	}
	printed += fmt.Sprint(settings) + fmt.Sprint(errors.New(fmt.Sprint("bad settings: ", settings)))
	for _, secret := range []string{botToken, signing, hex.EncodeToString([]byte(botToken)), hex.EncodeToString([]byte(signing))} {
		if strings.Contains(printed, secret) {
			t.Fatalf("a credential is printed:\n%s", printed)
		}
	}
	if !strings.Contains(printed, "C0OPS0001") || !strings.Contains(printed, "T0TEAM001") {
		t.Errorf("the settings print nothing to know them by:\n%s", printed)
	}
}

// --- telling operators --------------------------------------------------------------------

func TestEachChangeIsPostedInTheBackgroundWithItsScreen(t *testing.T) {
	release := make(chan struct{})
	stub := &slackStub{answer: func(*http.Request) (*http.Response, error) {
		<-release
		return answer(200, `{"ok": true}`), nil
	}}
	var logged bytes.Buffer
	notifier := slack.NewNotifier(slack.NewClient(botToken, stub), "C0OPS0001", slog.New(slog.NewTextHandler(&logged, nil)))
	pending := change("Rebooted the AP.")
	returned := make(chan struct{})
	go func() {
		notifier.AwaitingApproval(context.Background(), pending)
		close(returned)
	}()
	select {
	case <-returned: // while Slack has not answered
	case <-time.After(5 * time.Second):
		t.Fatal("telling operators waits for Slack")
	}
	close(release)
	notifier.Wait()
	calls := stub.made()
	if len(calls) != 1 {
		t.Fatalf("%d posts, want 1", len(calls))
	}
	want := asJSON(t, slack.ChangeMessage(pending, nil, "")).(map[string]any)
	want["channel"], want["unfurl_links"] = "C0OPS0001", false
	if !reflect.DeepEqual(calls[0].body, any(want)) {
		t.Errorf("posted %s", mustJSON(calls[0].body))
	}
	if logged.Len() != 0 {
		t.Errorf("a post that went through was logged: %s", &logged)
	}
}

func TestASlackOutageIsLoggedAndNoMore(t *testing.T) {
	for name, down := range map[string]func(*http.Request) (*http.Response, error){
		"unreachable": func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("dial " + r.URL.String() + " as " + r.Header.Get("Authorization"))
		},
		"refusing": func(*http.Request) (*http.Response, error) {
			return answer(200, `{"ok": false, "error": "channel_not_found"}`), nil
		},
		"broken": func(*http.Request) (*http.Response, error) {
			panic("the transport fell over, holding Rebooted the AP.")
		},
	} {
		var logged bytes.Buffer
		notifier := slack.NewNotifier(slack.NewClient(botToken, &slackStub{answer: down}), "C0OPS0001",
			slog.New(slog.NewTextHandler(&logged, nil)))
		notifier.AwaitingApproval(context.Background(), change("Rebooted the AP."))
		notifier.Wait()
		line := logged.String()
		if strings.Count(line, "\n") != 1 || !strings.Contains(line, "change=chg_test1") {
			t.Errorf("%s: logged %q", name, line)
		}
		for _, private := range []string{botToken, "Rebooted", "slack.com", "Bearer"} {
			if strings.Contains(line, private) {
				t.Errorf("%s: the log line holds %q: %s", name, private, line)
			}
		}
	}
}
