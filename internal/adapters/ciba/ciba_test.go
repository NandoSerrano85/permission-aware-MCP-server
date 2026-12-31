package ciba_test

// The identity provider's client, as tests/test_push_approvals.py tests the Python
// server's. What the Python server sends and makes of each answer is replayed from
// evals/vectors.json; what a replay cannot show has tests of its own below.

import (
	"bytes"
	"context"
	"encoding/hex"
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
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/ciba"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

type recorded struct {
	Issuer, Resource, Client string
	ClientKey                string `json:"client_key"`
	Document                 string
	Discovery                []struct {
		Name, Issuer string
		Answer       []any
		Sent         [][]any
		Result       []string
		Error        *string
	}
	Starts []struct {
		Name    string
		Details json.RawMessage
		Answer  []any
		Sent    [][]any
		Result  *struct {
			ID                string
			Expires, Interval float64
		}
		Error     *string
		Transient bool
	}
	Polls []struct {
		Name   string
		Answer []any
		Sent   [][]any
		Result *struct {
			Status  string
			IDToken *string `json:"id_token"`
		}
		Error     *string
		Transient bool
	}
}

func vectors(t *testing.T) recorded {
	t.Helper()
	data, err := os.ReadFile("../../../evals/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var all struct {
		Push recorded `json:"push"`
	}
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	if len(all.Push.Discovery) < 30 || len(all.Push.Starts) < 30 || len(all.Push.Polls) < 25 {
		t.Fatal("the push vectors are missing")
	}
	return all.Push
}

// provider answers each request with the next of what it is given, and keeps the requests.
type provider struct {
	t       *testing.T
	client  string
	secret  string
	answers [][]any
	sent    [][]any
	header  []http.Header
}

// failures are the ways a call can fail, as the Python server's HTTP library names them.
var failures = map[string]error{
	"ConnectError":        &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
	"ReadTimeout":         context.DeadlineExceeded,
	"RemoteProtocolError": io.EOF,
}

func (p *provider) RoundTrip(r *http.Request) (*http.Response, error) {
	p.header = append(p.header, r.Header)
	if r.Method == http.MethodGet {
		p.sent = append(p.sent, []any{r.Method, r.URL.String()})
	} else {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		form, err := url.ParseQuery(string(body))
		if err != nil || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			p.t.Errorf("sent %q as %q", body, r.Header.Get("Content-Type"))
		}
		if form.Get("client_id") != p.client || form.Get("client_secret") != p.secret {
			p.t.Error("sent without the client's credentials")
		}
		form.Del("client_id")
		form.Del("client_secret")
		fields := map[string]any{}
		for name, values := range form {
			if len(values) != 1 {
				p.t.Errorf("%s was sent %d times", name, len(values))
			}
			fields[name] = values[0]
		}
		p.sent = append(p.sent, []any{r.Method, r.URL.String(), fields})
	}
	if len(p.answers) == 0 {
		p.t.Error("asked more often than expected")
		return nil, errors.New("no answer is left")
	}
	next := p.answers[0]
	p.answers = p.answers[1:]
	if next[0] == "fail" {
		failure, known := failures[next[1].(string)]
		if !known {
			p.t.Fatalf("an unknown failure: %v", next[1])
		}
		return nil, failure
	}
	return &http.Response{StatusCode: int(next[0].(float64)), Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(next[1].(string))), Request: r}, nil
}

// readable is what was sent, with the details as the provider reads them and not as they
// were spelled.
func readable(t *testing.T, sent [][]any) any {
	t.Helper()
	var out []any
	for _, request := range sent {
		copied := append([]any{}, request...)
		if len(copied) == 3 {
			fields := map[string]any{}
			for name, value := range copied[2].(map[string]any) {
				if name == "authorization_details" {
					var details any
					if err := json.Unmarshal([]byte(value.(string)), &details); err != nil {
						t.Fatal(err)
					}
					value = details
				}
				fields[name] = value
			}
			copied[2] = fields
		}
		out = append(out, copied)
	}
	return out
}

func sameRequests(t *testing.T, got, want [][]any) {
	t.Helper()
	if g, w := readable(t, got), readable(t, want); !reflect.DeepEqual(g, w) {
		t.Errorf("sent\n%v\nwant\n%v", g, w)
	}
}

func sameError(t *testing.T, err error, want *string, transient bool) {
	t.Helper()
	var refused *ciba.Error
	if want == nil || !errors.As(err, &refused) || err.Error() != *want || refused.Transient != transient ||
		ciba.IsTransient(err) != transient {
		t.Errorf("refused with %v (%v), want %v", err, ciba.IsTransient(err), want)
	}
}

func TestDiscoveryIsReadAsThePythonServerReadsIt(t *testing.T) {
	all := vectors(t)
	for _, c := range all.Discovery {
		t.Run(c.Name, func(t *testing.T) {
			side := &provider{t: t, client: all.Client, secret: all.ClientKey, answers: [][]any{c.Answer}}
			client, err := ciba.NewClient(ciba.Settings{ClientID: all.Client, ClientSecret: all.ClientKey},
				c.Issuer, all.Resource, side)
			sameRequests(t, side.sent, c.Sent)
			if err != nil {
				// Which of them may pass is this server's own: the Python server asks once.
				sameError(t, err, c.Error, slices.Contains([]string{"unwell", "not reached", "too slow"}, c.Name))
				return
			}
			if c.Error != nil {
				t.Fatalf("taken, want %s", *c.Error)
			}
			// Where it then sends its two calls.
			side.sent, side.answers = nil, [][]any{{400.0, "{}"}, {400.0, "{}"}}
			_, _ = client.Start("carol", "x", 300, nil)
			_, _ = client.Poll("req-1")
			for i, want := range c.Result {
				if got := side.sent[i][1].(string); !strings.EqualFold(got[:5], want[:5]) || got[5:] != want[5:] {
					t.Errorf("call %d went to %s, want %s", i, got, want)
				}
			}
		})
	}
}

// begun is a client that has read the discovery document.
func begun(t *testing.T, all recorded) (*ciba.Client, *provider) {
	t.Helper()
	side := &provider{t: t, client: all.Client, secret: all.ClientKey, answers: [][]any{{200.0, all.Document}}}
	client, err := ciba.NewClient(ciba.Settings{ClientID: all.Client, ClientSecret: all.ClientKey},
		all.Issuer, all.Resource, side)
	if err != nil {
		t.Fatal(err)
	}
	side.sent, side.header = nil, nil
	return client, side
}

func TestARequestIsMadeAndItsAnswerReadAsThePythonServerDoes(t *testing.T) {
	all := vectors(t)
	for _, c := range all.Starts {
		t.Run(c.Name, func(t *testing.T) {
			client, side := begun(t, all)
			side.answers = [][]any{c.Answer}
			var details []any
			if read, err := domain.Decode(c.Details); err != nil {
				t.Fatal(err)
			} else if read != nil {
				details = read.([]any)
			}
			got, err := client.Start("carol@example.test", "INC1:set:x:for:a+b", 300, details)
			sameRequests(t, side.sent, c.Sent)
			switch {
			case err != nil:
				sameError(t, err, c.Error, c.Transient)
			case c.Result == nil:
				t.Errorf("begun: %+v, want %s", got, *c.Error)
			case got != ciba.Started{RequestID: c.Result.ID, ExpiresIn: c.Result.Expires, Interval: c.Result.Interval}:
				t.Errorf("got %+v, want %+v", got, *c.Result)
			}
		})
	}
}

func TestAPollIsReadAsThePythonServerReadsIt(t *testing.T) {
	all := vectors(t)
	statuses := map[string]ciba.Status{"pending": ciba.Pending, "slow_down": ciba.SlowDown,
		"rejected": ciba.Rejected, "expired": ciba.Expired, "approved": ciba.Approved}
	for _, c := range all.Polls {
		t.Run(c.Name, func(t *testing.T) {
			client, side := begun(t, all)
			side.answers = [][]any{c.Answer}
			got, err := client.Poll("req/1+2 3")
			sameRequests(t, side.sent, c.Sent)
			if err != nil {
				sameError(t, err, c.Error, c.Transient)
				return
			}
			if c.Result == nil {
				t.Fatalf("answered %+v, want %s", got, *c.Error)
			}
			want := ciba.Answer{Status: statuses[c.Result.Status]}
			if c.Result.IDToken != nil {
				want.IDToken = *c.Result.IDToken
			}
			if got != want {
				t.Errorf("answered %+v, want %+v", got, want)
			}
		})
	}
}

// --- what the vectors cannot hold ----------------------------------------------------------

const (
	issuer = "https://login.example.test/"
	secret = "test-client-secret"
)

// roundTrip is a provider in one function.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(status int, body io.Reader) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(body)}
}

const document = `{"issuer":"https://login.example.test/","backchannel_authentication_endpoint":` +
	`"https://login.example.test/bc","token_endpoint":"https://login.example.test/token"}`

// against is a client whose calls after discovery are answered by f.
func against(t *testing.T, f roundTrip) *ciba.Client {
	t.Helper()
	client, err := ciba.NewClient(ciba.Settings{ClientID: "c", ClientSecret: secret}, issuer, "r",
		roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				return answer(200, strings.NewReader(document)), nil
			}
			return f(r)
		}))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// A preview waits for a push to be sent, so no call may wait for a provider that is silent.
func TestEveryCallHasAnEnd(t *testing.T) {
	calls := 0
	ends := roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if by, set := r.Context().Deadline(); !set || time.Until(by) > 10*time.Second {
			t.Errorf("%s may take until %v", r.URL.Path, by)
		}
		return answer(200, strings.NewReader(document)), nil
	})
	client, err := ciba.NewClient(ciba.Settings{ClientID: "c", ClientSecret: secret}, issuer, "r", ends)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = client.Start("carol", "x", 300, nil)
	_, _ = client.Poll("req-1")
	if calls != 3 {
		t.Errorf("%d calls", calls)
	}
}

func TestTheSecretIsSentToTheEndpointsAndNowhereElse(t *testing.T) {
	asked := 0
	client := against(t, func(r *http.Request) (*http.Response, error) {
		asked++
		if r.URL.Host != "login.example.test" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("sent to %s", r.URL)
		}
		moved := answer(307, strings.NewReader("{}"))
		moved.Header.Set("Location", "https://elsewhere.example.test/take")
		return moved, nil
	})
	if _, err := client.Start("carol", "x", 300, nil); err == nil || strings.Contains(err.Error(), "elsewhere") {
		t.Errorf("a redirect: %v", err)
	}
	if _, err := client.Poll("req-1"); err == nil {
		t.Error("a redirect was taken for an answer")
	}
	if asked != 2 {
		t.Errorf("%d calls: a redirect was followed", asked)
	}
}

func TestDiscoveryFollowsNoRedirect(t *testing.T) {
	asked := 0
	_, err := ciba.NewClient(ciba.Settings{ClientID: "c", ClientSecret: secret}, issuer, "r",
		roundTrip(func(*http.Request) (*http.Response, error) {
			asked++
			moved := answer(302, strings.NewReader(document))
			moved.Header.Set("Location", "https://elsewhere.example.test/")
			return moved, nil
		}))
	if err == nil || err.Error() != "discovery failed: HTTPStatusError" || asked != 1 {
		t.Errorf("%d calls: %v", asked, err)
	}
}

func TestTheSecretIsShownByNothingThatPrintsTheSettings(t *testing.T) {
	settings := ciba.Settings{ClientID: "c", ClientSecret: secret, ShowsDetails: true}
	var log bytes.Buffer
	for _, handler := range []slog.Handler{slog.NewTextHandler(&log, nil), slog.NewJSONHandler(&log, nil)} {
		slog.New(handler).Info("x", "settings", settings, "pointer", &settings, "in", []any{settings})
	}
	encoded, err := json.Marshal(struct{ S ciba.Settings }{settings})
	if err != nil {
		t.Fatal(err)
	}
	said := log.String() + string(encoded) + fmt.Sprint(settings) + settings.String()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, value := range []any{settings, &settings, []ciba.Settings{settings}, struct{ S ciba.Settings }{settings}} {
			said += fmt.Sprintf(verb, value)
		}
	}
	client := against(t, nil)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
		said += fmt.Sprintf(verb, client) + fmt.Sprintf(verb, *client)
	}
	for _, shown := range []string{secret, hex.EncodeToString([]byte(secret))} {
		if strings.Contains(said, shown) {
			t.Error("the client secret is shown")
		}
	}
}

func TestAnErrorHoldsNothingOfWhatWasAnsweredOrAsked(t *testing.T) {
	client := against(t, func(r *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: errors.New("carol " + secret)}
	})
	_, started := client.Start("carol", "x", 300, nil)
	_, polled := client.Poll("req-1")
	client = against(t, func(*http.Request) (*http.Response, error) {
		return answer(400, strings.NewReader(`{"error":"unknown_user_id","error_description":"carol?"}`)), nil
	})
	_, refused := client.Start("carol", "x", 300, nil)
	for _, err := range []error{started, polled, refused} {
		if err == nil || strings.Contains(err.Error(), "carol") || strings.Contains(err.Error(), secret) ||
			strings.Contains(err.Error(), "example.test") {
			t.Errorf("said %v", err)
		}
	}
}

func TestAnAnswerCutShortOrTooLongIsNotRead(t *testing.T) {
	whole := `{"id_token":"id-token-carol"}`
	client := against(t, func(*http.Request) (*http.Response, error) {
		return answer(200, io.MultiReader(strings.NewReader(whole), iotest.ErrReader(io.ErrUnexpectedEOF))), nil
	})
	if _, err := client.Poll("req-1"); !ciba.IsTransient(err) ||
		err.Error() != "the authorization server: RemoteProtocolError" {
		t.Errorf("cut short: %v", err)
	}
	for name, body := range map[string]string{
		"a megabyte of spaces after it": whole + strings.Repeat(" ", 1<<20),
		"a great many values":           `{"x":[` + strings.Repeat("0,", 20_000) + `0],` + whole[1:],
	} {
		client = against(t, func(*http.Request) (*http.Response, error) {
			return answer(200, strings.NewReader(body)), nil
		})
		if got, err := client.Poll("req-1"); err == nil || got.IDToken != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Python takes true for the number 1, and this server does not: a provider that writes it
// is not saying how long.
func TestALengthOfTimeIsAWholeNumber(t *testing.T) {
	for body, want := range map[string]ciba.Started{
		`{"auth_req_id":"r","expires_in":true}`:                   {},
		`{"auth_req_id":"r","expires_in":1e2}`:                    {},
		`{"auth_req_id":"r","expires_in":300,"interval":true}`:    {RequestID: "r", ExpiresIn: 300, Interval: 5},
		`{"auth_req_id":"r","expires_in":300,"interval":1000000}`: {RequestID: "r", ExpiresIn: 300, Interval: 1e6},
		`{"auth_req_id":"r","expires_in":1` + strings.Repeat("0", 400) + `}`: {
			RequestID: "r", ExpiresIn: math.Inf(1), Interval: 5},
	} {
		client := against(t, func(*http.Request) (*http.Response, error) {
			return answer(200, strings.NewReader(body)), nil
		})
		got, err := client.Start("carol", "x", 300, nil)
		if got != want || (err == nil) != (want != ciba.Started{}) {
			t.Errorf("%.80s: %+v, %v", body, got, err)
		}
	}
}

func TestADiscoveryDocumentOfOtherBytesIsRefused(t *testing.T) {
	for body, want := range map[string]string{
		"{\"issuer\":\"\xff\"}": "discovery failed: UnicodeDecodeError",
		strings.Replace(document, "https://login.example.test/token", "https://login.example.test:port/t", 1): "the discovery document has no token_endpoint",
		strings.Replace(document, "https://login.example.test/token", "https://%zz/t", 1):                     "the discovery document has no token_endpoint",
	} {
		_, err := ciba.NewClient(ciba.Settings{ClientID: "c", ClientSecret: secret}, issuer, "r",
			roundTrip(func(*http.Request) (*http.Response, error) { return answer(200, strings.NewReader(body)), nil }))
		if err == nil || err.Error() != want {
			t.Errorf("%q: %v", body, err)
		}
	}
	if _, err := ciba.NewClient(ciba.Settings{}, "https://a b/", "r", roundTrip(nil)); err == nil {
		t.Error("an issuer that is no address was asked")
	}
}
