package zendesk_test

// What the cases of recorded/vectors.json cannot hold: where credentials go, what is shown
// when something fails, and calls made at the same time.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/zendesk"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const (
	site      = "https://example.zendesk.com"
	token     = "not-a-real-token"
	clientID  = "client-0001"
	groups    = `{"groups":[{"id":11,"name":"Support"}],"next_page":null}`
	oneTicket = `{"ticket":{"id":1234,"subject":"Printer","status":"open","group_id":11,"updated_at":"u"}}`
)

// Built at run time, so that no line of this file reads as a secret to a scanner.
var secret = strings.Join([]string{"not", "a", "real", "secret"}, "-")

func withToken(t *testing.T, system *standin.System) *zendesk.Backend {
	t.Helper()
	backend, err := zendesk.New(site, token, zendesk.Options{Transport: system})
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

func withClient(t *testing.T, system *standin.System) *zendesk.Backend {
	t.Helper()
	backend, err := zendesk.New(site, "", zendesk.Options{Transport: system, ClientID: clientID, ClientSecret: secret})
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

// account is a Zendesk that numbers the tokens it issues, and refuses those in refused.
type account struct {
	mu      sync.Mutex
	issued  int
	refused map[string]bool
}

func (a *account) handle(seen standin.Sent) *standin.Answer {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case seen.Path == "/oauth/tokens":
		a.issued++
		answer := standin.OK(fmt.Sprintf(`{"access_token":"tok-%d","expires_in":3600}`, a.issued))
		return &answer
	case seen.Authorization != nil && a.refused[strings.TrimPrefix(*seen.Authorization, "Bearer ")]:
		return &standin.Answer{Status: 401}
	case seen.Path == "/api/v2/groups":
		answer := standin.OK(groups)
		return &answer
	}
	answer := standin.OK(oneTicket)
	return &answer
}

func (a *account) refuse(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.refused = map[string]bool{token: true}
}

func count(requests []standin.Sent, path string) (n int) {
	for _, request := range requests {
		if request.Path == path {
			n++
		}
	}
	return n
}

func refused(t *testing.T, err error, words string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), words) {
		t.Fatalf("%v, not %q", err, words)
	}
	for _, hidden := range []string{"example.zendesk", token, secret, clientID, "tok-", "evil"} {
		if strings.Contains(err.Error(), hidden) {
			t.Fatalf("%q is shown: %v", hidden, err)
		}
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	// The stand-in is the transport, which never follows one. This is the client's doing.
	note := "n"
	for _, status := range []int{301, 302, 303, 307, 308} {
		system := &standin.System{Handle: func(standin.Sent) *standin.Answer {
			return &standin.Answer{Status: status, Headers: map[string]string{"Location": "https://evil.example.test/api/v2/tickets/1234"}}
		}}
		backend := withToken(t, system)
		_, err := backend.GetTicket(context.Background(), "1234")
		refused(t, err, fmt.Sprintf("ticketing system returned HTTP %d", status))
		_, err = backend.UpdateTicket(context.Background(), domain.Ticket{SysID: "1234"}, domain.Change{WorkNote: &note})
		refused(t, err, fmt.Sprintf("ticketing system returned HTTP %d", status))
		requests := system.Sent()
		if len(requests) != 2 || requests[0].To != site || requests[1].To != site {
			t.Fatalf("%+v", requests)
		}
	}
}

func TestTheRequestForATokenFollowsNoRedirectEither(t *testing.T) {
	// It carries the client's secret, which goes to the account's own host only.
	for _, status := range []int{301, 302, 303, 307, 308} {
		system := &standin.System{Handle: func(standin.Sent) *standin.Answer {
			return &standin.Answer{Status: status, Headers: map[string]string{"Location": "https://evil.example.test/oauth/tokens"}}
		}}
		_, err := withClient(t, system).GetTicket(context.Background(), "1234")
		refused(t, err, fmt.Sprintf("gave no token for the OAuth client (HTTP %d)", status))
		requests := system.Sent()
		if len(requests) != 1 || requests[0].To != site || requests[0].Path != "/oauth/tokens" {
			t.Fatalf("%+v", requests)
		}
	}
}

func TestTheSecretIsSentOnlyToAskForAToken(t *testing.T) {
	system := &standin.System{Handle: (&account{}).handle}
	backend, note := withClient(t, system), "n"
	if _, err := backend.GetTicket(context.Background(), "1234"); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.UpdateTicket(context.Background(), domain.Ticket{SysID: "1234"}, domain.Change{WorkNote: &note}); err != nil {
		t.Fatal(err)
	}
	requests := system.Sent()
	if len(requests) != 4 {
		t.Fatalf("%d requests", len(requests))
	}
	for i, request := range requests {
		asks := request.Path == "/oauth/tokens"
		if asks != (i == 0) || request.To != site {
			t.Fatalf("request %d goes to %s%s", i, request.To, request.Path)
		}
		if holds := strings.Contains(request.Body, secret); holds != asks {
			t.Fatalf("request %d: the secret is sent: %v", i, holds)
		}
		if asks && request.Authorization != nil {
			t.Fatal("the request for a token is signed with one")
		}
		if !asks && (request.Authorization == nil || *request.Authorization != "Bearer tok-1") {
			t.Fatalf("request %d is signed %v", i, request.Authorization)
		}
	}
}

func TestFirstCallsAtTheSameTimeFetchOneTokenAndReadTheGroupsOnce(t *testing.T) {
	system := &standin.System{Handle: (&account{}).handle}
	backend := withClient(t, system)
	var wait sync.WaitGroup
	for range 24 {
		wait.Go(func() {
			found, err := backend.GetTicket(context.Background(), "1234")
			if err != nil || found.AssignmentGroup != "Support" {
				t.Errorf("%+v %v", found, err)
			}
		})
	}
	wait.Wait()
	requests := system.Sent()
	if count(requests, "/oauth/tokens") != 1 || count(requests, "/api/v2/groups") != 1 || len(requests) != 26 {
		t.Fatalf("%d for a token, %d for groups, %d in all", count(requests, "/oauth/tokens"), count(requests, "/api/v2/groups"), len(requests))
	}
}

// together holds back the calls signed with one token until all of them are waiting, so
// that every one is refused while the others still hold the old token.
type together struct {
	next http.RoundTripper

	mu      sync.Mutex
	with    string
	left    int
	arrived chan struct{}
}

func (g *together) hold(token string, calls int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.with, g.left, g.arrived = "Bearer "+token, calls, make(chan struct{})
}

func (g *together) RoundTrip(request *http.Request) (*http.Response, error) {
	g.mu.Lock()
	arrived := g.arrived
	if arrived != nil && request.Header.Get("Authorization") == g.with && g.left > 0 {
		if g.left--; g.left == 0 {
			close(arrived)
		}
		g.mu.Unlock()
		<-arrived
	} else {
		g.mu.Unlock()
	}
	return g.next.RoundTrip(request)
}

func TestCallsRefusedAtTheSameTimeFetchOneNewToken(t *testing.T) {
	zendeskAccount := &account{}
	system := &standin.System{Handle: zendeskAccount.handle}
	gate := &together{next: system}
	backend, err := zendesk.New(site, "", zendesk.Options{Transport: gate, ClientID: clientID, ClientSecret: secret})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.GetTicket(context.Background(), "1234"); err != nil {
		t.Fatal(err)
	}
	zendeskAccount.refuse("tok-1")
	gate.hold("tok-1", 24)
	var wait sync.WaitGroup
	for range 24 {
		wait.Go(func() {
			if _, err := backend.GetTicket(context.Background(), "1234"); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if asked := count(system.Sent(), "/oauth/tokens"); asked != 2 {
		t.Fatalf("%d requests for a token", asked)
	}
	// A new token that is refused as well is not replaced again: the call fails.
	zendeskAccount.refuse("tok-2")
	if _, err := backend.GetTicket(context.Background(), "1234"); err != nil {
		t.Fatal(err) // tok-2 is refused, tok-3 fetched, and the call made once more
	}
	zendeskAccount.mu.Lock()
	zendeskAccount.refused = map[string]bool{"tok-3": true, "tok-4": true}
	zendeskAccount.mu.Unlock()
	_, err = backend.GetTicket(context.Background(), "1234")
	refused(t, err, "refused the account's credentials or role")
	if asked := count(system.Sent(), "/oauth/tokens"); asked != 4 {
		t.Fatalf("%d requests for a token", asked)
	}
}

func TestATokenAnswerThatIsTooLongIsNotAToken(t *testing.T) {
	const held = `"access_token":"tok-1","expires_in":3600`
	for _, body := range []string{
		`{` + held + `,"padding":"` + strings.Repeat("x", 64<<10) + `"}`,
		`{` + held + `}` + strings.Repeat(" ", 64<<10),
	} {
		system := &standin.System{Answers: []standin.Answer{standin.OK(body)}}
		_, err := withClient(t, system).GetTicket(context.Background(), "1234")
		refused(t, err, "ticketing system returned an unexpected response")
		if len(system.Sent()) != 1 {
			t.Fatal("a call was made with it")
		}
	}
	system := &standin.System{Answers: []standin.Answer{standin.OK(`{` + held + `}` + strings.Repeat(" ", 32<<10)), standin.OK(`{"ticket":{"id":1,"status":"open","updated_at":"u"}}`)}}
	if _, err := withClient(t, system).GetTicket(context.Background(), "1234"); err != nil {
		t.Fatal(err)
	}
}

func TestAFailureToReachZendeskNamesNoAddressAndNoCredential(t *testing.T) {
	told := "cannot reach " + site + " with " + token + " or " + secret
	for kind, failure := range map[string]error{
		"ConnectError":        &net.OpError{Op: "dial", Net: "tcp", Err: errors.New(told)},
		"ConnectTimeout":      &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded},
		"ReadTimeout":         &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded},
		"ReadError":           &net.OpError{Op: "read", Net: "tcp", Err: errors.New(told)},
		"WriteError":          &net.OpError{Op: "write", Net: "tcp", Err: errors.New(told)},
		"RemoteProtocolError": io.ErrUnexpectedEOF,
		"NetworkError":        errors.New(told),
	} {
		for _, backend := range []*zendesk.Backend{withToken(t, &standin.System{Fail: failure}), withClient(t, &standin.System{Fail: failure})} {
			_, err := backend.SearchTickets(context.Background(), "x", 1, []string{"Support"}, 0)
			if err == nil || err.Error() != "ticketing system unreachable ("+kind+")" || errors.Unwrap(err) != nil {
				t.Fatalf("%s: %v", kind, err)
			}
		}
	}
}

func TestCredentialsAreOnlyEverSentToAZendeskHostOverTLS(t *testing.T) {
	for _, address := range []string{
		"http://example.zendesk.com", "https://evil.example.test", "https://zendesk.com.evil.example.test", "",
		"ftp://example.zendesk.com", "https://example.zendesk.com.", "https://.zendesk.com", "https://zendesk.com",
		"https://example.zendesk.com@evil.example.test", "https://evil.example.test/.zendesk.com",
		"https://evil.example.test#.zendesk.com", "https://evil.example.test?x=.zendesk.com", "example.zendesk.com",
		"https://[::1]", "https://example.zendesk.com\\@evil.example.test", "https://examplezendesk.com",
	} {
		for _, options := range []zendesk.Options{{}, {ClientID: clientID, ClientSecret: secret}} {
			given := token
			if options.ClientID != "" {
				given = ""
			}
			if _, err := zendesk.New(address, given, options); err == nil || err.Error() != "ZENDESK_URL must be an https zendesk.com address" {
				t.Fatalf("%q: %v", address, err)
			}
		}
	}
	// Whatever else the address holds, requests go to the host and nowhere else.
	for _, address := range []string{
		"https://EXAMPLE.Zendesk.com/", "https://example.zendesk.com:8443/x?y#z", " https://example.zendesk.com\n",
	} {
		system := &standin.System{Handle: (&account{}).handle}
		backend, err := zendesk.New(address, "", zendesk.Options{Transport: system, ClientID: clientID, ClientSecret: secret})
		if err != nil {
			t.Fatalf("%q: %v", address, err)
		}
		if _, err := backend.GetTicket(context.Background(), "1234"); err != nil {
			t.Fatal(err)
		}
		for _, request := range system.Sent() {
			if request.To != site {
				t.Fatalf("%q: a request goes to %s", address, request.To)
			}
		}
	}
}

func TestNothingPrintsWhatIsHidden(t *testing.T) {
	system := &standin.System{Handle: (&account{}).handle}
	fetching := withClient(t, system)
	if _, err := fetching.GetTicket(context.Background(), "1234"); err != nil {
		t.Fatal(err)
	}
	for _, backend := range []*zendesk.Backend{withToken(t, system), fetching} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			shown := fmt.Sprintf(format, backend)
			for _, hidden := range []string{"not-a-real", "example", clientID, "tok-1", "Support"} {
				if strings.Contains(shown, hidden) {
					t.Fatalf("%s shows %q: %s", format, hidden, shown)
				}
			}
		}
	}
}

func TestATicketWhoseIdIsNotOneIsNeitherReadNorWritten(t *testing.T) {
	system := &standin.System{Handle: (&account{}).handle}
	backend, note := withToken(t, system), "n"
	for _, id := range []string{
		"12/../../users/1", "12?include=users", "12#x", "1 2", "1%2F2", "..", "", "0", "-4", "012", "12.json",
		"12\n", "1234567890123", "１２", "12/comments",
	} {
		if _, err := backend.GetTicket(context.Background(), id); err == nil {
			t.Fatalf("%q is read", id)
		}
		_, err := backend.UpdateTicket(context.Background(), domain.Ticket{SysID: id}, domain.Change{WorkNote: &note})
		refused(t, err, "ticketing system returned an unexpected response")
		_, err = backend.ReadBack(context.Background(), domain.Ticket{Number: id, SysID: "1234"}, "chg_1")
		refused(t, err, "ticketing system returned an unexpected response")
	}
	if sent := system.Sent(); len(sent) != 0 {
		t.Fatalf("%+v", sent)
	}
	// Nor is the id Zendesk gives for a ticket trusted in the next path: its comments are
	// not read.
	for _, id := range []string{"0", "-4", "1234567890123"} {
		odd := &standin.System{Answers: []standin.Answer{standin.OK(strings.Replace(oneTicket, `"id":1234`, `"id":`+id, 1)), standin.OK(groups)}}
		_, err := withToken(t, odd).ReadBack(context.Background(), domain.Ticket{Number: "1234", SysID: "1234"}, "chg_1")
		refused(t, err, "ticketing system returned an unexpected response")
		if count(odd.Sent(), "/api/v2/tickets/1234") != 1 || len(odd.Sent()) != 2 {
			t.Fatalf("%s: %+v", id, odd.Sent())
		}
	}
}

func TestAnIdThatIsNotAWholeNumberIsNotOne(t *testing.T) {
	// The Python server reads each of these as a number. Here an id is what Zendesk sends.
	for _, id := range []string{`"1234"`, `1234.0`, `12e2`, `true`, `[1234]`, `99999999999999999999`, `null`} {
		body := `{"ticket":{"id":` + id + `,"status":"open","updated_at":"u"}}`
		_, err := withToken(t, &standin.System{Answers: []standin.Answer{standin.OK(body)}}).GetTicket(context.Background(), "1234")
		refused(t, err, "ticketing system returned an unexpected response")
		if id == "null" {
			continue
		}
		body = `{"ticket":{"id":1,"group_id":` + id + `,"status":"open","updated_at":"u"}}`
		_, err = withToken(t, &standin.System{Answers: []standin.Answer{standin.OK(body)}}).GetTicket(context.Background(), "1234")
		refused(t, err, "ticketing system returned an unexpected response")
	}
}

func TestAnArticleKeepsNothingOfAScriptHoweverItsTagIsWritten(t *testing.T) {
	for body, text := range map[string]string{
		"<script/>alert(1)</script>shown":                   "shown",
		"<STYLE type='text/css'/>p{}</STYLE><p>shown</p>":   "shown",
		"<script>if (a < b && c > d) { x() }</script>shown": "shown",
		"<script>document.write('<p>x</p>')</script>shown":  "shown",
		"<p>one</p>\r\n<p>two</p>":                          "one\r\ntwo",
		"a\u00a0\n\u2028\n\u3000b":                          "a\u00a0\n\u3000b",
		"<p>never closed <script>alert(1)":                  "never closed",
		"&lt;script&gt;alert(1)&lt;/script&gt;":             "<script>alert(1)</script>",
		"<div><div><div>deep</div></div></div>":             "deep",
		"\n\n\n":                                            "",
	} {
		if got := zendesk.ArticleText(body); got != text {
			t.Errorf("%q reads %q, not %q", body, got, text)
		}
	}
}

func TestATokenThatLastsLongerThanANumberHoldsIsNotKept(t *testing.T) {
	system := &standin.System{Handle: func(standin.Sent) *standin.Answer {
		answer := standin.OK(`{"access_token":"tok-1","expires_in":1` + strings.Repeat("0", 400) + `}`)
		return &answer
	}}
	_, err := withClient(t, system).GetTicket(context.Background(), "1234")
	refused(t, err, "ticketing system returned an unexpected response")
	if count(system.Sent(), "/oauth/tokens") != len(system.Sent()) {
		t.Error("the token was used")
	}
}
