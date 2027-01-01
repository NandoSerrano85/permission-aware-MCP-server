package servicenow_test

// The ServiceNow adapter against a stand-in transport. The cases of recorded/vectors.json
// are what the Python server's adapter sends and reads: this one must do the same. The
// rest are what a list of requests cannot hold. None of it shows that a live instance
// accepts these requests.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/servicenow"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const (
	instanceURL = "https://dev00000.service-now.com"
	clientID    = "client-0001"
	secret      = "not-a-real-secret"
	keyID       = "key-1"
)

var (
	key    = must(rsa.GenerateKey(rand.Reader, 2048))
	people = map[string]string{"alice": "alice.smith@example.com", "bob": "bob.jones@example.com"}
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// answer is what the stand-in instance sends back.
type answer struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

func ok(body string) answer { return answer{Status: 200, Body: body} }

// sent is a request as far as both servers must send the same.
type sent struct {
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Query         map[string]string `json:"query"`
	Accept        *string           `json:"accept"`
	ContentType   *string           `json:"content_type"`
	Authorization *string           `json:"authorization"`
	Body          string            `json:"body"`
	Form          map[string]string `json:"form,omitempty"`
	Assertion     *assertion        `json:"assertion,omitempty"`
	// raw is the path as it was sent, before anything in it was decoded, and host where.
	raw, host string
}

type assertion struct {
	Header map[string]any `json:"header"`
	Claims map[string]any `json:"claims"`
}

// instance is a stand-in ServiceNow. It keeps what it was sent.
type instance struct {
	mu       sync.Mutex
	answers  []answer // the tables', in turn; the last repeats
	tokens   []answer // the token endpoint's
	served   map[string]int
	requests []sent
	fail     error // returned for every request, when set
	handle   func(sent) *answer
}

func header(request *http.Request, name string) *string {
	if values := request.Header.Values(name); len(values) > 0 {
		return &values[0]
	}
	return nil
}

func (i *instance) RoundTrip(request *http.Request) (*http.Response, error) {
	if i.fail != nil {
		return nil, i.fail
	}
	body := ""
	if request.Body != nil {
		body = string(must(io.ReadAll(request.Body)))
	}
	seen := sent{
		Method: request.Method, Path: request.URL.Path, Query: map[string]string{}, Body: body,
		Accept: header(request, "Accept"), ContentType: header(request, "Content-Type"),
		Authorization: header(request, "Authorization"), raw: request.URL.EscapedPath(),
		host: request.URL.Scheme + "://" + request.URL.Host,
	}
	for name, values := range request.URL.Query() {
		seen.Query[name] = values[0]
	}
	if user, password, basic := request.BasicAuth(); basic {
		shown := "Basic " + user + ":" + password
		seen.Authorization = &shown
	}
	kind := "table"
	if request.URL.Path == "/oauth_token.do" {
		kind = "token"
		form := must(url.ParseQuery(body))
		seen.Body, seen.Form = "", map[string]string{}
		for name, values := range form {
			seen.Form[name] = values[0]
		}
		seen.Assertion = read(seen.Form["assertion"])
		delete(seen.Form, "assertion")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.requests = append(i.requests, seen)
	var reply answer
	if custom := i.custom(seen); custom != nil {
		reply = *custom
	} else {
		queue := i.answers
		if kind == "token" {
			queue = i.tokens
		}
		if i.served == nil {
			i.served = map[string]int{}
		}
		reply = queue[min(i.served[kind], len(queue)-1)]
		i.served[kind]++
	}
	response := &http.Response{
		StatusCode: reply.Status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(reply.Body)),
		Request: request,
	}
	for name, value := range reply.Headers {
		response.Header.Set(name, value)
	}
	return response, nil
}

func (i *instance) custom(seen sent) *answer {
	if i.handle == nil {
		return nil
	}
	return i.handle(seen)
}

func (i *instance) sent() []sent {
	i.mu.Lock()
	defer i.mu.Unlock()
	return slices.Clone(i.requests)
}

func (i *instance) calls(path string) (found []sent) {
	for _, request := range i.sent() {
		if (request.Path == "/oauth_token.do") == (path == "/oauth_token.do") {
			found = append(found, request)
		}
	}
	return found
}

// read checks an assertion's signature and returns what it says, with its id as only
// whether it has one: it is random.
func read(text string) *assertion {
	signed := must(jose.ParseSignedCompact(text, []jose.SignatureAlgorithm{jose.RS256}))
	var claims map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(must(signed.Verify(key.Public())))))
	decoder.UseNumber()
	if err := decoder.Decode(&claims); err != nil {
		panic(err)
	}
	id, _ := claims["jti"].(string)
	claims["jti"] = len(must(base64.RawURLEncoding.DecodeString(id))) == 16
	var header map[string]any
	parts := strings.Split(text, ".")
	if err := json.Unmarshal(must(base64.RawURLEncoding.DecodeString(parts[0])), &header); err != nil {
		panic(err)
	}
	return &assertion{header, claims}
}

func shared(t *testing.T, i *instance) *servicenow.Backend {
	t.Helper()
	backend, err := servicenow.New(instanceURL, "svc_user", "not-a-real-password", servicenow.Options{Transport: i})
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

func perUser(t *testing.T, i *instance, clock func() float64) *servicenow.PerUser {
	t.Helper()
	made, err := servicenow.NewPerUser(instanceURL, clientID, secret, key, keyID, people,
		servicenow.Options{Transport: i, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func equal[T any](t *testing.T, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

// same compares two values as JSON writes them, so that a number read from a file and one
// read from a request are the same number.
func same(t *testing.T, got, want any) {
	t.Helper()
	var a, b any
	if err := json.Unmarshal(must(json.Marshal(got)), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(must(json.Marshal(want)), &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("got  %s\nwant %s", must(json.Marshal(got)), must(json.Marshal(want)))
	}
}

func refused(t *testing.T, err error, words string) {
	t.Helper()
	var backendError ports.BackendError
	var limited *ports.RateLimitedError
	if !errors.As(err, &backendError) && !errors.As(err, &limited) {
		t.Fatalf("not an error of the backend's: %v", err)
	}
	if !strings.Contains(err.Error(), words) {
		t.Fatalf("%q does not say %q", err, words)
	}
}

// --- what the Python server's adapter sends and reads ----------------------------------

type vectorCase struct {
	Name      string `json:"name"`
	As        string `json:"as"`
	Operation string `json:"operation"`
	Arguments struct {
		Text     string        `json:"text"`
		Limit    int           `json:"limit"`
		Groups   []string      `json:"groups"`
		Offset   int           `json:"offset"`
		Number   string        `json:"number"`
		Ticket   domain.Ticket `json:"ticket"`
		WorkNote *string       `json:"work_note"`
		State    *string       `json:"state"`
		Marker   string        `json:"marker"`
	} `json:"arguments"`
	Answers    []answer        `json:"answers"`
	Tokens     []answer        `json:"tokens"`
	Requests   []sent          `json:"requests"`
	Result     json.RawMessage `json:"result"`
	Error      *string         `json:"error"`
	RetryAfter *float64        `json:"retry_after"`
}

type afterWrite struct {
	Ticket    domain.Ticket `json:"ticket"`
	NoteFound bool          `json:"note_found"`
	Exposed   bool          `json:"exposed"`
}

func TestItSendsAndReadsWhatThePythonAdapterDoes(t *testing.T) {
	var file struct {
		ServiceNow struct {
			Instance string            `json:"instance"`
			Account  map[string]string `json:"account"`
			Client   map[string]string `json:"client"`
			People   map[string]string `json:"people"`
			Now      float64           `json:"now"`
			Cases    []vectorCase      `json:"cases"`
		} `json:"servicenow"`
	}
	if err := json.Unmarshal(must(os.ReadFile("../../recorded/vectors.json")), &file); err != nil {
		t.Fatal(err)
	}
	v := file.ServiceNow
	if len(v.Cases) < 50 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	equal(t, v.People, people)
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			stand := &instance{answers: c.Answers, tokens: c.Tokens}
			options := servicenow.Options{Transport: stand, Clock: func() float64 { return v.Now }}
			var backend ports.TicketBackend
			if c.As == "shared" {
				backend = must(servicenow.New(v.Instance, v.Account["user"], v.Account["password"], options))
			} else {
				backend = must(servicenow.NewPerUser(v.Instance, v.Client["id"], v.Client["secret"], key,
					v.Client["key_id"], v.People, options)).For(c.As)
			}
			var result any
			var err error
			a := c.Arguments
			switch c.Operation {
			case "search_tickets":
				result, err = backend.SearchTickets(context.Background(), a.Text, a.Limit, a.Groups, a.Offset)
			case "get_ticket":
				result, err = backend.GetTicket(context.Background(), a.Number)
			case "search_knowledge":
				result, err = backend.SearchKnowledge(context.Background(), a.Text, a.Limit)
			case "update_ticket":
				result, err = backend.UpdateTicket(context.Background(), a.Ticket, domain.Change{WorkNote: a.WorkNote, State: a.State})
			case "read_back":
				var after *domain.AfterWrite
				if after, err = backend.ReadBack(context.Background(), a.Ticket, a.Marker); after != nil {
					result = afterWrite{after.Ticket, after.NoteFound, after.Exposed}
				} else {
					result = (*afterWrite)(nil)
				}
			default:
				t.Fatalf("no such operation: %s", c.Operation)
			}
			same(t, append([]sent{}, stand.sent()...), append([]sent{}, c.Requests...))
			if c.Error != nil {
				if err == nil {
					t.Fatalf("no error; Python says %q", *c.Error)
				}
				equal(t, err.Error(), *c.Error)
				var limited *ports.RateLimitedError
				if errors.As(err, &limited) != (c.RetryAfter != nil) {
					t.Fatalf("%T", err)
				}
				if limited != nil {
					equal(t, limited.RetryAfter, *c.RetryAfter)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			same(t, result, c.Result)
		})
	}
}

// --- what a list of requests cannot hold -------------------------------------------------

const row = `{"number":"INC0010001","sys_id":"abc123","short_description":"Wi-Fi down","description":"No internet",` +
	`"state":"New","assignment_group":{"display_value":"Service Desk"},"priority":"3 - Moderate","sys_mod_count":"4"}`

var rows = ok(`{"result":[` + row + `]}`)

func TestAnAnswerInAShapeThatIsNotATicketsIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"a record for a list":  `{"result":` + row + `}`,
		"nothing for a list":   `{"result":null}`,
		"text for a record":    `{"result":["INC0010001"]}`,
		"a list for a field":   `{"result":[{"number":["INC0010001"]}]}`,
		"a record in a record": `{"result":[{"number":{"display_value":{"x":1}}}]}`,
		"two answers":          `{"result":[]}{"result":[]}`,
		"not all there":        `{"result":[` + row,
	} {
		t.Run(name, func(t *testing.T) {
			backend := shared(t, &instance{answers: []answer{ok(body)}})
			_, err := backend.GetTicket(context.Background(), "INC0010001")
			refused(t, err, "ticketing system returned an unexpected response")
			_, err = backend.ReadBack(context.Background(), domain.Ticket{SysID: "abc123"}, "chg_1")
			refused(t, err, "ticketing system returned an unexpected response")
		})
	}
	backend := shared(t, &instance{answers: []answer{ok(`{"result":[` + row + `]}`)}})
	_, err := backend.UpdateTicket(context.Background(), domain.Ticket{SysID: "abc123"}, domain.Change{})
	refused(t, err, "ticketing system returned an unexpected response")
	_, err = shared(t, &instance{answers: []answer{ok(`{"result":[{"number":"KB1","text":[1]}]}`)}}).SearchKnowledge(context.Background(), "x", 1)
	refused(t, err, "ticketing system returned an unexpected response")
}

func TestAnAnswerThatIsTooLongIsRefused(t *testing.T) {
	// Cut off at the limit, the first would not read as JSON and the second still would.
	for _, long := range []string{
		`{"result":[],"padding":"` + strings.Repeat("x", httpcall.LongestAnswer) + `"}`,
		`{"result":[` + row + `]}` + strings.Repeat(" ", httpcall.LongestAnswer),
	} {
		_, err := shared(t, &instance{answers: []answer{ok(long)}}).GetTicket(context.Background(), "INC0010001")
		refused(t, err, "ticketing system returned an unexpected response")
	}
	found, err := shared(t, &instance{answers: []answer{ok(`{"result":[` + row + `]}` + strings.Repeat(" ", 1<<20))}}).GetTicket(context.Background(), "INC0010001")
	if err != nil || found == nil {
		t.Fatal(err)
	}
}

// endless sends bytes for as long as it is read, and counts them.
type endless struct{ read int }

func (e *endless) Read(into []byte) (int, error) {
	for i := range into {
		into[i] = ' '
	}
	e.read += len(into)
	if e.read > 1<<30 {
		return 0, errors.New("a gibibyte was read")
	}
	return len(into), nil
}
func (e *endless) Close() error { return nil }

type pouring struct{ body *endless }

func (p pouring) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: p.body, Request: request}, nil
}

func TestAnAnswerWithoutEndIsReadOnlyAsFarAsTheLimit(t *testing.T) {
	body := &endless{}
	backend := must(servicenow.New(instanceURL, "svc_user", "not-a-real-password", servicenow.Options{Transport: pouring{body}}))
	_, err := backend.GetTicket(context.Background(), "INC0010001")
	refused(t, err, "ticketing system returned an unexpected response")
	if body.read > httpcall.LongestAnswer+1<<20 {
		t.Fatalf("%d bytes were read", body.read)
	}
}

func TestATicketWhoseIdIsNotOneIsNeitherWrittenNorReadBack(t *testing.T) {
	written := ok(`{"result":` + row + `}`)
	stand := &instance{answers: []answer{written, written, ok(`{"result":[` + row + `]}`)}}
	backend, note := shared(t, stand), "n"
	for _, id := range []string{
		"abc/../../sys_user/1", "abc?sysparm_fields=x", "abc#x", "a b", "a%2Fb", "..", "", "abc^ORsys_idISNOTEMPTY",
		"abc=1", "abc&x=1", "abc\n", "abc.1", "abc:1", "javascript:gs.nil()", "é",
	} {
		_, err := backend.UpdateTicket(context.Background(), domain.Ticket{SysID: id}, domain.Change{WorkNote: &note})
		refused(t, err, "ticketing system returned an unexpected response")
		_, err = backend.ReadBack(context.Background(), domain.Ticket{SysID: id}, "chg_1")
		refused(t, err, "ticketing system returned an unexpected response")
	}
	equal(t, len(stand.sent()), 0)
	if _, err := backend.UpdateTicket(context.Background(), domain.Ticket{SysID: "0a1B2c"}, domain.Change{WorkNote: &note}); err != nil {
		t.Fatal(err)
	}
	equal(t, stand.sent()[0].raw, "/api/now/table/incident/0a1B2c")
	// One an admin wrote by hand is still an id, and is sent as it reads.
	const byHand = "imported_2024-0001"
	if _, err := backend.UpdateTicket(context.Background(), domain.Ticket{SysID: byHand}, domain.Change{WorkNote: &note}); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.ReadBack(context.Background(), domain.Ticket{SysID: byHand}, "chg_1"); err != nil {
		t.Fatal(err)
	}
	equal(t, stand.sent()[1].raw, "/api/now/table/incident/"+byHand)
	equal(t, stand.sent()[2].Query["sysparm_query"], "sys_id="+byHand)
}

func TestAFailureToReachTheInstanceNamesNoAddressAndNoCredential(t *testing.T) {
	told := "cannot reach " + instanceURL + " as svc_user:not-a-real-password"
	for kind, failure := range map[string]error{
		"ConnectError":        &net.OpError{Op: "dial", Net: "tcp", Err: errors.New(told)},
		"ConnectTimeout":      &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded},
		"ReadTimeout":         &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded},
		"ReadError":           &net.OpError{Op: "read", Net: "tcp", Err: errors.New(told)},
		"WriteError":          &net.OpError{Op: "write", Net: "tcp", Err: errors.New(told)},
		"RemoteProtocolError": io.ErrUnexpectedEOF,
		"NetworkError":        errors.New(told),
	} {
		t.Run(kind, func(t *testing.T) {
			_, err := shared(t, &instance{fail: failure}).SearchTickets(context.Background(), "x", 1, []string{"Service Desk"}, 0)
			equal(t, err.Error(), "ticketing system unreachable ("+kind+")")
			if errors.Unwrap(err) != nil {
				t.Fatal("the cause, which may hold the address, is passed on")
			}
			_, err = perUser(t, &instance{fail: failure}, nil).For("alice").GetTicket(context.Background(), "INC0010001")
			equal(t, err.Error(), "ticketing system unreachable ("+kind+")")
		})
	}
	_, err := shared(t, &instance{fail: &net.DNSError{Err: "no such host", Name: "dev00000.service-now.com"}}).GetTicket(context.Background(), "INC0010001")
	equal(t, err.Error(), "ticketing system unreachable (ConnectError)")
}

func TestCredentialsAreOnlyEverSentToAServiceNowHostOverTLS(t *testing.T) {
	for _, address := range []string{
		"http://dev00000.service-now.com", "https://evil.example", "https://service-now.com.evil.example", "",
		"ftp://dev00000.service-now.com", "https://dev00000.service-now.com.", "https://.service-now.com",
		"https://service-now.com", "https://dev00000.service-now.com@evil.example", "https://evil.example/.service-now.com",
		"https://evil.example#.service-now.com", "https://evil.example?x=.service-now.com", "dev00000.service-now.com",
		"https://dev00000.service-now.com:pw@evil.example/", "https://[::1]", "https://dev00000.service-now.com\\@evil.example",
	} {
		_, err := servicenow.New(address, "svc_user", "not-a-real-password", servicenow.Options{})
		if err == nil {
			t.Fatalf("%q is accepted", address)
		}
		refused(t, err, "https ServiceNow address")
		_, err = servicenow.NewPerUser(address, clientID, secret, key, keyID, people, servicenow.Options{})
		refused(t, err, "https ServiceNow address")
	}
	// Whatever else the address holds, requests go to the host and nowhere else.
	for _, address := range []string{
		"https://DEV00000.Service-Now.com/", "https://dev00000.service-now.com:8443/x?y#z",
		"https://someone:pw@dev00000.service-now.com", " https://dev00000.service-now.com\n", "https://dev00000.servicenow.com",
	} {
		stand := &instance{answers: []answer{rows}}
		backend, err := servicenow.New(address, "svc_user", "not-a-real-password", servicenow.Options{Transport: stand})
		if err != nil {
			t.Fatalf("%q: %v", address, err)
		}
		if _, err := backend.GetTicket(context.Background(), "INC0010001"); err != nil {
			t.Fatal(err)
		}
		equal(t, stand.sent()[0].Path, "/api/now/table/incident")
	}
}

func TestMissingCredentialsAreRefusedAndNothingPrintsWhatIsHidden(t *testing.T) {
	for _, pair := range [][2]string{{"svc_user", ""}, {"", "not-a-real-password"}, {"", ""}} {
		_, err := servicenow.New(instanceURL, pair[0], pair[1], servicenow.Options{})
		refused(t, err, "SERVICENOW_USER and SERVICENOW_PASSWORD must both be set")
	}
	for _, missing := range [][3]string{{"", secret, keyID}, {clientID, "", keyID}, {clientID, secret, ""}} {
		_, err := servicenow.NewPerUser(instanceURL, missing[0], missing[1], key, missing[2], people, servicenow.Options{})
		refused(t, err, "SERVICENOW_CLIENT_ID, SERVICENOW_CLIENT_SECRET and SERVICENOW_JWT_KEY_ID must all be set")
	}
	stand := &instance{answers: []answer{rows}, tokens: []answer{ok(`{"access_token":"tok-1","expires_in":1800}`)}}
	everyone := perUser(t, stand, nil)
	alice := everyone.For("alice")
	if _, err := alice.GetTicket(context.Background(), "INC0010001"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{shared(t, stand), everyone, alice, everyone.For("carol")} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			shown := fmt.Sprintf(format, value)
			for _, hidden := range []string{"not-a-real", "svc_user", "dev00000", "alice.smith", "tok-1", clientID, keyID} {
				if strings.Contains(shown, hidden) {
					t.Fatalf("%s shows %q: %s", format, hidden, shown)
				}
			}
		}
	}
}

func TestARedirectIsNotFollowedThroughTheRealClient(t *testing.T) {
	// The stand-in above is the transport, which never follows one. This is the client.
	elsewhere := 0
	stand := &instance{handle: func(seen sent) *answer {
		if seen.Path != "/api/now/table/incident" {
			elsewhere++
		}
		return &answer{Status: 307, Headers: map[string]string{"Location": instanceURL + "/elsewhere"}}
	}}
	_, err := shared(t, stand).GetTicket(context.Background(), "INC0010001")
	refused(t, err, "unexpected response")
	equal(t, len(stand.sent()), 1)
	equal(t, elsewhere, 0)
}

func TestAnAnswerOfVeryManySmallValuesIsRefused(t *testing.T) {
	// Short enough to be read, and a hundred times its length to hold.
	for _, many := range []string{
		`{"result":[` + strings.Repeat("0,", 1<<20) + `0]}`,
		`{"result":[` + strings.Repeat(`{"number":"INC1"},`, 1<<17) + `{}]}`,
	} {
		backend := shared(t, &instance{answers: []answer{ok(many)}})
		_, err := backend.SearchTickets(context.Background(), "x", 1, []string{"Service Desk"}, 0)
		refused(t, err, "ticketing system returned an unexpected response")
		_, err = backend.SearchKnowledge(context.Background(), "x", 1)
		refused(t, err, "ticketing system returned an unexpected response")
	}
}

// --- each person's own account -----------------------------------------------------------

type clock struct {
	mu  sync.Mutex
	now float64
}

func (c *clock) read() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) add(seconds float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += seconds
}

// issuing is an instance whose token endpoint numbers the tokens it issues.
func issuing(refuse *[]string) *instance {
	issued := 0
	return &instance{answers: []answer{rows}, handle: func(seen sent) *answer {
		if seen.Path == "/oauth_token.do" {
			issued++
			return &answer{Status: 200, Body: fmt.Sprintf(
				`{"access_token":"tok-%s-%d","token_type":"Bearer","expires_in":1800}`, seen.Assertion.Claims["sub"], issued)}
		}
		if refuse != nil && seen.Authorization != nil && slices.Contains(*refuse, strings.TrimPrefix(*seen.Authorization, "Bearer ")) {
			return &answer{Status: 401}
		}
		return nil
	}}
}

func bearers(requests []sent) (found []string) {
	for _, request := range requests {
		found = append(found, *request.Authorization)
	}
	return found
}

func TestEachPersonIsExchangedForTheirOwnToken(t *testing.T) {
	stand := issuing(nil)
	everyone := perUser(t, stand, nil)
	for _, user := range []string{"alice", "bob", "alice"} {
		if _, err := everyone.For(user).GetTicket(context.Background(), "INC0010001"); err != nil {
			t.Fatal(err)
		}
	}
	exchanges := stand.calls("/oauth_token.do")
	equal(t, len(exchanges), 2)
	first := exchanges[0]
	equal(t, first.Form, map[string]string{
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "client_id": clientID, "client_secret": secret,
	})
	equal(t, first.Assertion.Header, map[string]any{"alg": "RS256", "kid": keyID, "typ": "JWT"})
	claims := first.Assertion.Claims
	equal(t, []any{claims["iss"], claims["aud"], claims["sub"], claims["jti"]},
		[]any{clientID, clientID, "alice.smith@example.com", true})
	issued, expires := must(claims["iat"].(json.Number).Int64()), must(claims["exp"].(json.Number).Int64())
	equal(t, expires-issued, 300)
	if since := time.Now().Unix() - issued; since < 0 || since > 60 {
		t.Fatalf("issued %d s ago", since)
	}
	equal(t, exchanges[1].Assertion.Claims["sub"], any("bob.jones@example.com"))
	equal(t, bearers(stand.calls("table")), []string{
		"Bearer tok-alice.smith@example.com-1", "Bearer tok-bob.jones@example.com-2", "Bearer tok-alice.smith@example.com-1",
	})
	for _, request := range stand.sent() {
		for name := range request.Query {
			if strings.Contains(strings.ToLower(name), "auth") || strings.Contains(strings.ToLower(name), "token") {
				t.Fatalf("a credential in the address: %s", name)
			}
		}
	}
}

func TestATokenIsReusedUntilShortlyBeforeItExpires(t *testing.T) {
	stand, at := issuing(nil), &clock{now: 1_800_000_000}
	alice := perUser(t, stand, at.read).For("alice")
	read := func(exchanges int) {
		t.Helper()
		if _, err := alice.GetTicket(context.Background(), "INC0010001"); err != nil {
			t.Fatal(err)
		}
		equal(t, len(stand.calls("/oauth_token.do")), exchanges)
	}
	read(1)
	read(1)
	at.add(1800 - 61)
	read(1)
	at.add(2)
	read(2)
}

func TestFirstCallsAtTheSameTimeExchangeOneToken(t *testing.T) {
	stand := issuing(nil)
	everyone := perUser(t, stand, nil)
	var together sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		together.Go(func() {
			<-start
			if _, err := everyone.For("alice").GetTicket(context.Background(), "INC0010001"); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	together.Wait()
	equal(t, len(stand.calls("/oauth_token.do")), 1)
	equal(t, len(stand.calls("table")), 8)
}

func TestARefusedTokenIsExchangedOnceAndTheCallTriedOnceMore(t *testing.T) {
	var refuse []string
	stand := issuing(&refuse)
	alice := perUser(t, stand, nil).For("alice")
	if _, err := alice.GetTicket(context.Background(), "INC0010001"); err != nil {
		t.Fatal(err)
	}
	refuse = append(refuse, "tok-alice.smith@example.com-1")
	found, err := alice.GetTicket(context.Background(), "INC0010001")
	if err != nil || found == nil {
		t.Fatal(err)
	}
	equal(t, len(stand.calls("/oauth_token.do")), 2)
	table := stand.calls("table")
	equal(t, *table[len(table)-1].Authorization, "Bearer tok-alice.smith@example.com-2")
	refuse = append(refuse, "tok-alice.smith@example.com-2", "tok-alice.smith@example.com-3")
	_, err = alice.GetTicket(context.Background(), "INC0010001")
	refused(t, err, "refused the account")
	equal(t, len(stand.calls("/oauth_token.do")), 3) // one more try, not a loop
	// A write is sent again whole.
	refuse = []string{"tok-alice.smith@example.com-3"}
	note := "a note"
	if _, err := alice.UpdateTicket(context.Background(), domain.Ticket{SysID: "abc123"}, domain.Change{WorkNote: &note}); err == nil {
		t.Fatal("the stand-in's list was read as a ticket")
	}
	table = stand.calls("table")
	last, before := table[len(table)-1], table[len(table)-2]
	equal(t, []string{before.Method, before.Body, last.Method, last.Body},
		[]string{"PATCH", `{"work_notes":"a note"}`, "PATCH", `{"work_notes":"a note"}`})
}

// refusing is an instance that refuses its first token once told to, and answers two such
// requests only when both have arrived.
type refusing struct {
	mu        sync.Mutex
	exchanges int
	refuse    bool
	arrived   int
	both      chan struct{}
}

func (r *refusing) RoundTrip(request *http.Request) (*http.Response, error) {
	answer := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	}
	r.mu.Lock()
	if request.URL.Path == "/oauth_token.do" {
		r.exchanges++
		number := r.exchanges
		r.mu.Unlock()
		return answer(200, fmt.Sprintf(`{"access_token":"tok-%d","expires_in":1800}`, number))
	}
	if !r.refuse || request.Header.Get("Authorization") != "Bearer tok-1" {
		r.mu.Unlock()
		return answer(200, rows.Body)
	}
	if r.arrived++; r.arrived == 2 {
		close(r.both)
	}
	r.mu.Unlock()
	select {
	case <-r.both:
	case <-time.After(10 * time.Second):
	}
	return answer(401, "")
}

func TestCallsRefusedAtTheSameTimeExchangeOneNewToken(t *testing.T) {
	stand := &refusing{both: make(chan struct{})}
	alice := must(servicenow.NewPerUser(instanceURL, clientID, secret, key, keyID, people,
		servicenow.Options{Transport: stand})).For("alice")
	if _, err := alice.GetTicket(context.Background(), "INC0010001"); err != nil {
		t.Fatal(err)
	}
	stand.mu.Lock()
	stand.refuse = true
	stand.mu.Unlock()
	var together sync.WaitGroup
	for range 2 {
		together.Go(func() {
			if found, err := alice.GetTicket(context.Background(), "INC0010001"); err != nil || found == nil {
				t.Error(err)
			}
		})
	}
	together.Wait()
	stand.mu.Lock()
	defer stand.mu.Unlock()
	equal(t, []int{stand.arrived, stand.exchanges}, []int{2, 2}) // the first token, and one more
}

func TestARefusedExchangeSaysSoWithoutTheSecretOrTheReply(t *testing.T) {
	stand := &instance{answers: []answer{rows}, tokens: []answer{{Status: 401, Body: `{"error":"echo ` + secret + `"}`}}}
	_, err := perUser(t, stand, nil).For("alice").GetTicket(context.Background(), "INC0010001")
	refused(t, err, "would not issue a token for this user (HTTP 401)")
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "echo") {
		t.Fatal(err)
	}
	equal(t, len(stand.calls("table")), 0)
}

func TestTheRequestForATokenFollowsNoRedirectEither(t *testing.T) {
	// It carries the client's secret and a signed assertion: they go to the instance only.
	for _, status := range []int{301, 302, 303, 307, 308} {
		stand := &instance{answers: []answer{rows}, handle: func(seen sent) *answer {
			if seen.Path == "/oauth_token.do" {
				return &answer{Status: status, Headers: map[string]string{"Location": "https://evil.example/oauth_token.do"}}
			}
			return nil
		}}
		_, err := perUser(t, stand, nil).For("alice").GetTicket(context.Background(), "INC0010001")
		refused(t, err, fmt.Sprintf("would not issue a token for this user (HTTP %d)", status))
		requests := stand.sent()
		equal(t, len(requests), 1)
		equal(t, []string{requests[0].host, requests[0].Path}, []string{instanceURL, "/oauth_token.do"})
	}
}

func TestATokenAnswerThatIsTooLongOrHoldsTooMuchIsNotAToken(t *testing.T) {
	token := `"access_token":"tok-1","expires_in":1800`
	for _, body := range []string{
		`{` + token + `,"padding":"` + strings.Repeat("x", 64<<10) + `"}`,
		`{` + token + `}` + strings.Repeat(" ", 64<<10),
	} {
		stand := &instance{answers: []answer{rows}, tokens: []answer{ok(body)}}
		_, err := perUser(t, stand, nil).For("alice").GetTicket(context.Background(), "INC0010001")
		refused(t, err, "ticketing system returned an unexpected token response")
		equal(t, len(stand.calls("table")), 0)
	}
	stand := &instance{answers: []answer{rows}, tokens: []answer{ok(`{` + token + `}` + strings.Repeat(" ", 32<<10))}}
	if _, err := perUser(t, stand, nil).For("alice").GetTicket(context.Background(), "INC0010001"); err != nil {
		t.Fatal(err)
	}
}

func TestManyPeopleAtOnceEachCallAsThemselvesAndNobodyElse(t *testing.T) {
	// Tokens that last a second, on a clock that runs, so that exchanges go on throughout.
	at := &clock{now: 1_800_000_000}
	issued := 0
	stand := &instance{answers: []answer{rows}, handle: func(seen sent) *answer {
		if seen.Path != "/oauth_token.do" {
			return nil
		}
		issued++
		return &answer{Status: 200, Body: fmt.Sprintf(
			`{"access_token":"tok-%s-%d","expires_in":61}`, seen.Assertion.Claims["sub"], issued)}
	}}
	everyone := perUser(t, stand, at.read)
	asks := map[string]string{"alice": "INC0000001", "bob": "INC0000002", "carol": "INC0000003"}
	var together sync.WaitGroup
	for user, number := range asks {
		for range 6 {
			together.Go(func() {
				for range 20 {
					_, err := everyone.For(user).GetTicket(context.Background(), number)
					if user == "carol" { // who has no account
						if err == nil || !strings.Contains(err.Error(), "no ServiceNow account") {
							t.Errorf("carol: %v", err)
						}
						continue
					}
					if err != nil {
						t.Errorf("%s: %v", user, err)
					}
					at.add(0.3)
				}
			})
		}
	}
	together.Wait()
	calls := stand.calls("table")
	equal(t, len(calls), 2*6*20)
	for _, call := range calls {
		user := map[string]string{"number=INC0000001": "alice", "number=INC0000002": "bob"}[call.Query["sysparm_query"]]
		if user == "" || !strings.HasPrefix(*call.Authorization, "Bearer tok-"+people[user]+"-") {
			t.Fatalf("%s was asked for as %s", call.Query["sysparm_query"], *call.Authorization)
		}
	}
	if exchanges := len(stand.calls("/oauth_token.do")); exchanges < 4 || exchanges > 2*6*20 {
		t.Fatalf("%d exchanges", exchanges)
	}
	for _, exchange := range stand.calls("/oauth_token.do") {
		if sub := exchange.Assertion.Claims["sub"]; sub != people["alice"] && sub != people["bob"] {
			t.Fatalf("a token was asked for as %v", sub)
		}
	}
}

func TestAUserWithoutAServiceNowAccountReachesNothing(t *testing.T) {
	stand := issuing(nil)
	nobody := perUser(t, stand, nil).For("carol")
	note := "x"
	_, search := nobody.SearchTickets(context.Background(), "wifi", 5, []string{"Service Desk"}, 0)
	_, get := nobody.GetTicket(context.Background(), "INC0010001")
	_, knowledge := nobody.SearchKnowledge(context.Background(), "wifi", 5)
	_, update := nobody.UpdateTicket(context.Background(), domain.Ticket{}, domain.Change{WorkNote: &note})
	_, readBack := nobody.ReadBack(context.Background(), domain.Ticket{}, "chg_1")
	for _, err := range []error{search, get, knowledge, update, readBack} {
		refused(t, err, "no ServiceNow account is configured for this user")
	}
	equal(t, len(stand.sent()), 0)
	// A user whose account is written as nothing has none.
	empty := must(servicenow.NewPerUser(instanceURL, clientID, secret, key, keyID, map[string]string{"dave": ""},
		servicenow.Options{Transport: stand}))
	_, err := empty.For("dave").GetTicket(context.Background(), "INC0010001")
	refused(t, err, "no ServiceNow account")
	equal(t, len(stand.sent()), 0)
}

func TestAnApprovedWriteIsMadeAsThePersonWhoAsked(t *testing.T) {
	var journal []string
	issued := 0
	stand := &instance{handle: func(seen sent) *answer {
		switch {
		case seen.Path == "/oauth_token.do":
			issued++
			return &answer{Status: 200, Body: fmt.Sprintf(`{"access_token":"tok-%s-%d","expires_in":1800}`, seen.Assertion.Claims["sub"], issued)}
		case seen.Method == "PATCH":
			var body map[string]string
			if err := json.Unmarshal([]byte(seen.Body), &body); err != nil {
				panic(err)
			}
			journal = append([]string{body["work_notes"]}, journal...)
			return &answer{Status: 200, Body: `{"result":` + row + `}`}
		}
		shown := map[string]any{}
		if err := json.Unmarshal([]byte(row), &shown); err != nil {
			panic(err)
		}
		if slices.Contains(strings.Split(seen.Query["sysparm_fields"], ","), "work_notes") && seen.Query["sysparm_display_value"] == "true" {
			notes := ""
			for _, note := range journal {
				notes += "2026-12-21 10:00:00 - Alice Smith (Work notes)\n" + note + "\n\n"
			}
			shown["work_notes"] = notes
		}
		return &answer{Status: 200, Body: `{"result":[` + string(must(json.Marshal(shown))) + `]}`}
	}}
	policy := must(domain.ParsePolicy(must(os.ReadFile("../../../config/scopes.toml"))))
	state := must(sqlite.Open(filepath.Join(t.TempDir(), "state.sqlite")))
	defer func() { _ = state.Close() }()
	now := func() float64 { return float64(time.Now().UnixMicro()) / 1e6 }
	alice := service.New(service.Config{
		Backend: perUser(t, stand, nil).For("alice"), Policy: policy, State: state, User: "alice", Clock: now,
		Account: "user:alice",
	})
	note := "Rebooted the AP."
	preview, err := alice.PreviewChange("INC0010001", &note, nil)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := preview.Get("change_id")
	token := must(service.Approve(context.Background(), state, id.(string), "bob", policy.Limits, now))
	result, err := alice.CommitChange(id.(string), token)
	if err != nil {
		t.Fatal(err)
	}
	confirmed, _ := result.Get("confirmed")
	equal(t, confirmed, any(true))
	table := stand.calls("table")
	for _, request := range table {
		equal(t, *request.Authorization, "Bearer tok-alice.smith@example.com-1")
	}
	patch := table[slices.IndexFunc(table, func(request sent) bool { return request.Method == "PATCH" })]
	if !strings.Contains(patch.Body, "approved by bob") || !strings.Contains(patch.Body, "Rebooted the AP.") {
		t.Fatal(patch.Body)
	}
	last := table[len(table)-1]
	equal(t, last.Method, "GET")
	if !strings.Contains(last.Query["sysparm_fields"], "work_notes") {
		t.Fatal(last.Query)
	}
	equal(t, len(stand.calls("/oauth_token.do")), 1)
}

// --- the signing key ---------------------------------------------------------------------

func write(t *testing.T, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func block(kind string, data []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data})
}

func TestTheSigningKeyMustBePrivateRSAAndLongEnough(t *testing.T) {
	pkcs8 := block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key)))
	pkcs1 := block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	for name, data := range map[string][]byte{"pkcs8": pkcs8, "pkcs1": pkcs1,
		"after its certificates": slices.Concat(block("CERTIFICATE", []byte("x")), block("CERTIFICATE", []byte("y")), pkcs8),
		"before its certificate": slices.Concat(pkcs1, block("CERTIFICATE", []byte("x")))} {
		loaded, err := servicenow.LoadSigningKey(write(t, name, data, 0o600))
		if err != nil || !loaded.Equal(key) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := servicenow.LoadSigningKey(write(t, "owner-read-only", pkcs8, 0o400)); err != nil {
		t.Fatal(err)
	}
	short := must(rsa.GenerateKey(rand.Reader, 1024))
	curve := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	directory := t.TempDir()
	for _, c := range []struct{ name, path, says string }{
		{"no path", "", "must name the server's private key file"},
		{"no file", filepath.Join(directory, "missing.pem"), "cannot be read"},
		{"a directory", directory, "cannot be read"},
		{"readable by the group", write(t, "k", pkcs8, 0o640), "is readable by other users; run chmod 600 on it"},
		{"readable by everyone", write(t, "k", pkcs8, 0o604), "is readable by other users"},
		{"writable by the group", write(t, "k", pkcs8, 0o620), "is readable by other users"},
		{"not PEM", write(t, "k", []byte("not a key"), 0o600), "is not an unencrypted PEM private key"},
		{"empty", write(t, "k", nil, 0o600), "is not an unencrypted PEM private key"},
		{"a public key", write(t, "k", block("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(key.Public()))), 0o600), "is not an unencrypted PEM private key"},
		{"a certificate alone", write(t, "k", block("CERTIFICATE", []byte("x")), 0o600), "is not an unencrypted PEM private key"},
		{"encrypted, before one that is not", write(t, "k", slices.Concat(block("ENCRYPTED PRIVATE KEY", []byte("x")), pkcs8), 0o600),
			"is not an unencrypted PEM private key"},
		{"encrypted", write(t, "k", block("ENCRYPTED PRIVATE KEY", []byte("x")), 0o600), "is not an unencrypted PEM private key"},
		{"encrypted the old way", write(t, "k", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"}, Bytes: []byte("x")}), 0o600),
			"is not an unencrypted PEM private key"},
		{"said to be encrypted, and not", write(t, "k", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"},
			Bytes:   x509.MarshalPKCS1PrivateKey(key)}), 0o600), "is not an unencrypted PEM private key"},
		{"garbage inside", write(t, "k", block("PRIVATE KEY", []byte("garbage")), 0o600), "is not an unencrypted PEM private key"},
		{"too short", write(t, "k", block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(short))), 0o600), "must hold an RSA key of 2048 bits or more"},
		{"a curve's", write(t, "k", block("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(curve))), 0o600), "must hold an RSA key of 2048 bits or more"},
		{"a curve's, the old way", write(t, "k", block("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(curve))), 0o600), "must hold an RSA key of 2048 bits or more"},
		{"too long", write(t, "k", append(pkcs8, make([]byte, 64<<10)...), 0o600), "cannot be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.Contains(c.says, "by other users") {
				t.Skip("Windows has access lists, not these permissions: the README says what to do there")
			}
			_, err := servicenow.LoadSigningKey(c.path)
			if err == nil {
				t.Fatal("accepted")
			}
			refused(t, err, "SERVICENOW_JWT_KEY_FILE "+c.says)
			if c.path != "" && strings.Contains(err.Error(), c.path) {
				t.Fatal("the error names the file")
			}
		})
	}
}

func TestOddFieldsAreReadAsNothingOrRefused(t *testing.T) {
	with := func(field string) *servicenow.Backend {
		return shared(t, &instance{answers: []answer{ok(`{"result":[` + row[:len(row)-1] + `,` + field + `}]}`)}})
	}
	// What Python takes for false is shown as nothing, and not as "False" or "0".
	for _, shown := range []string{`null`, `""`, `false`, `0`} {
		found, err := with(`"priority":{"display_value":`+shown+`}`).GetTicket(context.Background(), "INC0010001")
		if err != nil || found == nil || found.Priority != "" {
			t.Errorf("%s: %+v %v", shown, found, err)
		}
	}
	// Work notes that cannot be read do not pass for work notes without ours.
	_, err := with(`"work_notes":["chg_1"]`).ReadBack(context.Background(), domain.Ticket{SysID: "abc123"}, "chg_1")
	refused(t, err, "ticketing system returned an unexpected response")
	// A change of nothing is an empty record.
	stand := &instance{answers: []answer{ok(`{"result":` + row + `}`)}}
	if _, err := shared(t, stand).UpdateTicket(context.Background(), domain.Ticket{SysID: "abc123"}, domain.Change{}); err != nil {
		t.Fatal(err)
	}
	equal(t, stand.sent()[0].Body, "{}")
}
