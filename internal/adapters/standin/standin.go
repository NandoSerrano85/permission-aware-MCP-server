// Package standin is a stand-in ticketing system for the adapters' tests, and the replay
// of what the Python server's adapters send and read (evals/vectors.json, written by
// evals/adapter_vectors.py). It is used by tests only, and reaches no network.
package standin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// Answer is what the stand-in sends back.
type Answer struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// OK is an answer of 200 with this body.
func OK(body string) Answer { return Answer{Status: 200, Body: body} }

// Sent is a request as far as both servers must send the same.
type Sent struct {
	Method        string            `json:"method"`
	To            string            `json:"to"`
	Path          string            `json:"path"`
	Query         map[string]string `json:"query"`
	Accept        *string           `json:"accept"`
	ContentType   *string           `json:"content_type"`
	Authorization *string           `json:"authorization"`
	Body          string            `json:"body"`
	// Raw is the path as it was sent, before anything in it was decoded.
	Raw string `json:"-"`
}

// System is a stand-in ticketing system. It gives its answers in turn, whatever is asked,
// and the last one repeats. It keeps what it was sent.
type System struct {
	Answers []Answer
	// Fail, when set, is returned for every request.
	Fail error
	// Handle, when set, answers a request in place of Answers if it returns one.
	Handle func(Sent) *Answer

	mu       sync.Mutex
	served   int
	requests []Sent
}

func header(request *http.Request, name string) *string {
	if values := request.Header.Values(name); len(values) > 0 {
		return &values[0]
	}
	return nil
}

// RoundTrip answers one request.
func (s *System) RoundTrip(request *http.Request) (*http.Response, error) {
	if s.Fail != nil {
		return nil, s.Fail
	}
	body := ""
	if request.Body != nil {
		read, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		body = string(read)
	}
	seen := Sent{
		Method: request.Method, To: request.URL.Scheme + "://" + request.URL.Host, Path: request.URL.Path,
		Query: map[string]string{}, Body: body, Raw: request.URL.EscapedPath(),
		Accept: header(request, "Accept"), ContentType: header(request, "Content-Type"),
		Authorization: header(request, "Authorization"),
	}
	for name, values := range request.URL.Query() {
		seen.Query[name] = values[0]
	}
	if user, password, basic := request.BasicAuth(); basic {
		shown := "Basic " + user + ":" + password
		seen.Authorization = &shown
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, seen)
	reply := Answer{Status: 500}
	var custom *Answer
	if s.Handle != nil {
		custom = s.Handle(seen)
	}
	if custom != nil {
		reply = *custom
	} else if len(s.Answers) > 0 {
		reply = s.Answers[min(s.served, len(s.Answers)-1)]
		s.served++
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

// Sent is every request so far.
func (s *System) Sent() []Sent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// Backend is what a case can call: a ticketing system that can also say what it has.
type Backend interface {
	ports.TicketBackend
	DescribeSite(groups []string, priorities bool) (domain.Site, error)
}

// Call is one call of a case.
type Call struct {
	Operation string  `json:"operation"`
	After     float64 `json:"after"`
	Arguments struct {
		Text       string        `json:"text"`
		Note       string        `json:"note"`
		Limit      int           `json:"limit"`
		Groups     []string      `json:"groups"`
		Offset     int           `json:"offset"`
		Number     string        `json:"number"`
		Ticket     domain.Ticket `json:"ticket"`
		WorkNote   *string       `json:"work_note"`
		State      *string       `json:"state"`
		Marker     string        `json:"marker"`
		Priorities bool          `json:"priorities"`
	} `json:"arguments"`
}

// Outcome is what a call sent and returned in the Python server.
type Outcome struct {
	Requests   []Sent          `json:"requests"`
	Result     json.RawMessage `json:"result"`
	Error      *string         `json:"error"`
	Kind       string          `json:"kind"`
	RetryAfter *float64        `json:"retry_after"`
}

// Case is a few calls, one after another, to one adapter.
type Case struct {
	Name     string            `json:"name"`
	Settings map[string]string `json:"settings"`
	Calls    []Call            `json:"calls"`
	Answers  []Answer          `json:"answers"`
	Outcomes []Outcome         `json:"outcomes"`
}

// Now is when the cases begin, in seconds since 1970.
const Now = 1_800_000_000.0

// Load reads one section of evals/vectors.json into a value. path is the way to the
// repository's root.
func Load(t *testing.T, root, section string, into any) {
	t.Helper()
	data, err := os.ReadFile(root + "/evals/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]json.RawMessage
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(file[section], into); err != nil {
		t.Fatal(err)
	}
}

// Same compares two values as JSON writes them, so that a number read from a file and one
// read from a request are the same number.
func Same(t *testing.T, got, want any) {
	t.Helper()
	plain := func(value any) (any, []byte) {
		written, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var read any
		if err := json.Unmarshal(written, &read); err != nil {
			t.Fatal(err)
		}
		return read, written
	}
	a, gotText := plain(got)
	b, wantText := plain(want)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("got  %s\nwant %s", gotText, wantText)
	}
}

type afterWrite struct {
	Ticket    domain.Ticket `json:"ticket"`
	NoteFound bool          `json:"note_found"`
	Exposed   bool          `json:"exposed"`
}

type site struct {
	States     []string          `json:"states"`
	Priorities []string          `json:"priorities"`
	BadGroups  map[string]string `json:"bad_groups"`
}

func names(set domain.Names) []string {
	if set == nil {
		return nil
	}
	sorted := []string{}
	for name := range set {
		sorted = append(sorted, name)
	}
	slices.Sort(sorted)
	return sorted
}

func made(backend Backend, c Call) (any, error) {
	a := c.Arguments
	change := domain.Change{WorkNote: a.WorkNote, State: a.State}
	switch c.Operation {
	case "ticket_number":
		return backend.TicketNumber(a.Text)
	case "check_note":
		return nil, backend.CheckNote(a.Note)
	case "search_tickets":
		return backend.SearchTickets(context.Background(), a.Text, a.Limit, a.Groups, a.Offset)
	case "get_ticket":
		found, err := backend.GetTicket(context.Background(), a.Number)
		if found == nil {
			return nil, err
		}
		return found, err
	case "search_knowledge":
		return backend.SearchKnowledge(context.Background(), a.Text, a.Limit)
	case "check_change":
		return nil, backend.CheckChange(context.Background(), a.Ticket, change)
	case "update_ticket":
		return backend.UpdateTicket(context.Background(), a.Ticket, change)
	case "read_back":
		after, err := backend.ReadBack(context.Background(), a.Ticket, a.Marker)
		if after == nil {
			return nil, err
		}
		return afterWrite{after.Ticket, after.NoteFound, after.Exposed}, err
	case "describe_site":
		described, err := backend.DescribeSite(a.Groups, a.Priorities)
		return site{names(described.States), names(described.Priorities), described.BadGroups}, err
	}
	return nil, errors.New("no such operation: " + c.Operation)
}

// Replay makes the calls of a case and fails the test unless each sends and returns what
// the Python server's adapter did. build makes the adapter from the stand-in and its clock.
func Replay(t *testing.T, c Case, build func(system *System, clock func() float64) (Backend, error)) {
	t.Helper()
	system := &System{Answers: c.Answers}
	now := Now
	backend, err := build(system, func() float64 { return now })
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Calls) != len(c.Outcomes) || len(c.Calls) == 0 {
		t.Fatalf("%d calls and %d outcomes", len(c.Calls), len(c.Outcomes))
	}
	seen := 0
	for i, call := range c.Calls {
		want := c.Outcomes[i]
		now += call.After
		result, err := made(backend, call)
		sent := system.Sent()
		Same(t, append([]Sent{}, sent[seen:]...), append([]Sent{}, want.Requests...))
		seen = len(sent)
		if want.Error == nil {
			if err != nil {
				t.Fatalf("call %d: %v; Python returns %s", i, err, want.Result)
			}
			Same(t, result, want.Result)
			continue
		}
		if err == nil {
			t.Fatalf("call %d: no error; Python says %q", i, *want.Error)
		}
		if err.Error() != *want.Error {
			t.Fatalf("call %d: %q; Python says %q", i, err, *want.Error)
		}
		var (
			invalid domain.InvalidInput
			limited *ports.RateLimitedError
			half    *ports.HalfWrittenError
			refused ports.BackendError
			waits   *float64
		)
		kind := "none of the backend's"
		switch {
		case errors.As(err, &invalid):
			kind = "InvalidInput"
		case errors.As(err, &limited):
			kind, waits = "RateLimitedError", &limited.RetryAfter
		case errors.As(err, &half):
			kind, waits = "HalfWrittenError", &half.RetryAfter
		case errors.As(err, &refused):
			kind = "BackendError"
		}
		if kind != want.Kind {
			t.Fatalf("call %d: the error is %s; in Python it is %s", i, kind, want.Kind)
		}
		Same(t, waits, want.RetryAfter)
	}
}
