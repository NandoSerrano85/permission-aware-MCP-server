package httpcall

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// Changed is said when the ticketing system refuses a write because the ticket moved on.
const Changed = ports.BackendError("the ticket changed while it was being written")

// Sign puts an account's credentials on a request. refused is what an earlier attempt was
// signed with and the system turned away, or "". It returns what it signed with, and
// whether one more try with new credentials could go better if this one is refused.
type Sign func(request *http.Request, refused string) (used string, again bool, err error)

// Basic signs every request as one account, by basic authentication.
func Basic(user, password string) Sign {
	return func(request *http.Request, _ string) (string, bool, error) {
		request.SetBasicAuth(user, password)
		return "", false, nil
	}
}

// Bearer signs every request with one token that is never renewed.
func Bearer(token string) Sign {
	return func(request *http.Request, _ string) (string, bool, error) {
		request.Header.Set("Authorization", "Bearer "+token)
		return "", false, nil
	}
}

// Caller makes the calls of one ticketing system as one account.
type Caller struct {
	System string // its name, for a trace
	Base   string // https://<host>, with a path before every call's own if the system has one
	Client *http.Client
	Sign   Sign
	Clock  func() float64 // seconds since 1970

	// Again, when set, is asked after a call fails whether to make it once more: try is how
	// many times it has been made. It is for the check at startup, which waits for a system
	// in passing trouble and is the only thing running. A call made for a user is made once:
	// a write must not be repeated on a guess.
	Again func(err error, try int) bool
}

// Which failures say the system could not be reached, or that it is in trouble itself.
var passing = regexp.MustCompile(`^ticketing system unreachable \([A-Za-z]+\)$|\bHTTP 5[0-9][0-9]\)?$`)

// MayPass reports whether a failure may pass by itself if the call is made again later: the
// system could not be reached, it answered that it is in trouble (HTTP 5xx), or it said to
// slow down. wait is how many seconds it asked for when it said to slow down, and 0 for the
// rest. A refusal of the account, an answer out of shape and an address that is not one do
// not pass.
func MayPass(err error) (wait float64, may bool) {
	var limited *ports.RateLimitedError
	if errors.As(err, &limited) {
		return limited.RetryAfter, true
	}
	var failed ports.BackendError
	if !errors.As(err, &failed) || strings.Contains(string(failed), "(InvalidURL)") {
		return 0, false
	}
	return 0, passing.MatchString(string(failed))
}

// NewRequest makes a request that names this program, not the library. body may be nil.
func NewRequest(method, address string, body []byte) (*http.Request, error) {
	var (
		request *http.Request
		err     error
	)
	if body == nil {
		request, err = http.NewRequest(method, address, nil)
	} else {
		request, err = http.NewRequest(method, address, bytes.NewReader(body))
	}
	if err != nil { // which would hold the address
		return nil, ports.BackendError("ticketing system unreachable (InvalidURL)")
	}
	request.Header.Set("User-Agent", "ticket-mcp")
	return request, nil
}

// JSON sends one request and returns the answer's JSON. It is nil for an answer with no
// body, and for a 404 when missingIsNil. body, when not nil, is sent as JSON. path is put
// after Base as it is, so everything in it must be known to be safe there. operation names
// the call in a trace, which never holds the path.
func (c *Caller) JSON(ctx context.Context, operation, method, path string, query url.Values, body any, missingIsNil bool) (any, error) {
	for try := 1; ; try++ {
		answer, err := c.once(ctx, operation, method, path, query, body, missingIsNil)
		if err == nil || c.Again == nil || !c.Again(err, try) {
			return answer, err
		}
	}
}

func (c *Caller) once(ctx context.Context, operation, method, path string, query url.Values, body any, missingIsNil bool) (_ any, err error) {
	_, span := telemetry.Start(ctx, c.System+" "+method+" "+operation, telemetry.Client,
		telemetry.Text("http.request.method", method), telemetry.Text("ticketmcp.backend.operation", operation))
	defer func() { span.Close(err) }()
	var content []byte
	if body != nil {
		content = []byte(domain.Result.Encode(body))
	}
	address := c.Base + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	send := func(refused string) (Answer, string, bool, error) {
		request, err := NewRequest(method, address, content)
		if err != nil {
			return Answer{}, "", false, err
		}
		request.Header.Set("Accept", "application/json")
		if content != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		used, again, err := c.Sign(request, refused)
		if err != nil {
			return Answer{}, "", false, err
		}
		answer, err := Do(c.Client, request, LongestAnswer)
		return answer, used, again, err
	}
	answer, used, again, err := send("")
	if err == nil && answer.Status == http.StatusUnauthorized && again {
		// Refused means not acted on, so even a write is safe to send once more.
		answer, _, _, err = send(used)
	}
	if err != nil {
		return nil, err
	}
	span.Set(telemetry.Number("http.response.status_code", answer.Status))
	switch status := answer.Status; {
	case status == http.StatusTooManyRequests:
		return nil, &ports.RateLimitedError{RetryAfter: RetryAfter(answer.Header.Get("Retry-After"), c.Clock())}
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return nil, ports.BackendError("ticketing system refused the account's credentials or role")
	case status == http.StatusNotFound && missingIsNil:
		return nil, nil
	case status == http.StatusConflict:
		return nil, Changed
	case status >= 300:
		return nil, ports.BackendError("ticketing system returned HTTP " + strconv.Itoa(status))
	}
	if len(answer.Body) == 0 {
		return nil, nil
	}
	decoded, err := answer.JSON()
	if err != nil {
		return nil, Unexpected
	}
	return decoded, nil
}
