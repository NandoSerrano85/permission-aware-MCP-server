// Package ciba is the identity provider's backchannel endpoint: OpenID Connect CIBA, in
// poll mode.
//
// The server is a confidential client of the same authorization server that signs
// operators in. It asks that server to reach one operator on their own device, then polls
// the token endpoint until they answer. Endpoints come from the issuer's discovery
// document.
//
// The client secret comes from the environment and is never logged. Errors name the HTTP
// status and the OAuth error code only, never an address and never anything else that the
// provider answered.
package ciba

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const (
	// GrantType is what a poll of the token endpoint asks with.
	GrantType = "urn:openid:params:grant-type:ciba"
	// DefaultInterval is CIBA's, in seconds, for an answer that names none.
	DefaultInterval = 5

	// A preview waits for a push to be sent, so a call to the provider may not take long.
	within = 10 * time.Second
	// The provider answers in a few hundred bytes, and with an ID token in a few thousand.
	longestAnswer = 1 << 20
	mostValues    = 10_000
)

// Error means the authorization server refused, or could not be reached.
type Error struct {
	message string
	// Transient when the same request may succeed later.
	Transient bool
}

func (e *Error) Error() string { return e.message }

func failed(format string, args ...any) error { return &Error{message: fmt.Sprintf(format, args...)} }

// IsTransient reports an error after which the same request may succeed.
func IsTransient(err error) bool {
	var refused *Error
	return errors.As(err, &refused) && refused.Transient
}

// Settings are the client that asks operators, and what their authentication app shows.
type Settings struct {
	ClientID     string
	ClientSecret string `json:"-"`
	// ShowsDetails says that the operator's app displays authorization_details, so the
	// whole change. Only the person who set the app up can know. Without it, only a change
	// that fits in the binding message is pushed.
	ShowsDetails bool
}

const hidden = "ciba.Settings{the client secret is not shown}"

// String keeps the secret out of anything that prints the settings.
func (Settings) String() string { return hidden }

// Format is String for every verb: %#v and %d print no secret either.
func (Settings) Format(to fmt.State, _ rune) { _, _ = io.WriteString(to, hidden) }

// LogValue is String, for a log.
func (Settings) LogValue() slog.Value { return slog.StringValue(hidden) }

// Started is a request that the provider took on.
type Started struct {
	RequestID string
	ExpiresIn float64 // seconds; whole
	Interval  float64 // seconds between polls; whole, and at least 1
}

// Status is how far an operator's answer has come.
type Status int

const (
	// Pending is not answered yet.
	Pending Status = iota
	// SlowDown is not answered yet, and asked too often.
	SlowDown
	// Rejected is answered no.
	Rejected
	// Expired is not answered in time.
	Expired
	// Approved is answered yes. Only the ID token says by whom.
	Approved
)

// Answer is an operator's answer so far. IDToken is set when it is Approved.
type Answer struct {
	Status  Status
	IDToken string
}

// Client is one authorization server's backchannel and token endpoints.
type Client struct {
	settings        Settings
	resource        string
	http            *http.Client
	start, exchange string
}

// Format prints nothing of the client: fmt would print the settings inside it field by field.
func (Client) Format(to fmt.State, _ rune) { _, _ = io.WriteString(to, "ciba.Client") }

// NewClient reads the issuer's discovery document, and refuses a provider that a secret
// could not safely be sent to or that does not offer poll mode. resource is this server,
// which the type of a pushed detail is registered for. transport is for tests; nil is the
// network. No redirect is followed: the secret goes to the endpoints the issuer names.
func NewClient(settings Settings, issuer, resource string, transport http.RoundTripper) (*Client, error) {
	c := &Client{settings: settings, resource: resource, http: httpcall.NewClient(transport)}
	c.http.Timeout = within
	found, err := c.discover(issuer)
	if err != nil {
		return nil, err
	}
	if c.start, err = safeEndpoint(found, "backchannel_authentication_endpoint"); err != nil {
		return nil, err
	}
	if c.exchange, err = safeEndpoint(found, "token_endpoint"); err != nil {
		return nil, err
	}
	modes, _ := found.Get("backchannel_token_delivery_modes_supported")
	if named, isList := modes.([]any); isList && !slices.Contains(named, any("poll")) {
		return nil, failed("the authorization server does not offer CIBA's poll mode")
	}
	return c, nil
}

func (c *Client) discover(issuer string) (domain.Object, error) {
	issuer = strings.TrimRight(issuer, "/")
	request, err := http.NewRequest(http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, failed("discovery failed: InvalidURL")
	}
	status, body, err := c.do(request)
	switch {
	case err != nil: // whose text may hold the address
		return nil, failed("discovery failed: %s", httpcall.Kind(err))
	case status < 200 || status > 299:
		return nil, failed("discovery failed: HTTPStatusError")
	case !utf8.Valid(body):
		return nil, failed("discovery failed: UnicodeDecodeError")
	}
	said, err := domain.DecodeWithin(body, mostValues)
	if err != nil {
		return nil, failed("discovery failed: JSONDecodeError")
	}
	found, _ := said.(domain.Object)
	if named, isText := value(found, "issuer").(string); !isText || strings.TrimRight(named, "/") != issuer {
		return nil, failed("the discovery document is for another issuer")
	}
	return found, nil
}

func value(fields domain.Object, name string) any {
	found, _ := fields.Get(name)
	return found
}

// safeEndpoint is an endpoint that the secret may be sent to: over https, or over http on
// this machine.
func safeEndpoint(found domain.Object, name string) (string, error) {
	address, _ := value(found, name).(string)
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" {
		return "", failed("the discovery document has no %s", name)
	}
	if parsed.Scheme != "https" && (parsed.Scheme != "http" || !isLoopback(parsed.Hostname())) {
		return "", failed("the %s must use https", name)
	}
	return address, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

// do sends a request and reads the answer. One that is too long is as good as none.
func (c *Client) do(request *http.Request) (int, []byte, error) {
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "ticket-mcp")
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, longestAnswer+1))
	if err != nil {
		return 0, nil, err
	}
	if len(body) > longestAnswer {
		body = nil
	}
	return response.StatusCode, body, nil
}

// post sends a form with the client's credentials in it. An answer that is no JSON object
// is an empty one.
func (c *Client) post(address string, form url.Values) (int, domain.Object, error) {
	form.Set("client_id", c.settings.ClientID)
	form.Set("client_secret", c.settings.ClientSecret)
	request, err := http.NewRequest(http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, failed("the authorization server: InvalidURL")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, body, err := c.do(request)
	if err != nil { // whose text may hold the address
		return 0, nil, &Error{message: "the authorization server: " + httpcall.Kind(err), Transient: true}
	}
	said, err := domain.DecodeWithin(body, mostValues)
	if err != nil {
		return status, nil, nil
	}
	fields, _ := said.(domain.Object)
	return status, fields, nil
}

var errorCode = regexp.MustCompile(`\A[a-z_]{1,64}\z`)

func refusal(status int, body domain.Object) error {
	code, _ := value(body, "error").(string)
	if !errorCode.MatchString(code) {
		code = "no error code"
	}
	return &Error{
		message:   fmt.Sprintf("the authorization server answered %d (%s)", status, code),
		Transient: status == http.StatusTooManyRequests || status >= 500,
	}
}

var wholeNumber = regexp.MustCompile(`\A-?[0-9]+\z`)

// whole is a number written without a fraction or an exponent.
func whole(found any) (float64, bool) {
	number, isNumber := found.(json.Number)
	if !isNumber || !wholeNumber.MatchString(string(number)) {
		return 0, false
	}
	// One that is too large to write down is an infinity, which every use of it limits.
	read, _ := strconv.ParseFloat(string(number), 64)
	return read, true
}

// Start asks the provider to reach the operator loginHint names. lifetime is how many
// seconds they have to answer. details is what their app is to show, or nil. Its error is
// an Error.
func (c *Client) Start(loginHint, bindingMessage string, lifetime int, details []any) (Started, error) {
	form := url.Values{
		"scope": {"openid"}, "login_hint": {loginHint}, "binding_message": {bindingMessage},
		"requested_expiry": {strconv.Itoa(lifetime)},
	}
	if details != nil {
		form.Set("authorization_details", domain.Result.Encode(details))
		// The API the detail type is registered on (RFC 9396).
		form.Set("audience", c.resource)
	}
	status, body, err := c.post(c.start, form)
	if err != nil {
		return Started{}, err
	}
	id, isText := value(body, "auth_req_id").(string)
	expiresIn, isWhole := whole(value(body, "expires_in"))
	if status != http.StatusOK || !isText || !isWhole {
		return Started{}, refusal(status, body)
	}
	interval, isWhole := whole(value(body, "interval"))
	if !isWhole || interval < 1 {
		interval = DefaultInterval
	}
	return Started{RequestID: id, ExpiresIn: expiresIn, Interval: interval}, nil
}

// Poll is the operator's answer so far. Its error is an Error.
func (c *Client) Poll(requestID string) (Answer, error) {
	status, body, err := c.post(c.exchange, url.Values{"grant_type": {GrantType}, "auth_req_id": {requestID}})
	if err != nil {
		return Answer{}, err
	}
	if status == http.StatusOK {
		token, isText := value(body, "id_token").(string)
		if !isText {
			return Answer{}, failed("the authorization server sent no ID token")
		}
		return Answer{Status: Approved, IDToken: token}, nil
	}
	switch value(body, "error") {
	case "authorization_pending":
		return Answer{Status: Pending}, nil
	case "slow_down":
		return Answer{Status: SlowDown}, nil
	case "access_denied":
		return Answer{Status: Rejected}, nil
	case "expired_token":
		return Answer{Status: Expired}, nil
	}
	return Answer{}, refusal(status, body)
}

// Close lets go of the connections the client keeps open.
func (c *Client) Close() { c.http.CloseIdleConnections() }
