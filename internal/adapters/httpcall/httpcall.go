// Package httpcall is what every adapter that talks to a ticketing system over HTTP does
// the same way: one client that follows no redirect and waits for nothing for ever, errors
// that name no address and no credential, and how long a 429 asks to wait.
package httpcall

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/outbound"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const (
	// DefaultRetryAfter is how many seconds to wait after a 429 that names no time.
	// ServiceNow's rate-limit rules send Retry-After; a 429 from a full queue may not.
	DefaultRetryAfter = 10.0
	// Unexpected is said of an answer in a shape the adapter did not expect.
	Unexpected = ports.BackendError("ticketing system returned an unexpected response")

	// LongestAnswer is the longest answer read, unless a call names a shorter one. A page
	// of tickets is a few thousand bytes, and an answer of megabytes is more than a client
	// could use. Reading and decoding an answer takes about four times its length in
	// memory, for as long as the call lasts.
	LongestAnswer = 8 << 20
	// The most values decoded from one answer. A page is at most twenty records; were
	// every field of a record sent, each as a reference, that is a few thousand values.
	mostValues = 100_000

	// Each step of a call may take this long, as in the Python server.
	stepWithin = 15 * time.Second
	// And a whole call this long, however slowly its answer comes.
	callWithin = time.Minute
)

// NewClient makes the client of one ticketing system. It follows no redirect: a request
// carries the account's credentials, and they go to the configured host and no other.
// transport is for tests; nil is the network.
func NewClient(transport http.RoundTripper) *http.Client {
	if transport == nil {
		transport = &http.Transport{
			Proxy: outbound.Proxy,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return outbound.Dialer(address, stepWithin).DialContext(ctx, network, address)
			},
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    stepWithin,
			ResponseHeaderTimeout:  stepWithin,
			IdleConnTimeout:        90 * time.Second,
			MaxResponseHeaderBytes: 1 << 20,
			ForceAttemptHTTP2:      true,
		}
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       callWithin,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ThisMachine reports whether host is this machine: see outbound.ThisMachine.
func ThisMachine(host string) bool { return outbound.ThisMachine(host) }

// Answer is what a ticketing system sent back.
type Answer struct {
	Status int
	Header http.Header
	Body   []byte
}

// JSON is the answer's body as JSON. A body of more values than any page holds is refused
// before they are all held: see domain.DecodeWithin.
func (a Answer) JSON() (any, error) { return domain.DecodeWithin(a.Body, mostValues) }

// Do sends a request and reads the whole answer, of at most longest bytes. An answer that
// says it is longer is not read at all, and one that turns out longer is read no further:
// both are Unexpected. Any other error says only what kind of failure it was: the cause
// may hold the address, and is not passed on.
func Do(client *http.Client, request *http.Request, longest int) (Answer, error) {
	response, err := client.Do(request)
	if err != nil {
		return Answer{}, unreachable(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.ContentLength > int64(longest) {
		return Answer{}, Unexpected
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(longest)+1))
	if err != nil {
		return Answer{}, unreachable(err)
	}
	if len(body) > longest {
		return Answer{}, Unexpected
	}
	return Answer{response.StatusCode, response.Header, body}, nil
}

func unreachable(err error) error {
	return ports.BackendError("ticketing system unreachable (" + Kind(err) + ")")
}

// Kind names a failure to reach a server, in the words the Python server's HTTP library
// has for it, so that a call is refused as it was there. It never holds any of the error's
// own text.
func Kind(err error) string {
	var (
		operation *net.OpError
		lookup    *net.DNSError
		timeout   net.Error
		record    tls.RecordHeaderError
		verified  *tls.CertificateVerificationError
		authority x509.UnknownAuthorityError
		hostname  x509.HostnameError
		invalid   x509.CertificateInvalidError
	)
	// What net/http says, with no type to tell it by, when TLS was to begin and the other end
	// answered in plain HTTP. No connection was made that a request could go over.
	notTLS := strings.Contains(err.Error(), "server gave HTTP response to HTTPS client")
	dialling := errors.As(err, &lookup) || outbound.Dialled(err)
	errors.As(err, &operation)
	timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		(errors.As(err, &timeout) && timeout.Timeout())
	switch {
	case dialling && timedOut:
		return "ConnectTimeout"
	case dialling, notTLS, errors.As(err, &record), errors.As(err, &verified), errors.As(err, &authority),
		errors.As(err, &hostname), errors.As(err, &invalid):
		return "ConnectError"
	case timedOut:
		return "ReadTimeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "RemoteProtocolError"
	case operation != nil && operation.Op == "write":
		return "WriteError"
	case operation != nil && operation.Op == "read":
		return "ReadError"
	}
	return "NetworkError"
}

// Refused is the error for an answer whose status alone says the call failed, or nil.
func Refused(answer Answer, now float64) error {
	switch status := answer.Status; {
	case status == http.StatusTooManyRequests:
		return &ports.RateLimitedError{RetryAfter: RetryAfter(answer.Header.Get("Retry-After"), now)}
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return ports.BackendError("ticketing system refused the account's credentials or role")
	case status >= 400:
		return ports.BackendError("ticketing system returned HTTP " + strconv.Itoa(status))
	}
	return nil
}

// Float is Python's float() of text, and whether the text is a number there.
func Float(text string) (float64, bool) { return outbound.Float(text) }

// RetryAfter is how many seconds a Retry-After header asks for. Anything that is neither a
// number nor a date, or nothing, is DefaultRetryAfter. Never below zero.
func RetryAfter(value string, now float64) float64 {
	if seconds, said := outbound.RetryAfter(value, now); said {
		return seconds
	}
	return DefaultRetryAfter
}

// Tabs and line ends, which the Python server drops from an address wherever they are.
var notInAnAddress = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// SiteBase is https://<host> for an address on one of the vendor's own domains. Any other
// address is refused with message, so that credentials go to no other host.
//
// White space is read as the Python server reads it, so that one setting means the same to
// both: spaces and control characters before the address are dropped, and tabs and line
// ends anywhere in it, such as the one a file ends with. A space after it is not. Beyond
// that this is the stricter of the two: it accepts no address that the Python server
// refuses, and it refuses a host that is not a host name.
func SiteBase(address string, suffixes []string, message string) (string, error) {
	address = notInAnAddress.Replace(strings.TrimLeftFunc(address, func(r rune) bool { return r <= ' ' }))
	parts, err := url.Parse(address)
	if err != nil || parts.Scheme != "https" {
		return "", ports.BackendError(message)
	}
	host := domain.Lower(parts.Hostname())
	for _, suffix := range suffixes {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return "https://" + host, nil
		}
	}
	return "", ports.BackendError(message)
}
