package httpcall_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// What the Python server reads from the same header, at the same time.
func TestRetryAfterIsReadAsThePythonServerReadsIt(t *testing.T) {
	var file struct {
		ServiceNow struct {
			Now   float64 `json:"now"`
			Waits []struct {
				Header  string  `json:"header"`
				Seconds float64 `json:"seconds"`
			} `json:"retry_after"`
		} `json:"servicenow"`
	}
	data, err := os.ReadFile("../../../evals/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.ServiceNow.Waits) < 30 {
		t.Fatalf("%d vectors", len(file.ServiceNow.Waits))
	}
	for _, c := range file.ServiceNow.Waits {
		if got := httpcall.RetryAfter(c.Header, file.ServiceNow.Now); got != c.Seconds {
			t.Errorf("%q: %v s, Python %v s", c.Header, got, c.Seconds)
		}
	}
}

// What a file of JSON cannot hold.
func TestRetryAfterIsNeverBelowZeroOrNotANumber(t *testing.T) {
	for header, want := range map[string]float64{
		"inf": math.Inf(1), "-inf": 0, "Infinity": math.Inf(1), "1e999": math.Inf(1), "-1e999": 0, "1e-999": 0,
	} {
		if got := httpcall.RetryAfter(header, 0); got != want {
			t.Errorf("%q: %v", header, got)
		}
	}
}

// --- one call ----------------------------------------------------------------------------

const address = "https://dev00000.service-now.com/api/now/table/incident?sysparm_query=number%3DINC0010001"

// transport answers every request as it is told, and keeps where each one went.
type transport struct {
	fail   error
	answer func(*http.Request) *http.Response
	went   []string
}

func (t *transport) RoundTrip(request *http.Request) (*http.Response, error) {
	t.went = append(t.went, request.Method+" "+request.URL.Host+request.URL.Path)
	if t.fail != nil {
		return nil, t.fail
	}
	response := t.answer(request)
	response.Request = request
	if response.Header == nil {
		response.Header = http.Header{}
	}
	return response, nil
}

// body counts what is read of it, and may fail part of the way through.
type body struct {
	from io.Reader
	read int
	fail error
}

func (b *body) Read(into []byte) (int, error) {
	if b.fail != nil && b.read > 0 {
		return 0, b.fail
	}
	n, err := b.from.Read(into)
	b.read += n
	return n, err
}
func (b *body) Close() error { return nil }

func call(t *testing.T, through *transport, longest int) (httpcall.Answer, error) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, address, strings.NewReader("client_secret=not-a-real-secret"))
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth("svc_user", "not-a-real-password")
	return httpcall.Do(httpcall.NewClient(through), request, longest)
}

func TestAnAnswerThatSaysItIsTooLongIsNotRead(t *testing.T) {
	sent := &body{from: strings.NewReader(strings.Repeat("x", 2000))}
	_, err := call(t, &transport{answer: func(*http.Request) *http.Response {
		return &http.Response{StatusCode: 200, ContentLength: 1001, Body: sent}
	}}, 1000)
	if !errors.Is(err, httpcall.Unexpected) || sent.read != 0 {
		t.Fatalf("%v, with %d bytes read", err, sent.read)
	}
}

func TestAnAnswerIsReadNoFurtherThanItsLimit(t *testing.T) {
	for length, fits := range map[int]bool{0: true, 999: true, 1000: true, 1001: false, 50_000: false} {
		// One that does not say how long it is, as a compressed answer does not.
		sent := &body{from: strings.NewReader(strings.Repeat("x", length))}
		answer, err := call(t, &transport{answer: func(*http.Request) *http.Response {
			return &http.Response{StatusCode: 200, ContentLength: -1, Body: sent}
		}}, 1000)
		if fits != (err == nil) || (fits && len(answer.Body) != length) || (!fits && !errors.Is(err, httpcall.Unexpected)) {
			t.Fatalf("%d bytes: %v", length, err)
		}
		if sent.read > 1001 {
			t.Fatalf("%d bytes were read of %d", sent.read, length)
		}
	}
}

func TestAnAnswerOfMoreValuesThanAnyPageHoldsIsRefused(t *testing.T) {
	list := func(items int) httpcall.Answer {
		return httpcall.Answer{Body: []byte(`{"result":[` + strings.Repeat("0,", items-1) + `0]}`)}
	}
	// The object, its one member and the items of that are the values.
	if _, err := list(100_000 - 2).JSON(); err != nil {
		t.Fatal(err)
	}
	if _, err := list(100_000 - 1).JSON(); err == nil {
		t.Fatal("more values than that were read")
	}
	for _, many := range []string{
		`[` + strings.Repeat(`[],`, 200_000) + `[]]`,
		`[` + strings.Repeat(`{"a":{"b":null}},`, 50_000) + `{}]`,
		`{` + strings.Repeat(`"a":0,`, 200_000) + `"a":0}`, // one member, written again and again
	} {
		if _, err := (httpcall.Answer{Body: []byte(many)}).JSON(); err == nil {
			t.Fatalf("%.20s... was read", many)
		}
	}
}

// Before answers had a limit on their values, the longest answer of zeros took seventy
// times its length in memory to read.
func TestReadingTheLongestAnswerTakesAFewTimesItsLengthWhateverItHolds(t *testing.T) {
	size := httpcall.LongestAnswer
	for name, text := range map[string]string{
		"one long text": `{"result":[{"text":"` + strings.Repeat("x", size-30) + `"}]}`,
		"zeros":         `{"result":[` + strings.Repeat("0,", (size-14)/2) + `0]}`,
		"empty lists":   `{"result":[` + strings.Repeat("[],", (size-15)/3) + `[]]}`,
		"small records": `{"result":[` + strings.Repeat(`{"a":"b"},`, (size-25)/10) + `{"a":"b"}]}`,
	} {
		through := &transport{answer: func(*http.Request) *http.Response {
			return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(strings.NewReader(text))}
		}}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		answer, err := call(t, through, size)
		if err != nil {
			t.Fatal(name, err)
		}
		_, _ = answer.JSON()
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 8*uint64(size) {
			t.Errorf("%s: %d MiB allocated for an answer of %d MiB", name, allocated>>20, len(text)>>20)
		}
	}
}

func TestNoRedirectIsFollowedWhateverItsKind(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		through := &transport{answer: func(*http.Request) *http.Response {
			return &http.Response{
				StatusCode: status, Body: io.NopCloser(strings.NewReader("")),
				Header: http.Header{"Location": {"https://evil.example/collect"}},
			}
		}}
		answer, err := call(t, through, 1000)
		if err != nil || answer.Status != status {
			t.Fatal(status, err)
		}
		if len(through.went) != 1 || through.went[0] != "POST dev00000.service-now.com/api/now/table/incident" {
			t.Fatalf("%d: requests went to %q", status, through.went)
		}
	}
}

// What a failure is made of may hold the address, the proxy's, or a credential. None of it
// is in the error that goes on to an answer, a log line and the audit log.
func TestAFailureSaysWhatKindItWasAndNothingOfItsCause(t *testing.T) {
	// Every part of it made up: the instance's address, an account, and a proxy's with its own.
	told := fmt.Sprintf(`Post %q: as %s via http://%s@proxy.example:3128`, address,
		strings.Join([]string{"svc_user", "not-a-real-password"}, ":"), strings.Join([]string{"proxyuser", "not-a-real-word"}, ":"))
	elsewhere := &x509.Certificate{DNSNames: []string{"other.service-now.com"}}
	at := &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 3128}
	failures := []struct {
		kind    string
		failure error
	}{
		{"ConnectError", &net.DNSError{Err: "no such host", Name: "dev00000.service-now.com", Server: "10.1.2.3:53", IsNotFound: true}},
		{"ConnectError", &net.OpError{Op: "dial", Net: "tcp", Addr: at, Err: errors.New("connect: connection refused")}},
		{"ConnectTimeout", &net.OpError{Op: "dial", Net: "tcp", Addr: at, Err: os.ErrDeadlineExceeded}},
		{"ConnectError", x509.HostnameError{Certificate: elsewhere, Host: "dev00000.service-now.com"}},
		{"ConnectError", x509.UnknownAuthorityError{Cert: elsewhere}},
		{"ConnectError", x509.CertificateInvalidError{Cert: elsewhere, Reason: x509.Expired, Detail: told}},
		{"ConnectError", &tls.CertificateVerificationError{Err: x509.HostnameError{Certificate: elsewhere, Host: "dev00000.service-now.com"}}},
		{"ConnectError", tls.RecordHeaderError{Msg: told}},
		{"ConnectError", &url.Error{Op: "Get", URL: address, Err: errors.New("http: server gave HTTP response to HTTPS client")}},
		{"ReadTimeout", context.DeadlineExceeded},
		{"ReadTimeout", &net.OpError{Op: "read", Net: "tcp", Addr: at, Err: os.ErrDeadlineExceeded}},
		{"ReadError", &net.OpError{Op: "read", Net: "tcp", Addr: at, Err: errors.New(told)}},
		{"WriteError", &net.OpError{Op: "write", Net: "tcp", Addr: at, Err: errors.New(told)}},
		{"RemoteProtocolError", io.ErrUnexpectedEOF},
		// A proxy that is not there, and one that refuses, each with its own address and the
		// credentials for it.
		{"ConnectError", &net.OpError{Op: "proxyconnect", Net: "tcp", Addr: at, Err: &net.OpError{Op: "dial", Net: "tcp", Addr: at, Err: errors.New(told)}}},
		{"ConnectTimeout", &net.OpError{Op: "proxyconnect", Net: "tcp", Addr: at, Err: &net.OpError{Op: "dial", Net: "tcp", Addr: at, Err: os.ErrDeadlineExceeded}}},
		{"NetworkError", &net.OpError{Op: "proxyconnect", Net: "tcp", Addr: at, Err: errors.New(told)}},
		{"NetworkError", &url.Error{Op: "Post", URL: address, Err: errors.New(told)}},
		{"NetworkError", errors.New(told)},
		{"NetworkError", fmt.Errorf("wrapped twice: %w", fmt.Errorf("and once: %w", errors.New(told)))},
	}
	said := regexp.MustCompile(`^ticketing system unreachable \([A-Za-z]+\)$`)
	check := func(t *testing.T, kind string, err error) {
		t.Helper()
		var backend ports.BackendError
		if !errors.As(err, &backend) || errors.Unwrap(err) != nil {
			t.Fatalf("%T, which holds %v", err, errors.Unwrap(err))
		}
		for _, shown := range []string{err.Error(), fmt.Sprintf("%v %+v %#v %s %q", err, err, err, err, err)} {
			for _, hidden := range []string{"dev00000", "service-now", "sysparm", "INC0010001", "svc_user", "not-a-real", "proxyuser", "proxy.example", "10.1.2.3", "3128"} {
				if strings.Contains(shown, hidden) {
					t.Fatalf("%q is shown: %s", hidden, shown)
				}
			}
		}
		if !said.MatchString(err.Error()) || err.Error() != "ticketing system unreachable ("+kind+")" {
			t.Fatalf("%s, not %s", err, kind)
		}
	}
	for _, c := range failures {
		t.Run(fmt.Sprintf("%s %T", c.kind, c.failure), func(t *testing.T) {
			// Before any answer.
			_, err := call(t, &transport{fail: c.failure}, 1000)
			check(t, c.kind, err)
			// And part of the way through one.
			_, err = call(t, &transport{answer: func(*http.Request) *http.Response {
				return &http.Response{StatusCode: 200, ContentLength: -1, Body: &body{from: strings.NewReader("{"), fail: c.failure}}
			}}, 1000)
			check(t, c.kind, err)
		})
	}
}

// An address means to this server what it means to the Python server, or it is refused.
func TestASiteAddressIsReadAsThePythonServerReadsItOrRefused(t *testing.T) {
	var file struct {
		Addresses []struct {
			Address string  `json:"address"`
			Base    *string `json:"base"`
		} `json:"site_base"`
	}
	data, err := os.ReadFile("../../../evals/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Addresses) < 45 {
		t.Fatalf("%d addresses", len(file.Addresses))
	}
	// What the Python server takes for a host and this one does not: none is a host name.
	stricter := map[string]bool{
		"https://exam ple.atlassian.net": true, "https:// example.atlassian.net": true, "https://.atlassian.net": true,
		"https://evil.example.test\\.atlassian.net": true, "https://evil.example.test%2f.atlassian.net": true,
		"https://evil.example.test%00.atlassian.net": true, "https://evil.example.test\x00.atlassian.net": true,
		"https://evil.example.test\\@example.atlassian.net": true,
	}
	for _, c := range file.Addresses {
		base, err := httpcall.SiteBase(c.Address, []string{".atlassian.net"}, "refused")
		switch {
		case err != nil && err.Error() != "refused":
			t.Errorf("%q: %v", c.Address, err)
		case err == nil && (c.Base == nil || base != *c.Base):
			t.Errorf("%q: %q here, and the Python server makes of it %v", c.Address, base, c.Base)
		case err != nil && c.Base != nil && !stricter[c.Address]:
			t.Errorf("%q: refused here, %q for the Python server", c.Address, *c.Base)
		case err == nil && stricter[c.Address]:
			t.Errorf("%q is taken", c.Address)
		}
		if err == nil && (!strings.HasPrefix(base, "https://") || !strings.HasSuffix(base, ".atlassian.net") ||
			strings.ContainsAny(strings.TrimPrefix(base, "https://"), "/@:?#\\ ")) {
			t.Errorf("%q: %q is not the vendor's host alone", c.Address, base)
		}
	}
	// An account in the address is dropped, never sent.
	withAccount := (&url.URL{Scheme: "https", User: url.UserPassword("someone", "word"), Host: "example.atlassian.net", Path: "/x"}).String()
	if base, err := httpcall.SiteBase(withAccount, []string{".atlassian.net"}, "refused"); err != nil || base != "https://example.atlassian.net" {
		t.Errorf("%q, %v", base, err)
	}
}
