package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/outbound"
)

const (
	protobuf = "application/x-protobuf"
	// The most that is read of what a collector answers, and of its headers. All it can say
	// is how many spans it did not take.
	longestReply = 64 << 10
	// The longest that a collector is left alone when it asks for it.
	longestQuiet = 10 * time.Minute
)

// unsent is why spans did not reach the collector, in this server's own words: what the
// collector said, and its address, may hold credentials and may be of any length.
type unsent struct {
	why   string
	spans int64 // how many the collector did not take of those it got; 0 is all of them
	doubt bool  // they may have arrived
}

func (u *unsent) Error() string { return u.why }

// collector sends spans over OTLP/HTTP. The library has a client of its own, which follows
// redirects with the collector's credentials, puts the collector's answer in its errors, and
// brings gRPC with it. Of the environment this one reads only what names a proxy.
type collector struct {
	address string
	headers http.Header
	host    string // instead of the address's own, or ""
	zip     bool
	client  *http.Client
	first   time.Duration // about how long it waits before it sends a batch again; then twice that
	within  time.Duration // for how long it goes on with one batch
	quiet   time.Time     // the collector asked not to be sent anything before then
	ending  chan struct{} // closed when the server stops: nothing is waited for from then on
}

// newClient makes the client for a collector. One request may take as long as within.
func newClient(trusted *tls.Config, within time.Duration) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: outbound.Proxy,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				// Half of it, so that what never connected can be told from a slow answer.
				return outbound.Dialer(address, within/2).DialContext(ctx, network, address)
			},
			OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, answer *http.Response) error {
				if answer.StatusCode != http.StatusOK {
					return proxyRefused(answer.StatusCode)
				}
				return nil
			},
			TLSClientConfig: trusted, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
			MaxResponseHeaderBytes: longestReply, DisableCompression: true,
		},
		Timeout:       within,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// proxyRefused is the status a proxy refused to connect with.
type proxyRefused int

func (p proxyRefused) Error() string { return "the proxy answered HTTP " + strconv.Itoa(int(p)) }

// Start has nothing to do: a connection is made when there is something to send.
func (c *collector) Start(context.Context) error { return nil }

// Stop lets go of the connections.
func (c *collector) Stop(context.Context) error {
	c.client.CloseIdleConnections()
	return nil
}

// UploadTraces sends one batch: again and again while the collector cannot be connected to
// or says that it is busy, and a last time when that has gone on for long enough or the
// server stops. The library calls it for one batch at a time.
func (c *collector) UploadTraces(ctx context.Context, spans []*tracepb.ResourceSpans) error {
	// In the protocol this is an ExportTraceServiceRequest, whose package needs gRPC. The two
	// have the same one field and are the same bytes.
	body, err := proto.Marshal(&tracepb.TracesData{ResourceSpans: spans})
	if err != nil {
		return &unsent{why: "they could not be encoded"}
	}
	if c.zip {
		var packed bytes.Buffer
		writer := gzip.NewWriter(&packed)
		_, _ = writer.Write(body) // a buffer takes everything
		_ = writer.Close()
		body = packed.Bytes()
	}
	last := !c.rest(time.Until(c.quiet)) // as it asked while it was sent another batch
	until := time.Now().Add(c.within)
	for wait := c.first; ; wait *= 2 {
		asked, again, err := c.send(ctx, body)
		c.quiet = time.Now().Add(asked)
		if !again || last {
			return err
		}
		pause, left := max(about(wait), asked), time.Until(until)
		if pause >= left {
			pause, last = max(left, asked), true
		}
		last = !c.rest(pause) || last
	}
}

// about is a time near wait, by chance: servers that lost the same collector at the same
// moment must not all come back to it at the same moment.
func about(wait time.Duration) time.Duration { return wait/2 + rand.N(wait) }

// rest waits, and reports whether the server goes on.
func (c *collector) rest(pause time.Duration) bool {
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-c.ending:
		return false
	default:
	}
	select {
	case <-timer.C:
		return true
	case <-c.ending:
		return false
	}
}

// send makes one request. again is whether another could go better, and asked how long the
// collector wants to be left alone.
func (c *collector) send(ctx context.Context, body []byte) (asked time.Duration, again bool, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address, bytes.NewReader(body))
	if err != nil {
		return 0, false, &unsent{why: "the collector's address cannot be used"}
	}
	request.Header, request.Host = c.headers.Clone(), c.host
	response, err := c.client.Do(request)
	if err != nil {
		why, passing := cause(err)
		return 0, passing, &unsent{why: "the collector could not be reached (" + why + ")"}
	}
	defer func() { _ = response.Body.Close() }()
	said, _ := io.ReadAll(io.LimitReader(response.Body, longestReply)) // what is missing of it changes nothing
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		kind, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
		if len(said) > 0 && !strings.EqualFold(strings.TrimSpace(kind), protobuf) {
			// A page to sign in on, say, where the address is not a collector's.
			return 0, false, &unsent{why: "the answer, HTTP " + strconv.Itoa(response.StatusCode) + ", is not in a collector's form", doubt: true}
		}
		if spans := rejected(said); spans > 0 {
			return 0, false, &unsent{why: "the collector did not take them", spans: spans}
		}
		return 0, false, nil
	}
	err = &unsent{why: "the collector answered HTTP " + strconv.Itoa(response.StatusCode)}
	if !busy(response.StatusCode) {
		return 0, false, err
	}
	now := float64(time.Now().UnixMilli()) / 1000
	seconds, _ := outbound.RetryAfter(response.Header.Get("Retry-After"), now)
	return time.Duration(min(seconds, longestQuiet.Seconds()) * float64(time.Second)), true, err
}

// busy reports the statuses after which the protocol has a batch sent again.
func busy(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// cause is the kind of failure a request met, with none of the error's own text: that may
// hold the address, or names out of the collector's certificate. passing is whether it may
// pass: no connection was made, or the collector ended it. One that is connected and slow
// is not asked again, which would only give it more to do.
func cause(err error) (why string, passing bool) {
	var (
		refused proxyRefused
		timeout interface{ Timeout() bool }
		lookup  *net.DNSError
		number  syscall.Errno
	)
	late := errors.As(err, &timeout) && timeout.Timeout()
	switch {
	case errors.As(err, &refused):
		return refused.Error(), busy(int(refused))
	case errors.As(err, &lookup):
		return "its name could not be looked up", true
	case late && outbound.Dialled(err):
		return "no connection in time", true
	case late:
		return "no answer in time", false
	case errors.As(err, &number):
		return number.Error(), true // the system's words for it, such as "connection refused"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "it closed the connection", true
	case strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"): // it has no type
		return "it does not speak TLS", false
	}
	for inside := err; inside != nil; inside = errors.Unwrap(inside) {
		err = inside
	}
	if kind := Kind(err); kind[0] >= 'A' && kind[0] <= 'Z' {
		return kind, false
	}
	return "the connection failed", false // the error's type is a library's own and says nothing
}

// rejected is how many spans an answer says were not taken: the first field of the first
// field of an ExportTraceServiceResponse. An answer that is not one says nothing.
func rejected(answer []byte) int64 {
	partial := field(answer, protowire.BytesType)
	number, size := protowire.ConsumeVarint(field(partial, protowire.VarintType))
	if size < 0 || int64(number) < 0 {
		return 0
	}
	return int64(number)
}

// field is the value of a message's field number 1, when it is of that type.
func field(message []byte, want protowire.Type) []byte {
	for len(message) > 0 {
		number, kind, size := protowire.ConsumeTag(message)
		if size < 0 {
			return nil
		}
		message = message[size:]
		length := protowire.ConsumeFieldValue(number, kind, message)
		if length < 0 {
			return nil
		}
		if number == 1 && kind == want {
			value := message[:length]
			if kind == protowire.BytesType {
				value, _ = protowire.ConsumeBytes(value)
			}
			return value
		}
		message = message[length:]
	}
	return nil
}

// ended makes the collector try nothing again.
func (c *collector) ended() { close(c.ending) }
