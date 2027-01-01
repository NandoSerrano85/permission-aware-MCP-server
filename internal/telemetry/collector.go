package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// The most that is read of what a collector answers. All it can say is how many spans it
// did not take.
const longestReply = 64 << 10

// The shortest wait before a request is made again. Each next one is twice as long. Only a
// test changes it.
var waitFirst = time.Second

// unsent is why spans did not reach the collector, in this server's own words: what the
// collector said, and its address, may hold credentials and may be of any length.
type unsent struct {
	why   string
	spans int64 // how many the collector did not take of those it got; 0 is all of them
}

func (u *unsent) Error() string { return u.why }

// collector sends spans over OTLP/HTTP. The library has a client of its own, which follows
// redirects with the collector's credentials, puts the collector's answer in its errors, and
// brings gRPC with it. It is given what the settings say and reads none.
type collector struct {
	address string
	headers http.Header
	zip     bool
	client  *http.Client
	ending  chan struct{} // closed when the server stops: nothing is tried again from then on
}

func newCollector(address string, headers http.Header, zip bool, trusted *tls.Config, within time.Duration) *collector {
	headers.Set("Content-Type", "application/x-protobuf")
	headers.Set("User-Agent", "ticket-mcp/"+domain.Version)
	if zip {
		headers.Set("Content-Encoding", "gzip")
	}
	return &collector{address, headers, zip, &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, TLSClientConfig: trusted, ForceAttemptHTTP2: true,
			IdleConnTimeout: 90 * time.Second, MaxResponseHeaderBytes: longestReply, DisableCompression: true,
		},
		Timeout:       within,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, make(chan struct{})}
}

// Start has nothing to do: a connection is made when there is something to send.
func (c *collector) Start(context.Context) error { return nil }

// Stop lets go of the connections.
func (c *collector) Stop(context.Context) error {
	c.client.CloseIdleConnections()
	return nil
}

// UploadTraces sends one batch, again and again while the collector refuses connections or
// says that it is busy, until ctx ends or the server stops.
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
	for wait := waitFirst; ; wait *= 2 {
		asked, again, err := c.send(ctx, body)
		if !again {
			return err
		}
		until, limited := ctx.Deadline()
		if wait = max(wait, asked); limited && time.Until(until) <= wait {
			return err
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return err
		case <-c.ending:
			return err
		}
	}
}

// send makes one request. again is whether another could go better, and wait how long the
// collector asks to be left alone first.
func (c *collector) send(ctx context.Context, body []byte) (wait time.Duration, again bool, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address, bytes.NewReader(body))
	if err != nil {
		return 0, false, &unsent{why: "the collector's address cannot be used"}
	}
	request.Header = c.headers.Clone()
	response, err := c.client.Do(request)
	if err != nil {
		why, passing := cause(err)
		return 0, passing, &unsent{why: "the collector could not be reached (" + why + ")"}
	}
	defer func() { _ = response.Body.Close() }()
	said, _ := io.ReadAll(io.LimitReader(response.Body, longestReply)) // what is missing of it changes nothing
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		if spans := rejected(said); spans > 0 {
			return 0, false, &unsent{"the collector did not take them", spans}
		}
		return 0, false, nil
	}
	err = &unsent{why: "the collector answered HTTP " + strconv.Itoa(response.StatusCode)}
	switch response.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if seconds, bad := strconv.Atoi(response.Header.Get("Retry-After")); bad == nil && seconds > 0 {
			wait = time.Duration(min(seconds, longestTime/1000)) * time.Second
		}
		return wait, true, err
	}
	return 0, false, err
}

// cause is the kind of failure a request met, with none of the error's own text: that may
// hold the address, or names out of the collector's certificate. passing is whether it is
// one that a collector being restarted causes. Asking a slow one again would only give it
// more to do.
func cause(err error) (why string, passing bool) {
	var (
		timeout interface{ Timeout() bool }
		number  syscall.Errno
	)
	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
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
	return Kind(err), false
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
