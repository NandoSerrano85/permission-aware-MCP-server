package telemetry_test

// When spans are sent again, and when they are given up. The server's own times are long, so
// most of these tests set shorter ones.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// work ends one span.
func work() {
	_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
	span.End()
}

// reaches waits until something is so, and reports whether it came to be.
func reaches(so func() bool) bool {
	for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(2 * time.Millisecond) {
		if so() {
			return true
		}
	}
	return so()
}

// tracing sets up a collector and tracing to it. Spans are sent at once, and again after about first.
func tracing(t *testing.T, first time.Duration, settings map[string]string, answer func(try int, w http.ResponseWriter, r *http.Request)) (*stand, func(), *logs) {
	t.Helper()
	collector := standing(t, answer)
	collector.Start()
	all := map[string]string{"TICKET_MCP_TRACING": "otlp", "OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL, "OTEL_BSP_SCHEDULE_DELAY": "1"}
	for name, value := range settings {
		all[name] = value
	}
	stop, _, said, err := setUpWithin(all, 5*time.Second, first)
	if err != nil {
		t.Fatal(err)
	}
	return collector, stop, said
}

func TestABusyCollectorIsAskedAgainAndOneThatRefusesIsNot(t *testing.T) {
	for _, c := range []struct {
		status, tries int // a status of 0 closes the connection
		after         string
	}{{429, 3, ""}, {502, 3, "soon"}, {503, 3, "0"}, {504, 3, "-1"}, {0, 3, ""}, {400, 1, ""}, {401, 1, "0"}, {500, 1, ""}} {
		collector, stop, said := tracing(t, 5*time.Millisecond, nil, func(try int, w http.ResponseWriter, _ *http.Request) {
			if try == c.tries && c.tries > 1 {
				return
			}
			if c.status == 0 {
				panic(http.ErrAbortHandler)
			}
			w.Header().Set("Retry-After", c.after)
			w.WriteHeader(c.status)
		})
		work()
		if !reaches(func() bool { return len(collector.requests()) >= c.tries }) {
			t.Errorf("%+v: asked %d times", c, len(collector.requests()))
		}
		time.Sleep(60 * time.Millisecond) // in which one more request would come, if there were one
		stop()
		if got := len(collector.requests()); got != c.tries || strings.Contains(said.String(), "not sent") != (c.tries == 1) {
			t.Errorf("%+v: asked %d times, and the log says %s", c, got, said)
		}
	}
}

// Every wait is about twice the one before, and the last try comes when the time is over.
func TestABatchIsGivenUpWhenItsTimeIsOver(t *testing.T) {
	collector, stop, said := tracing(t, 40*time.Millisecond, map[string]string{"OTEL_BSP_EXPORT_TIMEOUT": "1500"},
		func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	defer stop()
	work()
	if !reaches(func() bool { return strings.Contains(said.String(), "not sent") }) {
		t.Fatalf("the log says %s", said)
	}
	got := collector.requests()
	// The waits are about 40, 80, 160, 320 and 640 ms, and what is left.
	if took := got[len(got)-1].at.Sub(got[0].at); took < 1400*time.Millisecond || took > 5*time.Second || len(got) < 4 || len(got) > 10 {
		t.Errorf("asked %d times in %s", len(got), took)
	}
}

func TestWaitsAreSpreadByChance(t *testing.T) {
	least, most := time.Hour, time.Duration(0)
	for range 1000 {
		wait := telemetry.About(time.Second)
		least, most = min(least, wait), max(most, wait)
	}
	if least < 500*time.Millisecond || least > 600*time.Millisecond || most < 1400*time.Millisecond || most > 1500*time.Millisecond {
		t.Errorf("from %s to %s", least, most)
	}
}

// A wait is as often shorter as longer than its middle, and never shorter without chance.
func TestTheWaitBeforeAnotherTryIsOneOfThose(t *testing.T) {
	collector, stop, _ := tracing(t, 100*time.Millisecond, nil, func(try int, w http.ResponseWriter, _ *http.Request) {
		if try%2 == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	defer stop()
	if !reaches(func() bool {
		work()
		got := collector.requests()
		for i := 1; i < len(got); i += 2 {
			if got[i].at.Sub(got[i-1].at) < 95*time.Millisecond {
				return true
			}
		}
		return false
	}) {
		t.Errorf("none of %d was shorter", len(collector.requests())/2)
	}
}

// Neither the batch that was refused nor the one after it comes sooner than the collector asked.
func TestACollectorIsLeftAloneForAsLongAsItAsks(t *testing.T) {
	for form, c := range map[string]struct {
		after    func() string
		requests int
		apart    time.Duration
	}{
		"seconds": {func() string { return "1" }, 4, 980 * time.Millisecond},
		// Which has whole seconds, so that it is from one to two of them away.
		"a date": {func() string { return time.Now().Add(2 * time.Second).UTC().Format(http.TimeFormat) }, 2, 900 * time.Millisecond},
	} {
		collector, stop, _ := tracing(t, time.Millisecond, map[string]string{"OTEL_BSP_EXPORT_TIMEOUT": "50"},
			func(_ int, w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", c.after())
				w.WriteHeader(http.StatusTooManyRequests)
			})
		if !reaches(func() bool { work(); return len(collector.requests()) >= c.requests }) {
			t.Errorf("%s: asked %d times", form, len(collector.requests()))
		}
		got := collector.requests()
		stop()
		for i := 1; i < len(got); i++ {
			if apart := got[i].at.Sub(got[i-1].at); apart < c.apart {
				t.Errorf("%s: request %d came after %s", form, i+1, apart)
			}
		}
	}
}

func TestStoppingSendsWhatWaitsForABusyCollectorOnceMore(t *testing.T) {
	for after, back := range map[string]bool{"": true, "60": true, "999999999": true, "61": false, "5": false} {
		collector, stop, said := tracing(t, 10*time.Second, nil, func(try int, w http.ResponseWriter, _ *http.Request) {
			if try == 1 || !back {
				w.Header().Set("Retry-After", after)
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		})
		work()
		if !reaches(func() bool { return len(collector.requests()) == 1 }) {
			t.Fatal("nothing was sent")
		}
		work() // which waits behind the other
		began := time.Now()
		stop()
		if took := time.Since(began); took > 3*time.Second {
			t.Errorf("%q: stopping took %s", after, took)
		}
		got := 0
		for _, one := range collector.requests()[1:] {
			got += len(one.spans.ResourceSpans[0].ScopeSpans[0].Spans)
		}
		if got != 2 || strings.Contains(said.String(), "not sent") == back {
			t.Errorf("%q: 2 spans were sent again as %d, and the log says %s", after, got, said)
		}
	}
}

func TestACollectorThatIsSlowIsNotAskedTwice(t *testing.T) {
	for _, setting := range []string{"OTEL_EXPORTER_OTLP_TIMEOUT", "OTEL_BSP_EXPORT_TIMEOUT"} {
		release := make(chan struct{})
		collector, stop, said := tracing(t, time.Millisecond, map[string]string{setting: "200"},
			func(int, http.ResponseWriter, *http.Request) { <-release })
		began := time.Now()
		work()
		if !reaches(func() bool { return strings.Contains(said.String(), "not sent") }) || time.Since(began) > 4*time.Second {
			t.Errorf("%s: after %s the log says %s", setting, time.Since(began), said)
		}
		close(release)
		stop()
		if got := len(collector.requests()); got != 1 || !strings.Contains(said.String(), `"the collector could not be reached (no answer in time)"`) ||
			strings.Contains(said.String(), "127.0.0.1") {
			t.Errorf("%s: asked %d times, and the log says %s", setting, got, said)
		}
	}
}

type late struct{}

func (late) Error() string { return canary }
func (late) Timeout() bool { return true }

// What a test on one machine cannot bring about, or not at will.
func TestWhatIsSaidOfAFailureAndWhetherItMayPass(t *testing.T) {
	dialling := func(err error) error {
		return &url.Error{Op: "Post", URL: canary, Err: &net.OpError{Op: "dial", Err: err}}
	}
	for _, c := range []struct {
		err     error
		says    string
		passing bool
	}{
		{dialling(syscall.ECONNREFUSED), "connection refused", true},
		{dialling(&net.DNSError{Err: canary, Name: canary, IsNotFound: true}), "its name could not be looked up", true},
		{dialling(&net.DNSError{Err: canary, Name: canary, IsTimeout: true}), "its name could not be looked up", true},
		{dialling(late{}), "no connection in time", true},
		{&url.Error{Op: "Post", URL: canary, Err: late{}}, "no answer in time", false},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, "connection reset by peer", true},
		{fmt.Errorf("%s: %w", canary, io.ErrUnexpectedEOF), "it closed the connection", true},
		{&url.Error{Op: "Post", URL: canary, Err: &tls.CertificateVerificationError{Err: errors.New(canary)}}, "the connection failed", false},
		{&net.AddrError{Err: canary, Addr: canary}, "AddrError", false},
		{fmt.Errorf("http2: server sent GOAWAY and closed the connection; %s", canary), "the connection failed", false},
	} {
		if says, passing := telemetry.Cause(c.err); says != c.says || passing != c.passing {
			t.Errorf("%v: %q, and passing is %v", c.err, says, passing)
		}
	}
}

// The environment's proxy is read once, hence a process for each.
func TestTheProxyOfTheEnvironmentIsUsedButNotForThisMachine(t *testing.T) {
	const asked = "TELEMETRY_TEST_PROXY"
	if os.Getenv(asked) == "" {
		for _, proxied := range []string{"http", "https", "no"} {
			again := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodConnect {
					w.WriteHeader(http.StatusProxyAuthRequired)
				} else if r.Host != "collector.example.test" {
					t.Errorf("the proxy was asked for %s", r.Host)
				}
			}))
			again.Env = append(os.Environ(), asked+"="+proxied, "HTTP_PROXY="+proxy.URL, "HTTPS_PROXY="+proxy.URL, "NO_PROXY=", "no_proxy=")
			said, err := again.CombinedOutput()
			proxy.Close()
			if err != nil || !strings.Contains(string(said), "--- PASS: "+t.Name()) {
				t.Errorf("%s: %v\n%s", proxied, err, said)
			}
		}
		return
	}
	address, want := os.Getenv(asked)+"://collector.example.test", ""
	switch os.Getenv(asked) {
	case "https":
		want = `"the collector could not be reached (the proxy answered HTTP 407)"`
	case "no":
		collector := standing(t, nil)
		collector.Start()
		address = strings.Replace(collector.URL, "127.0.0.1", "LocalHost", 1)
		defer func() {
			if len(collector.requests()) != 1 {
				t.Error("nothing arrived")
			}
		}()
	}
	said := send(t, 1, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": address})
	if !strings.Contains(said, want) || strings.Contains(said, "not sent") != (want != "") || strings.Contains(said, "collector.example") {
		t.Errorf("the log says %s", said)
	}
}
