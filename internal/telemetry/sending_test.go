package telemetry_test

// Sending spans to a collector: where, with what, and what is said and not said when it
// fails. Every collector here is on this machine.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// taken is one request a collector got.
type taken struct {
	at     time.Time
	host   string
	path   string
	header http.Header
	spans  *tracepb.TracesData
}

// stand is a stand-in for a collector, which answers as it is told and keeps what it gets.
type stand struct {
	*httptest.Server
	mu  sync.Mutex
	got []taken
}

func standing(t *testing.T, answer func(try int, w http.ResponseWriter, r *http.Request)) *stand {
	s := &stand{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at := time.Now()
		body, err := io.ReadAll(r.Body)
		if err != nil { // cut short, as the sender went away
			return
		}
		if r.Header.Get("Content-Encoding") == "gzip" {
			if unpacked, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
				body, _ = io.ReadAll(unpacked)
			}
		}
		spans := &tracepb.TracesData{}
		if err := proto.Unmarshal(body, spans); err != nil {
			t.Error(err)
		}
		s.mu.Lock()
		s.got = append(s.got, taken{at, r.Host, r.URL.Path, r.Header.Clone(), spans})
		try := len(s.got)
		s.mu.Unlock()
		if answer != nil {
			answer(try, w, r)
		}
	}))
	s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError) // refused handshakes
	t.Cleanup(s.Close)
	return s
}

func (s *stand) requests() []taken {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

// send makes some spans with tracing set up as the settings say, and stops. It returns the log.
func send(t *testing.T, spans int, settings map[string]string) string {
	t.Helper()
	settings["TICKET_MCP_TRACING"] = "otlp"
	stop, _, said, err := setUp(settings)
	if err != nil {
		t.Fatal(err)
	}
	for range spans {
		_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
		span.End()
	}
	stop()
	return said.String()
}

var instance = regexp.MustCompile(`^service\.instance\.id=[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func TestSpansAreSentWhereTheSettingsSay(t *testing.T) {
	for _, c := range []struct {
		name, path string
		settings   map[string]string // with {} for the collector's address
	}{
		{"every signal", "/v1/traces", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "{}"}},
		{"a path before it", "/base/v1/traces", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": " {}/base/\n"}},
		{"traces alone", "/exactly/here", map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "{}/exactly/here", "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:1"}},
		{"as it is", "/exactly/here/", map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "{}/exactly/here/"}},
	} {
		collector := standing(t, nil)
		collector.Start()
		for name, value := range c.settings {
			c.settings[name] = strings.ReplaceAll(value, "{}", collector.URL)
		}
		c.settings["OTEL_SERVICE_NAME"] = "tickets-east"
		said := send(t, 3, c.settings)
		got := collector.requests()
		if len(got) != 1 || got[0].path != c.path || got[0].header.Get("Content-Type") != "application/x-protobuf" ||
			got[0].header.Get("User-Agent") != "ticket-mcp/"+domain.Version {
			t.Fatalf("%s: %+v; the log says %s", c.name, got, said)
		}
		if strings.Count(said, "\n") != 1 || !strings.Contains(said, "tracing on") {
			t.Errorf("%s: the log says %s", c.name, said)
		}
		resource := got[0].spans.ResourceSpans[0]
		var about []string
		for _, one := range resource.Resource.Attributes {
			about = append(about, one.Key+"="+one.Value.GetStringValue())
		}
		slices.Sort(about)
		// This is all: the library can add the host, the user and the command line. The first is a
		// random id of this process.
		if !instance.MatchString(about[0]) {
			t.Errorf("%s: %q", c.name, about[0])
		}
		about = about[1:]
		want := []string{"service.name=tickets-east", "service.version=" + domain.Version,
			"telemetry.sdk.language=go", "telemetry.sdk.name=opentelemetry", "telemetry.sdk.version="}
		if len(about) != len(want) || !slices.Equal(about[:4], want[:4]) || !strings.HasPrefix(about[4], want[4]) {
			t.Errorf("%s: of itself the server says %q", c.name, about)
		}
		if scope := resource.ScopeSpans[0]; scope.Scope.Name != "ticketmcp" || len(scope.Spans) != 3 || scope.Spans[0].Name != "work" {
			t.Errorf("%s: %+v", c.name, scope)
		}
	}
}

func TestHeadersCompressionAndThoseForTracesAlone(t *testing.T) {
	collector := standing(t, nil)
	collector.Start()
	send(t, 1, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL, "OTEL_EXPORTER_OTLP_COMPRESSION": "GZip",
		"OTEL_EXPORTER_OTLP_HEADERS": " x%2Dapi-key = a%20key+%3D1 ,, X-Other=b=c, host=tenant-a.example.test,user-agent=mine,"})
	send(t, 1, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL, "OTEL_EXPORTER_OTLP_COMPRESSION": "gzip",
		"OTEL_EXPORTER_OTLP_TRACES_COMPRESSION": "none", "OTEL_EXPORTER_OTLP_HEADERS": "x-api-key=" + canary,
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS": "x-traces=1"})
	got := collector.requests()
	if len(got) != 2 || len(got[0].spans.ResourceSpans) != 1 || len(got[1].spans.ResourceSpans) != 1 {
		t.Fatalf("%+v", got)
	}
	first, second := got[0].header, got[1].header
	if first.Get("X-Api-Key") != "a key+=1" || first.Get("X-Other") != "b=c" || first.Get("Content-Encoding") != "gzip" ||
		got[0].host != "tenant-a.example.test" || first.Get("User-Agent") != "mine" {
		t.Errorf("%s: %v", got[0].host, first)
	}
	if second.Get("X-Traces") != "1" || second.Get("X-Api-Key") != "" || second.Get("Content-Encoding") != "" {
		t.Errorf("%v", second)
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	elsewhere := standing(t, nil)
	elsewhere.Start()
	for _, status := range []int{301, 302, 303, 307, 308} {
		collector := standing(t, func(_ int, w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/"+canary, status)
		})
		collector.Start()
		said := send(t, 2, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL, "OTEL_EXPORTER_OTLP_HEADERS": "x-api-key=" + canary})
		if !strings.Contains(said, `msg="spans were not sent" spans=2 reason="the collector answered HTTP `+strconv.Itoa(status)+`"`) ||
			strings.Contains(said, canary) || len(collector.requests()) != 1 {
			t.Errorf("%d: the log says %s", status, said)
		}
	}
	if got := elsewhere.requests(); len(got) > 0 {
		t.Errorf("it was followed: %+v", got)
	}
}

func TestNothingTheCollectorSaysIsLogged(t *testing.T) {
	// field is a field of a protobuf message: number 1 or 2, with a length or a number.
	refusedSome := func(count byte, message string) http.HandlerFunc {
		partial := append([]byte{0x08, count, 0x12, byte(len(message))}, message...)
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "Application/X-Protobuf ; v=1")
			_, _ = w.Write(append([]byte{0x0a, byte(len(partial))}, partial...))
		}
	}
	for name, c := range map[string]struct {
		answer http.HandlerFunc
		says   string // after "tracing on"
	}{
		"its own words": {func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, canary+r.Header.Get("X-Api-Key"), http.StatusBadRequest)
		}, `"spans were not sent" spans=3 reason="the collector answered HTTP 400"`},
		"some refused": {refusedSome(2, canary),
			`"spans were not sent" spans=2 reason="the collector did not take them"`},
		"more refused than sent": {refusedSome(99, canary),
			`"spans were not sent" spans=3 reason="the collector did not take them"`},
		"a remark": {refusedSome(0, canary), ""},
		"what is no answer": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/x-protobuf")
			_, _ = w.Write([]byte("\x0a\xff" + canary))
		}, ""},
		"a page to sign in on": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>" + canary)) },
			`"spans may not have been sent" spans=3 reason="the answer, HTTP 200, is not in a collector's form"`},
		"long headers": {func(w http.ResponseWriter, _ *http.Request) { w.Header().Set(canary, strings.Repeat(canary, 10_000)) },
			`"spans were not sent" spans=3 reason="the collector could not be reached (the connection failed)"`},
		"an answer without end": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			for r.Context().Err() == nil {
				_, _ = w.Write(bytes.Repeat([]byte(canary), 1000))
				time.Sleep(time.Millisecond) // 10 MB a second
			}
		}, `"spans were not sent" spans=3 reason="the collector answered HTTP 403"`},
		"a closed connection": {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
			`"spans were not sent" spans=3 reason="the collector could not be reached (it closed the connection)"`},
	} {
		collector := standing(t, func(_ int, w http.ResponseWriter, r *http.Request) { c.answer(w, r) })
		collector.Start()
		said := send(t, 3, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL + "/" + canary,
			"OTEL_EXPORTER_OTLP_HEADERS": "x-api-key=" + canary})
		_, said, _ = strings.Cut(said, "\n")
		if c.says == "" && said != "" || !strings.Contains(said, c.says) || strings.Count(said, "\n") > 1 || strings.Contains(said, canary) {
			t.Errorf("%s: the log says %.500s", name, said)
		}
	}
}

func TestStoppingDoesNotWaitForACollectorThatIsNotThere(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	began := time.Now()
	said := send(t, 1, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://" + address})
	if took := time.Since(began); took > 800*time.Millisecond { // the first wait is a second
		t.Errorf("it took %s", took)
	}
	// Windows says it in a sentence of its own.
	if !regexp.MustCompile(`could not be reached \([^)]*refused`).MatchString(said) || strings.Contains(said, address) {
		t.Errorf("the log says %s", said)
	}
}

func TestACollectorThatDoesNotAnswerCostsNoCallAndDoesNotKeepTheServer(t *testing.T) {
	release := make(chan struct{})
	collector := standing(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	})
	free := sync.OnceFunc(func() { close(release) })
	defer free()
	collector.Start()
	stop, _, said, err := setUpWithin(map[string]string{"TICKET_MCP_TRACING": "otlp",
		"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL}, 300*time.Millisecond, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	for range 5000 { // more than wait to be sent
		_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
		span.End()
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("making spans waited %s for the collector", took)
	}
	began = time.Now()
	stop()
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("stopping took %s", took)
	}
	// Between them, the two lines account for every span.
	dropped, left := count(t, said.String(), "spans were dropped"), count(t, said.String(), "the last spans were not sent")
	if dropped+left != 5000 || dropped < 5000-2048-512 || left < 2048 {
		t.Errorf("%d dropped and %d left: the log says %s", dropped, left, said)
	}
	lines := strings.Count(said.String(), "\n")
	stop() // again, which is nothing
	before := len(collector.requests())
	free() // what was under way goes on and fails, with nobody to tell
	for until := time.Now().Add(5 * time.Second); len(collector.requests()) < before+2 && time.Now().Before(until); {
		time.Sleep(5 * time.Millisecond)
	}
	if strings.Count(said.String(), "\n") != lines {
		t.Errorf("the log goes on after the end: %s", said)
	}
}

// count is the number of spans in the line of the log that says so.
func count(t *testing.T, log, says string) int {
	t.Helper()
	_, after, _ := strings.Cut(log, says)
	_, after, _ = strings.Cut(after, "spans=")
	number, err := strconv.Atoi(strings.Fields(after + " none")[0])
	if err != nil {
		t.Errorf("the log does not say how many: %q in %s", says, log)
	}
	return number
}

func TestSpansDroppedWhileTheServerRunsAreCountedInTheLog(t *testing.T) {
	collector := standing(t, func(int, http.ResponseWriter, *http.Request) { time.Sleep(50 * time.Millisecond) })
	collector.Start()
	stop, _, log, err := setUp(map[string]string{"TICKET_MCP_TRACING": "otlp", "OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL,
		"OTEL_BSP_MAX_QUEUE_SIZE": "20", "OTEL_BSP_MAX_EXPORT_BATCH_SIZE": "7"})
	if err != nil {
		t.Fatal(err)
	}
	for range 400 {
		_, span := telemetry.Start(context.Background(), "work", telemetry.Internal)
		span.End()
	}
	for until := time.Now().Add(5 * time.Second); !strings.Contains(log.String(), "dropped") && time.Now().Before(until); {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(log.String(), "dropped") {
		t.Errorf("before it stops the log says %s", log)
	}
	stop()
	said, dropped := log.String(), 0
	for _, line := range strings.Split(said, "\n") {
		if strings.Contains(line, "spans were dropped") {
			dropped += count(t, line, "spans were dropped")
		}
	}
	sent := 0
	for _, one := range collector.requests() {
		got := len(one.spans.ResourceSpans[0].ScopeSpans[0].Spans)
		if sent += got; got > 7 {
			t.Errorf("%d in one request", got)
		}
	}
	if sent < 20 || dropped+sent != 400 {
		t.Errorf("%d sent: the log says %s", sent, said)
	}
}

func TestWhatACallerSaysOfItsTraceDoesNotDecideWhetherItIsRecorded(t *testing.T) {
	unsampled, sampled := strings.TrimSuffix(traceparent, "01")+"00", traceparent
	for _, c := range []struct {
		sampler, argument, parent string
		recorded                  bool
	}{
		{"", "", unsampled, true}, {"", "", sampled, true}, {"", "", "", true},
		{"always_on", "", unsampled, true}, {"always_off", "", sampled, false},
		{" TraceIDRatio ", "0", sampled, false}, {"traceidratio", " 1 ", unsampled, true}, {"traceidratio", "", unsampled, true},
		// Chosen by the operator, these ask the caller.
		{"parentbased_always_on", "", unsampled, false}, {"parentbased_always_off", "", sampled, true},
		{"parentbased_traceidratio", "0", sampled, true}, {"parentbased_traceidratio", "0", "", false},
	} {
		stop, console, _, err := setUp(map[string]string{"TICKET_MCP_TRACING": "console",
			"OTEL_TRACES_SAMPLER": c.sampler, "OTEL_TRACES_SAMPLER_ARG": c.argument})
		if err != nil {
			t.Fatal(err)
		}
		_, span := telemetry.Start(telemetry.From(context.Background(), c.parent), "work", telemetry.Server)
		span.End()
		stop()
		if got := strings.Contains(console.String(), `"work"`); got != c.recorded {
			t.Errorf("%+v", c)
		}
	}
}

// pair writes a certificate for this machine and its key, each in a file of its own.
func pair(t *testing.T, folder, name string) (certificate, key string, loaded tls.Certificate) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	signed, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	inside, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key = filepath.Join(folder, name+".pem"), filepath.Join(folder, name+".key")
	for file, block := range map[string]*pem.Block{certificate: {Type: "CERTIFICATE", Bytes: signed}, key: {Type: "PRIVATE KEY", Bytes: inside}} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if loaded, err = tls.LoadX509KeyPair(certificate, key); err != nil {
		t.Fatal(err)
	}
	return certificate, key, loaded
}

func TestACollectorOverTLSIsTheOneTheSettingsTrust(t *testing.T) {
	folder := t.TempDir()
	authority, _, server := pair(t, folder, canary)
	client, clientKey, own := pair(t, folder, "client")
	other, _, _ := pair(t, folder, "other")
	bundle := filepath.Join(folder, "bundle")
	var both []byte
	for _, file := range []string{other, authority} {
		one, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		both = append(append(both, "# a remark\n"...), one...)
	}
	if err := os.WriteFile(bundle, both, 0o600); err != nil {
		t.Fatal(err)
	}
	known := x509.NewCertPool()
	known.AddCert(own.Leaf)
	collector := standing(t, nil)
	collector.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: known}
	collector.StartTLS()
	for name, c := range map[string]struct {
		settings map[string]string
		says     string // or "", when the spans arrive
	}{
		"both": {map[string]string{"OTEL_EXPORTER_OTLP_CERTIFICATE": authority,
			"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": client, "OTEL_EXPORTER_OTLP_CLIENT_KEY": clientKey}, ""},
		"one of two": {map[string]string{"OTEL_EXPORTER_OTLP_CERTIFICATE": bundle,
			"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": client, "OTEL_EXPORTER_OTLP_CLIENT_KEY": clientKey}, ""},
		"those for traces": {map[string]string{"OTEL_EXPORTER_OTLP_CERTIFICATE": other, "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE": authority,
			"OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE": client, "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY": clientKey}, ""},
		"the system's": {map[string]string{}, "could not be reached"},
		"another's":    {map[string]string{"OTEL_EXPORTER_OTLP_CERTIFICATE": other}, "could not be reached (UnknownAuthorityError)"},
		"no client":    {map[string]string{"OTEL_EXPORTER_OTLP_CERTIFICATE": authority}, "could not be reached"},
	} {
		before := len(collector.requests())
		c.settings["OTEL_EXPORTER_OTLP_ENDPOINT"] = collector.URL
		said := send(t, 1, c.settings)
		if arrived := len(collector.requests()) > before; arrived != (c.says == "") || !strings.Contains(said, c.says) || strings.Contains(said, canary) {
			t.Errorf("%s: the log says %s", name, said)
		}
	}
	plain := standing(t, nil)
	plain.Start()
	if said := send(t, 1, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": strings.Replace(plain.URL, "http", "https", 1)}); !strings.Contains(said, "it does not speak TLS") {
		t.Errorf("the log says %s", said)
	}
}

func TestWhatTracingCannotBeSetUpWithIsRefused(t *testing.T) {
	folder := t.TempDir()
	certificate, key, _ := pair(t, folder, "one")
	_, otherKey, _ := pair(t, folder, "two")
	good, err := os.ReadFile(certificate)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, parts ...[]byte) string {
		file := filepath.Join(folder, name)
		if err := os.WriteFile(file, slices.Concat(parts...), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(canary)})
	cutShort, damaged := write("cut", good, good[:len(good)/2]), write("damaged", good, bad)
	damagedFirst, nothing := write("first", good[:len(good)/2], []byte("\n"), good), write("nothing")
	const (
		addresses = " must be an http or https address, with no user name and no query; credentials go in OTEL_EXPORTER_OTLP_HEADERS"
		headers   = " must be name=value, with commas between more than one and values percent-encoded"
		pems      = " must name a file of certificates in PEM that this server can read"
		pairs     = "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE and OTEL_EXPORTER_OTLP_CLIENT_KEY must name a certificate and its key, in PEM, that this server can read"
		numbers   = " must be a whole number from 1 to "
		limits    = " must be a whole number that is not negative"
		samplers  = "OTEL_TRACES_SAMPLER must be one of: always_on, always_off, traceidratio, " +
			"parentbased_always_on, parentbased_always_off, parentbased_traceidratio"
	)
	type s = map[string]string
	for _, c := range []struct {
		settings s
		says     string
	}{
		{s{"TICKET_MCP_TRACING": "jaeger"}, "TICKET_MCP_TRACING must be one of: off, otlp, console"},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": canary + ":4318"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "grpc://" + canary}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://:4318"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://" + canary + "@collector"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector?key=" + canary}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector?"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector#"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:99999"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:0"}, "OTEL_EXPORTER_OTLP_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://collector/#" + canary}, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://\x7f"}, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT" + addresses},
		{s{"OTEL_EXPORTER_OTLP_HEADERS": "Authorization Bearer " + canary}, "OTEL_EXPORTER_OTLP_HEADERS" + headers},
		{s{"OTEL_EXPORTER_OTLP_HEADERS": "a=1,=" + canary}, "OTEL_EXPORTER_OTLP_HEADERS" + headers},
		{s{"OTEL_EXPORTER_OTLP_HEADERS": "a b=" + canary}, "OTEL_EXPORTER_OTLP_HEADERS" + headers},
		{s{"OTEL_EXPORTER_OTLP_HEADERS": "é=" + canary}, "OTEL_EXPORTER_OTLP_HEADERS" + headers},
		{s{"OTEL_EXPORTER_OTLP_HEADERS": "a=%zz" + canary}, "OTEL_EXPORTER_OTLP_HEADERS" + headers},
		{s{"OTEL_EXPORTER_OTLP_HEADERS": "%zz=" + canary}, "OTEL_EXPORTER_OTLP_HEADERS" + headers},
		{s{"OTEL_EXPORTER_OTLP_HEADERS": "a%20b=" + canary}, "OTEL_EXPORTER_OTLP_HEADERS" + headers},
		{s{"OTEL_EXPORTER_OTLP_HEADERS": "content-type=" + canary}, "OTEL_EXPORTER_OTLP_HEADERS must not set " +
			"Content-Encoding, Content-Length, Content-Type, Trailer, Transfer-Encoding"},
		{s{"OTEL_EXPORTER_OTLP_TRACES_HEADERS": "a=x%0d%0ab:" + canary}, "OTEL_EXPORTER_OTLP_TRACES_HEADERS" + headers},
		{s{"OTEL_EXPORTER_OTLP_CERTIFICATE": "/nowhere/" + canary}, "OTEL_EXPORTER_OTLP_CERTIFICATE" + pems},
		{s{"OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE": key}, "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE" + pems},
		{s{"OTEL_EXPORTER_OTLP_CERTIFICATE": cutShort}, "OTEL_EXPORTER_OTLP_CERTIFICATE" + pems},
		{s{"OTEL_EXPORTER_OTLP_CERTIFICATE": damaged}, "OTEL_EXPORTER_OTLP_CERTIFICATE" + pems},
		{s{"OTEL_EXPORTER_OTLP_CERTIFICATE": damagedFirst}, "OTEL_EXPORTER_OTLP_CERTIFICATE" + pems},
		{s{"OTEL_EXPORTER_OTLP_CERTIFICATE": nothing}, "OTEL_EXPORTER_OTLP_CERTIFICATE" + pems},
		{s{"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": certificate}, pairs},
		{s{"OTEL_EXPORTER_OTLP_CLIENT_KEY": key}, pairs},
		{s{"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": certificate, "OTEL_EXPORTER_OTLP_CLIENT_KEY": otherKey}, pairs},
		{s{"OTEL_EXPORTER_OTLP_COMPRESSION": "deflate"}, "OTEL_EXPORTER_OTLP_COMPRESSION must be gzip or none"},
		{s{"OTEL_EXPORTER_OTLP_TIMEOUT": "0"}, "OTEL_EXPORTER_OTLP_TIMEOUT" + numbers + "3600000"},
		{s{"OTEL_EXPORTER_OTLP_TRACES_TIMEOUT": "10s"}, "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT" + numbers + "3600000"},
		{s{"OTEL_BSP_SCHEDULE_DELAY": "0"}, "OTEL_BSP_SCHEDULE_DELAY" + numbers + "3600000"},
		{s{"OTEL_BSP_EXPORT_TIMEOUT": "-1"}, "OTEL_BSP_EXPORT_TIMEOUT" + numbers + "3600000"},
		{s{"OTEL_BSP_MAX_QUEUE_SIZE": "9223372036854775807"}, "OTEL_BSP_MAX_QUEUE_SIZE" + numbers + "1000000"},
		{s{"TICKET_MCP_TRACING": "console", "OTEL_BSP_MAX_QUEUE_SIZE": canary}, "OTEL_BSP_MAX_QUEUE_SIZE" + numbers + "1000000"},
		{s{"OTEL_BSP_MAX_EXPORT_BATCH_SIZE": "2049"}, "OTEL_BSP_MAX_EXPORT_BATCH_SIZE must not be more than OTEL_BSP_MAX_QUEUE_SIZE"},
		{s{"OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT": canary}, "OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT" + limits},
		{s{"TICKET_MCP_TRACING": "console", "OTEL_LINK_ATTRIBUTE_COUNT_LIMIT": "-1"}, "OTEL_LINK_ATTRIBUTE_COUNT_LIMIT" + limits},
		{s{"OTEL_TRACES_SAMPLER": canary}, samplers},
		{s{"OTEL_TRACES_SAMPLER": "parentbased_"}, samplers},
		{s{"OTEL_TRACES_SAMPLER": "traceidratio", "OTEL_TRACES_SAMPLER_ARG": "NaN"}, "OTEL_TRACES_SAMPLER_ARG must be a number from 0 to 1"},
		{s{"OTEL_TRACES_SAMPLER": "parentbased_traceidratio", "OTEL_TRACES_SAMPLER_ARG": "1.1"}, "OTEL_TRACES_SAMPLER_ARG must be a number from 0 to 1"},
	} {
		if c.settings["TICKET_MCP_TRACING"] == "" {
			c.settings["TICKET_MCP_TRACING"] = "otlp"
		}
		_, _, _, err := setUp(c.settings)
		var refused telemetry.ConfigError
		if !errors.As(err, &refused) || err.Error() != c.says {
			t.Errorf("%v: %v", c.settings, err)
		}
	}
}

func TestTheLogSaysWhatBecameOfASettingThatIsNotFollowed(t *testing.T) {
	collector := standing(t, nil)
	collector.Start()
	if said := send(t, 1, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": collector.URL, "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"}); !strings.Contains(said, "spans are sent as http/protobuf, whatever OTEL_EXPORTER_OTLP_PROTOCOL says") {
		t.Errorf("the log says %s", said)
	}
	stop, _, said, err := setUp(map[string]string{"TICKET_MCP_TRACING": "otlp", "OTEL_SDK_DISABLED": "TRUE"})
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if !strings.Contains(said.String(), "tracing stays off: OTEL_SDK_DISABLED is true") {
		t.Errorf("the log says %s", said)
	}
}

func TestCredentialsSentInClearToAnotherMachineAreWarnedOf(t *testing.T) {
	for _, c := range []struct {
		address, headers string
		warned           bool
	}{
		{"http://collector.example.test:4318", "x-api-key=" + canary, true}, {"http://collector.example.test:4318", "", false},
		{"https://collector.example.test", "x-api-key=" + canary, false}, {"http://LocalHost:4318", "x-api-key=" + canary, false},
		{"http://127.0.0.1:4318", "x-api-key=" + canary, false}, {"", "x-api-key=" + canary, false},
	} {
		// With no span nothing is sent.
		said := send(t, 0, map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": c.address, "OTEL_EXPORTER_OTLP_HEADERS": c.headers})
		if strings.Contains(said, "where others can read it") != c.warned || strings.Contains(said, canary) {
			t.Errorf("%+v: the log says %s", c, said)
		}
	}
}
