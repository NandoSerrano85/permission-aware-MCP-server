package cli

// Failures made by Go's own HTTP stack, not by a stand-in: a refused connection, a name
// that does not resolve, certificates that do not verify, an answer that never comes, a
// connection that drops, and redirects. net/http puts the request's address in the error
// it returns for each (a *url.Error), and the layers under it add the host, the resolver,
// the peer's address and the certificate. None of it may reach an answer or a log.
//
// Everything here stays on this machine: every connection is made to a listener on the
// loopback address, and names are looked up at a loopback port where nothing listens.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/jira"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/zendesk"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const elsewhere = "evil.example.test"

// wire is a certificate authority made for one test, and a certificate from it.
type wire struct {
	t       *testing.T
	trusted *x509.CertPool
	named   tls.Certificate // for the sites, and for elsewhere
	other   tls.Certificate // from the same authority, for another name
}

func newWire(t *testing.T) *wire {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a test authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	signed, err := x509.CreateCertificate(rand.Reader, authority, authority, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(signed)
	if err != nil {
		t.Fatal(err)
	}
	leaf := func(serial int64, names ...string) tls.Certificate {
		own, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		made, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, root, &own.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{made}, PrivateKey: own}
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &wire{
		t: t, trusted: pool,
		named: leaf(2, "example.atlassian.net", "example.zendesk.com", elsewhere),
		other: leaf(3, "other.example.test"),
	}
}

// listen starts a TLS server on the loopback address with a certificate.
func (w *wire) listen(with tls.Certificate, handler http.HandlerFunc) string {
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{with}, MinVersion: tls.VersionTLS12}
	server.Config.ErrorLog = log.New(io.Discard, "", 0) // it would log each handshake a test makes fail
	server.StartTLS()
	w.t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

// closedPort is a loopback port where nothing listens.
func (w *wire) closedPort() string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		w.t.Fatal(err)
	}
	at := listener.Addr().String()
	_ = listener.Close()
	return at
}

// transport is Go's HTTP transport, with every connection made to a loopback listener:
// routes says which, by the host a request names. A host it does not name is not dialled.
func (w *wire) transport(routes map[string]string, change func(*http.Transport)) *http.Transport {
	made := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(address)
			to, known := routes[host]
			if !known {
				w.t.Errorf("a connection to %s", address)
				return nil, errors.New("no such route")
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", to)
		},
		TLSClientConfig:     &tls.Config{RootCAs: w.trusted, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 2 * time.Second,
	}
	if change != nil {
		change(made)
	}
	w.t.Cleanup(made.CloseIdleConnections)
	return made
}

// What an error may not hold, whatever failed: where the request went, as whom, and what
// the layers under it say of themselves.
var mayNotShow = []string{
	"example.", "atlassian", "zendesk.com", elsewhere, "127.0.0.1", "localhost", "https:", "http:", "://",
	"bot@", "not-a-real", "client-0001", "tok-1", "Bearer", "Basic", "oauth", "/rest/", "/api/", "jql",
	"lookup", "dial", "tcp", "udp", "x509", "certificate", "tls:", "authority", "EOF", "refused", "reset",
	"timeout awaiting", "deadline", "Get ", "Post ", "Put ",
}

func hidesItsCause(t *testing.T, during string, err error, says *regexp.Regexp) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error", during)
		return
	}
	var backend ports.BackendError
	var known cliError
	if !errors.As(err, &backend) && !errors.As(err, &known) {
		t.Errorf("%s: %T", during, err)
	}
	if errors.Unwrap(err) != nil {
		t.Errorf("%s: it holds %T", during, errors.Unwrap(err))
	}
	if !says.MatchString(err.Error()) {
		t.Errorf("%s: %q", during, err)
	}
	for _, shown := range []string{err.Error(), fmt.Sprintf("%v|%+v|%#v|%s|%q", err, err, err, err, err)} {
		for _, hidden := range mayNotShow {
			if strings.Contains(shown, hidden) {
				t.Errorf("%s: %q is shown: %s", during, hidden, shown)
			}
		}
	}
}

func TestNoFailureOfTheRealHTTPStackNamesTheSiteOrTheAccount(t *testing.T) {
	w := newWire(t)
	var reached atomic.Int32
	away := w.listen(w.named, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	silent := w.listen(w.named, func(_ http.ResponseWriter, r *http.Request) {
		select { // an answer that never comes
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	})
	dropped := w.listen(w.named, func(writer http.ResponseWriter, _ *http.Request) {
		conn, _, err := writer.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	})
	cut := w.listen(w.named, func(writer http.ResponseWriter, _ *http.Request) {
		conn, buffer, err := writer.(http.Hijacker).Hijack()
		if err == nil { // the head of an answer, and less of its body than it promises
			_, _ = buffer.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"issues\":")
			_ = buffer.Flush()
			_ = conn.Close()
		}
	})
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(plain.Close)
	otherName := w.listen(w.other, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	closed := w.closedPort()

	to := func(at string) map[string]string {
		return map[string]string{"example.atlassian.net": at, "example.zendesk.com": at, elsewhere: away}
	}
	unreachable := func(kinds string) *regexp.Regexp {
		return regexp.MustCompile(`^(could not check the scope file against (Jira|Zendesk): )?ticketing system unreachable \((` + kinds + `)\)$`)
	}
	failures := []struct {
		name      string
		transport func() *http.Transport
		says      *regexp.Regexp
	}{
		{"a refused connection", func() *http.Transport { return w.transport(to(closed), nil) }, unreachable("ConnectError")},
		{"a name that does not resolve", func() *http.Transport {
			// The name is looked up for real, at a loopback port where no resolver listens.
			resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "udp", closed)
			}}
			return &http.Transport{
				DialContext:     (&net.Dialer{Timeout: 2 * time.Second, Resolver: resolver}).DialContext,
				TLSClientConfig: &tls.Config{RootCAs: w.trusted, MinVersion: tls.VersionTLS12},
			}
		}, unreachable("ConnectError|ConnectTimeout")},
		{"a certificate from an authority that is not trusted", func() *http.Transport {
			return w.transport(to(away), func(made *http.Transport) { made.TLSClientConfig.RootCAs = x509.NewCertPool() })
		}, unreachable("ConnectError")},
		{"a certificate for another name", func() *http.Transport { return w.transport(to(otherName), nil) }, unreachable("ConnectError")},
		{"a listener that does not speak TLS", func() *http.Transport {
			return w.transport(to(plain.Listener.Addr().String()), nil)
		}, unreachable("ConnectError")},
		{"an answer that never comes", func() *http.Transport {
			return w.transport(to(silent), func(made *http.Transport) { made.ResponseHeaderTimeout = 100 * time.Millisecond })
		}, unreachable("ReadTimeout")},
		{"a connection dropped before the answer", func() *http.Transport { return w.transport(to(dropped), nil) },
			unreachable("RemoteProtocolError")},
		{"a connection dropped in the middle of the answer", func() *http.Transport { return w.transport(to(cut), nil) },
			unreachable("RemoteProtocolError")},
	}
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, location := range []string{"https://" + elsewhere + "/taken", "/elsewhere/on/the/site"} {
			redirecting := w.listen(w.named, func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Location", location)
				writer.WriteHeader(status)
			})
			failures = append(failures, struct {
				name      string
				transport func() *http.Transport
				says      *regexp.Regexp
			}{
				fmt.Sprintf("a %d redirect to %s", status, strings.SplitN(location, "/", 4)[len(strings.SplitN(location, "/", 4))-2]),
				func() *http.Transport { return w.transport(to(redirecting), nil) },
				regexp.MustCompile(fmt.Sprintf(`^(could not check the scope file against (Jira|Zendesk): )?ticketing system `+
					`(returned HTTP %d|gave no token for the OAuth client \(HTTP %d\))$`, status, status)),
			})
		}
	}

	policyFor := func(group string) *domain.ScopePolicy {
		policy, err := domain.ParsePolicy([]byte(fmt.Sprintf(
			"[users.alice]\ntools = [\"search_tickets\"]\nassignment_groups = [%q]\nmay_add_work_notes = true\n", group)))
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	jiraEnv := map[string]string{"JIRA_SITE_URL": jiraSite, "JIRA_EMAIL": "bot@example.com", "JIRA_API_TOKEN": apiToken}
	accounts := []struct {
		name   string
		kind   string
		env    map[string]string
		group  string
		number string
		build  func(transport http.RoundTripper) (ports.TicketBackend, error)
	}{
		{"jira", "jira", jiraEnv, "ITS", "ITS-1", func(transport http.RoundTripper) (ports.TicketBackend, error) {
			return jira.New(jiraSite, "bot@example.com", apiToken, jira.Options{Transport: transport})
		}},
		{"zendesk, with a token", "zendesk", map[string]string{"ZENDESK_URL": zendeskSite, "ZENDESK_OAUTH_TOKEN": "tok-1"}, "Support", "1234",
			func(transport http.RoundTripper) (ports.TicketBackend, error) {
				return zendesk.New(zendeskSite, "tok-1", zendesk.Options{Transport: transport})
			}},
		// Here every call asks the token endpoint first, so that is where each failure is.
		{"zendesk, with a client", "zendesk",
			map[string]string{"ZENDESK_URL": zendeskSite, "ZENDESK_CLIENT_ID": "client-0001", "ZENDESK_CLIENT_SECRET": secret}, "Support", "1234",
			func(transport http.RoundTripper) (ports.TicketBackend, error) {
				return zendesk.New(zendeskSite, "", zendesk.Options{ClientID: "client-0001", ClientSecret: secret, Transport: transport})
			}},
	}
	for _, failure := range failures {
		for _, account := range accounts {
			t.Run(failure.name+"/"+account.name, func(t *testing.T) {
				// At startup, where the words go to the terminal.
				app := &App{Getenv: func(name string) string { return account.env[name] }, Transport: failure.transport(),
					Wait: func(time.Duration) bool { return false }}
				_, err := checkedAccount(app, account.kind, policyFor(account.group))
				hidesItsCause(t, "at startup", err, failure.says)

				// And in each call made for a user, where they go to an answer and the audit log.
				backend, err := account.build(failure.transport())
				if err != nil {
					t.Fatal(err)
				}
				note := "n"
				ticket := domain.Ticket{Number: account.number, SysID: "101", Version: "v0"}
				if account.kind == "zendesk" {
					ticket.SysID = account.number
				}
				_, err = backend.SearchTickets(context.Background(), "printer", 5, []string{account.group}, 0)
				hidesItsCause(t, "a search", err, failure.says)
				_, err = backend.GetTicket(context.Background(), account.number)
				hidesItsCause(t, "a read", err, failure.says)
				_, err = backend.SearchKnowledge(context.Background(), "printer", 3)
				hidesItsCause(t, "a search of articles", err, failure.says)
				_, err = backend.UpdateTicket(context.Background(), ticket, domain.Change{WorkNote: &note})
				hidesItsCause(t, "a write", err, failure.says)
				_, err = backend.ReadBack(context.Background(), ticket, "marker")
				hidesItsCause(t, "a read back", err, failure.says)
			})
		}
	}
	if reached.Load() != 0 {
		t.Fatalf("%d requests reached a host a redirect named, or one whose certificate did not fit", reached.Load())
	}
}
