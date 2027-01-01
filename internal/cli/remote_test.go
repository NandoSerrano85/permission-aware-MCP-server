package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// serving runs serveUntil with a handler, and returns where it listens, how to tell it to
// stop, and what it returned once it has.
func serving(t *testing.T, handler http.HandlerFunc, within time.Duration) (url string, stop func(), ended chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopping, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	ended = make(chan error, 1)
	go func() {
		ended <- serveUntil(stopping, &http.Server{Handler: handler}, listener, within, func() {})
	}()
	return "http://" + listener.Addr().String(), stop, ended
}

func TestARequestUnderWayIsAnsweredBeforeTheServerStops(t *testing.T) {
	begun := make(chan struct{})
	url, stop, ended := serving(t, func(w http.ResponseWriter, _ *http.Request) {
		close(begun)
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(w, "answered")
	}, 5*time.Second)
	answer := make(chan string, 1)
	go func() {
		response, err := http.Get(url)
		if err != nil {
			answer <- err.Error()
			return
		}
		defer func() { _ = response.Body.Close() }()
		body, _ := io.ReadAll(response.Body)
		answer <- string(body)
	}()
	<-begun
	stop()
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if got := <-answer; got != "answered" {
		t.Fatal(got)
	}
	if _, err := http.Get(url); err == nil {
		t.Fatal("it still listens")
	}
}

func TestARequestThatNeverEndsDoesNotKeepTheServerFromStopping(t *testing.T) {
	begun, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	url, stop, ended := serving(t, func(http.ResponseWriter, *http.Request) {
		close(begun)
		<-release
	}, 200*time.Millisecond)
	cut := make(chan error, 1)
	go func() {
		response, err := http.Get(url)
		if err == nil {
			_ = response.Body.Close()
		}
		cut <- err
	}()
	<-begun
	asked := time.Now()
	stop()
	select {
	case err := <-ended:
		if err == nil || !strings.Contains(err.Error(), "stopped with requests still under way") {
			t.Fatalf("%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("it did not stop")
	}
	if took := time.Since(asked); took < 200*time.Millisecond {
		t.Fatalf("it gave the request %v, not the time it is allowed", took)
	}
	select {
	case err := <-cut:
		if err == nil {
			t.Fatal("the request was answered")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request's connection was left open")
	}
}

func TestAServerThatCannotServeSaysSo(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = listener.Close()
	err = serveUntil(context.Background(), &http.Server{}, listener, time.Second, func() { t.Error("released") })
	if err == nil {
		t.Fatal("no error")
	}
}

// The approval page is on when a client is named for it, and its settings are two.
func TestThePagesSettingsAreTheOnesRead(t *testing.T) {
	env := map[string]string{
		"TICKET_MCP_PUBLIC_URL": "https://mcp.example.test/mcp", "TICKET_MCP_ISSUER": "https://idp.example.test",
		"TICKET_MCP_JWKS_URL": "https://idp.example.test/keys", "TICKET_MCP_ALLOWED_ORIGINS": "https://app.example.test",
	}
	app := &App{Getenv: func(name string) string { return env[name] }}
	config, err := app.remoteConfig("")
	if err != nil || config.ApprovalClientID != "" || config.ApprovalConnectOrigins != nil {
		t.Fatalf("with neither set: %+v, %v", config, err)
	}
	env["TICKET_MCP_APPROVAL_CLIENT_ID"] = "approval-page"
	env["TICKET_MCP_APPROVAL_CONNECT_ORIGINS"] = " https://tokens.example.test ,https://a.example.test,, "
	config, err = app.remoteConfig("")
	if err != nil || config.ApprovalClientID != "approval-page" || !slices.Equal(config.ApprovalConnectOrigins,
		[]string{"https://tokens.example.test", "https://a.example.test"}) {
		t.Fatalf("with both set: %+v, %v", config, err)
	}
	if !slices.Equal(config.AllowedOrigins, []string{"https://app.example.test"}) {
		t.Fatalf("%q", config.AllowedOrigins)
	}
	// And what is unsafe in them ends the command as any other setting does.
	env["TICKET_MCP_APPROVAL_CONNECT_ORIGINS"] = "http://tokens.example.test"
	_, err = app.remoteConfig("")
	var refused cliError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "approval page origin 'http://tokens.example.test' must be https") {
		t.Fatalf("%v", err)
	}
}

// Somebody who names every IPv4 address may have firewall rules for those alone.
func TestItListensOnTheKindOfAddressThatWasNamed(t *testing.T) {
	for _, c := range []struct{ named, here, other string }{
		{"0.0.0.0:0", "127.0.0.1", "::1"}, {"127.0.0.1:0", "127.0.0.1", "::1"},
		{"[::]:0", "::1", "127.0.0.1"}, {"[::1]:0", "::1", "127.0.0.1"},
	} {
		listener, err := listen(c.named)
		if err != nil && strings.HasPrefix(c.named, "[") {
			t.Logf("no IPv6 here: %v", err)
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		for host, answers := range map[string]bool{c.here: true, c.other: false} {
			connection, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 5*time.Second)
			if err == nil {
				_ = connection.Close()
			}
			if (err == nil) != answers {
				t.Errorf("%s: %s answers: %v (%v)", c.named, host, err == nil, err)
			}
		}
		_ = listener.Close()
	}
}
