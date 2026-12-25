package cli

import (
	"context"
	"io"
	"net"
	"net/http"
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
