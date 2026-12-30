package httpcall

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestOnlyALoopbackAddressAndTheNameLocalhostAreThisMachine(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LocalHost": true, "127.0.0.1": true, "127.9.9.9": true, "::1": true, "::ffff:127.0.0.1": true,
		"": false, "localhost.": false, "localhost.example.test": false, "127.0.0.1.example.test": false,
		"0.0.0.0": false, "::": false, "10.0.0.1": false, "192.168.0.1": false, "169.254.169.254": false,
		"::ffff:10.0.0.1": false, "2130706433": false, "0x7f000001": false, "127.1": false, "0177.0.0.1": false,
	} {
		if got := ThisMachine(host); got != want {
			t.Errorf("%q: %v", host, got)
		}
	}
}

// A name says nothing of where it leads: what is connected to is what counts.
func TestTheNameLocalhostConnectsToThisMachineOrNotAtAll(t *testing.T) {
	for _, address := range []string{"localhost:80", "LOCALHOST:80", "127.0.0.1:80", "[::1]:80"} {
		control := dialer(address).Control
		if control == nil {
			t.Fatalf("%s: connects to whatever it resolves to", address)
		}
		for to, allowed := range map[string]bool{
			"127.0.0.1:80": true, "[::1]:80": true, "192.0.2.1:80": false, "[2001:db8::1]:80": false, "0.0.0.0:80": false, "": false,
		} {
			if err := control("tcp", to, nil); (err == nil) != allowed {
				t.Errorf("%s at %q: %v", address, to, err)
			}
		}
	}
	if dialer("login.example.test:443").Control != nil {
		t.Error("another machine cannot be connected to")
	}
	here := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer here.Close()
	response, err := NewClient(nil).Get(strings.Replace(here.URL, "127.0.0.1", "LOCALHOST", 1))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
}

// What goes to this machine goes over plain http, so a proxy would read it. net/http knows
// localhost by its small letters only. It reads the environment once, hence a process of
// its own.
func TestNothingForThisMachineGoesThroughAProxy(t *testing.T) {
	const asked = "HTTPCALL_TEST_PROXY"
	if os.Getenv(asked) == "" {
		again := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		again.Env = append(os.Environ(), asked+"=1", "HTTP_PROXY=http://proxy.example.test:3128", "NO_PROXY=", "no_proxy=")
		if said, err := again.CombinedOutput(); err != nil || !strings.Contains(string(said), "--- PASS: "+t.Name()) {
			t.Fatalf("%v\n%s", err, said)
		}
		return
	}
	through := NewClient(nil).Transport.(*http.Transport).Proxy
	for address, proxied := range map[string]bool{
		"http://localhost:9/token": false, "http://LOCALHOST:9/token": false, "http://127.0.0.1:9/token": false,
		"http://[::1]:9/token": false, "http://elsewhere.example.test/token": true,
	} {
		by, err := through(httptest.NewRequest(http.MethodPost, address, nil))
		if err != nil || (by != nil) != proxied {
			t.Errorf("%s goes through %v (%v)", address, by, err)
		}
	}
}
