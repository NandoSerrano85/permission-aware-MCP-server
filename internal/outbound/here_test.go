package outbound

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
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
		control := Dialer(address, time.Second).Control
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
	if Dialer("login.example.test:443", time.Second).Control != nil {
		t.Error("another machine cannot be connected to")
	}
}

// What goes to this machine goes over plain http, so a proxy would read it. net/http knows
// localhost by its small letters only. It reads the environment once, hence a process of
// its own.
func TestNothingForThisMachineGoesThroughAProxy(t *testing.T) {
	const asked = "OUTBOUND_TEST_PROXY"
	if os.Getenv(asked) == "" {
		again := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		again.Env = append(os.Environ(), asked+"=1", "HTTP_PROXY=http://proxy.example.test:3128", "NO_PROXY=", "no_proxy=")
		if said, err := again.CombinedOutput(); err != nil || !strings.Contains(string(said), "--- PASS: "+t.Name()) {
			t.Fatalf("%v\n%s", err, said)
		}
		return
	}
	for address, proxied := range map[string]bool{
		"http://localhost:9/token": false, "http://LOCALHOST:9/token": false, "http://127.0.0.1:9/token": false,
		"http://[::1]:9/token": false, "http://elsewhere.example.test/token": true,
	} {
		by, err := Proxy(httptest.NewRequest(http.MethodPost, address, nil))
		if err != nil || (by != nil) != proxied {
			t.Errorf("%s goes through %v (%v)", address, by, err)
		}
	}
}

// A server whose traffic must go through a proxy must not go past it because the proxy is
// named in the variable for every scheme.
func TestTheProxyOfTheEnvironmentIsUsed(t *testing.T) {
	const asked = "OUTBOUND_TEST_ENVIRONMENT"
	for name, c := range map[string]struct {
		set         []string
		http, https string // the proxy's host, or nothing
	}{
		"none":                 {nil, "", ""},
		"one for each":         {[]string{"HTTP_PROXY=http://a.test:1", "HTTPS_PROXY=http://b.test:2"}, "a.test:1", "b.test:2"},
		"one for all":          {[]string{"ALL_PROXY=http://c.test:3"}, "c.test:3", "c.test:3"},
		"in small letters":     {[]string{"all_proxy=http://c.test:3"}, "c.test:3", "c.test:3"},
		"small letters first":  {[]string{"all_proxy=http://c.test:3", "ALL_PROXY=http://d.test:4"}, "c.test:3", "c.test:3"},
		"its own before all":   {[]string{"https_proxy=http://b.test:2", "ALL_PROXY=http://c.test:3"}, "c.test:3", "b.test:2"},
		"SOCKS":                {[]string{"ALL_PROXY=socks5h://c.test:3"}, "c.test:3", "c.test:3"},
		"but not for this one": {[]string{"ALL_PROXY=http://c.test:3", "NO_PROXY=example.test"}, "", ""},
	} {
		if which := os.Getenv(asked); which == "" {
			t.Run(name, func(t *testing.T) {
				if runtime.GOOS == "windows" && name == "small letters first" {
					t.Skip("Windows has one variable for both spellings")
				}
				again := exec.Command(os.Args[0], "-test.run=^TestTheProxyOfTheEnvironmentIsUsed$", "-test.v")
				for _, variable := range os.Environ() {
					if word, _, _ := strings.Cut(variable, "="); !strings.HasSuffix(strings.ToUpper(word), "_PROXY") {
						again.Env = append(again.Env, variable)
					}
				}
				again.Env = append(append(again.Env, asked+"="+name), c.set...)
				if said, err := again.CombinedOutput(); err != nil || !strings.Contains(string(said), "checked "+name) {
					t.Fatalf("%v\n%s", err, said)
				}
			})
		} else if which == name {
			for address, want := range map[string]string{"http://elsewhere.example.test/": c.http, "https://elsewhere.example.test/": c.https,
				"http://LocalHost:9/": "", "https://127.0.0.1:9/": ""} {
				got := ""
				by, err := Proxy(httptest.NewRequest(http.MethodGet, address, nil))
				if by != nil {
					got = by.Host
				}
				if err != nil || got != want {
					t.Errorf("%s goes through %q, not %q (%v)", address, got, want, err)
				}
			}
			t.Log("checked " + name)
		}
	}
}
