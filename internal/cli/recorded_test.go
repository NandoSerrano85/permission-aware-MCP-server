package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/recorded"
)

// unreachable is a network on which nothing answers.
type unreachable struct{}

func (unreachable) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
}

// keyFiles writes the key files that the recordings name, by what is wrong with each.
func keyFiles(t *testing.T) map[string]string {
	t.Helper()
	folder := t.TempDir()
	private := func(key any) []byte {
		der := must(x509.MarshalPKCS8PrivateKey(key))
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	key := must(rsa.GenerateKey(rand.Reader, 2048))
	good := private(key)
	paths := map[string]string{"none named": "", "none there": filepath.Join(folder, "none.pem"), "a folder": folder}
	for name, file := range map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"good":              {good, 0o600},
		"read only":         {good, 0o400},
		"open to the group": {good, 0o640},
		"open to everyone":  {good, 0o604},
		// What an encrypted key's file says it is; nothing reads further.
		"encrypted": {pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: key.N.Bytes()}), 0o600},
		"short":     {private(must(rsa.GenerateKey(rand.Reader, 1024))), 0o600}, // on purpose: it must be refused
		"a curve's": {private(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))), 0o600},
		"not a key": {[]byte("not a key\n"), 0o600},
		"empty":     {nil, 0o600},
		"public": {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY",
			Bytes: must(x509.MarshalPKIXPublicKey(&key.PublicKey))}), 0o600},
	} {
		paths[name] = filepath.Join(folder, strings.ReplaceAll(name, " ", "-")+".pem")
		if err := os.WriteFile(paths[name], file.data, file.mode); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// Settings that a server must not start with end it with the Python server's own words, and
// with nothing opened or asked.
func TestWhatCannotWorkIsRefusedInThePythonServersWords(t *testing.T) {
	var file struct {
		Scopes map[string][]string
		Cases  []struct {
			Name, Scopes, Key string
			Args              []string
			Env               map[string]*string
			Says              []string
		}
	}
	recorded.Load(t, "refusals.json", &file)
	if len(file.Cases) < 150 {
		t.Fatalf("%d cases", len(file.Cases))
	}
	keys := keyFiles(t)
	for _, c := range file.Cases {
		mode := "stdio"
		if strings.Join(c.Args, " ") != "" {
			mode = "http"
		}
		t.Run(c.Name+", "+mode, func(t *testing.T) {
			t.Parallel()
			if strings.HasPrefix(c.Key, "open to") && runtime.GOOS == "windows" {
				t.Skip("Windows keeps no such modes")
			}
			folder := t.TempDir()
			env := map[string]string{"TICKET_MCP_USER": "alice"}
			if mode == "http" {
				env = map[string]string{
					"TICKET_MCP_PUBLIC_URL": "http://127.0.0.1:8000/mcp", "TICKET_MCP_ISSUER": "https://idp.example.test",
					"TICKET_MCP_JWKS_URL": "http://127.0.0.1:9/keys",
				}
			}
			for name, value := range c.Env {
				if value == nil {
					delete(env, name)
				} else {
					env[name] = *value
				}
			}
			env["TICKET_MCP_STATE"] = filepath.Join(folder, "state.sqlite")
			env["TICKET_MCP_SCOPES"] = filepath.Join(folder, "scopes.toml")
			if c.Key != "" {
				path, ok := keys[c.Key]
				if !ok {
					t.Fatalf("no key file is %q", c.Key)
				}
				env["SERVICENOW_JWT_KEY_FILE"] = path
			}
			scopes, ok := file.Scopes[c.Scopes]
			if !ok {
				t.Fatalf("no scope file is %q", c.Scopes)
			}
			if err := os.WriteFile(env["TICKET_MCP_SCOPES"], []byte(strings.Join(scopes, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			app, said := trackerApp(env)
			app.Transport, app.SlackTransport, app.PushTransport = never{t}, never{t}, never{t}
			if strings.HasPrefix(c.Name, "the site is not reached") {
				app.Transport = unreachable{}
			}
			// One that starts after all would serve until the test run is killed.
			ended := make(chan int, 1)
			go func() { ended <- app.Run(append([]string{"serve"}, c.Args...)) }()
			select {
			case code := <-ended:
				if code != exitError {
					t.Errorf("exit %d", code)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("it started; the Python server says\n%s", strings.Join(c.Says, "\n"))
			}
			if got, want := said.String(), strings.Join(c.Says, "\n")+"\n"; got != want {
				t.Errorf("it says\n%s, and the Python server\n%s", got, want)
			}
			for _, hidden := range []string{"not-a-real", "evil.example", "bot@", "client-0", "dev00000"} {
				if strings.Contains(said.String(), hidden) {
					t.Errorf("%q is shown", hidden)
				}
			}
		})
	}
}

// The log that a Python server left reads here as it read there, and so does a change that
// waits for approval.
func TestWhatAPythonServerLeftIsShownAsItShowedIt(t *testing.T) {
	left, path := recorded.StateFile(t)
	for _, c := range []struct {
		command []string
		want    string
	}{
		{[]string{"audit", "show"}, strings.Join(left.Log, "\n")},
		{[]string{"audit", "verify"}, left.Verify},
		{[]string{"approve", left.Waiting}, strings.Join(left.Screen, "\n")}, // and nobody types yes
	} {
		app, out, said := tenantApp(map[string]string{"TICKET_MCP_STATE": path,
			"TICKET_MCP_SCOPES": "../../config/scopes.toml", "LOGNAME": "operator"})
		app.Clock = func() float64 { return left.Now }
		if code := app.Run(c.command); code != exitOK || strings.TrimRight(out.String(), "\n") != strings.TrimRight(c.want, "\n") {
			t.Errorf("%v: %d %s\n%s\nand not\n%s", c.command, code, said, out, c.want)
		}
	}
}
