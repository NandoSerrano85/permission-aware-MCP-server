package httpcall_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
)

// internal/outbound decides what is this machine. This is that a client asks it: through a
// proxy that is not there, nothing would answer.
func TestAClientReachesThisMachineByNameAndWithoutTheProxy(t *testing.T) {
	const asked = "HTTPCALL_TEST_PROXY"
	if os.Getenv(asked) == "" { // the environment's proxy is read once, hence a process of its own
		again := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		again.Env = append(os.Environ(), asked+"=1", "HTTP_PROXY=http://127.0.0.1:1", "NO_PROXY=", "no_proxy=")
		if said, err := again.CombinedOutput(); err != nil || !strings.Contains(string(said), "--- PASS: "+t.Name()) {
			t.Fatalf("%v\n%s", err, said)
		}
		return
	}
	here := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer here.Close()
	response, err := httpcall.NewClient(nil).Get(strings.Replace(here.URL, "127.0.0.1", "LOCALHOST", 1))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
}
