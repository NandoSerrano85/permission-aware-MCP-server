package remote_test

import (
	"bufio"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	python "github.com/NandoSerrano85/permission-aware-MCP-server/internal/recorded"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// recordedToken is how the token of a request differs from alice's, who may read and write.
type recordedToken struct {
	Claims  map[string]any
	Without []string
	Seconds map[string]float64 `json:"seconds_from_now"`
	Header  map[string]any
}

func (c *recordedToken) signed(t *testing.T) string {
	t.Helper()
	at := time.Now().Unix()
	all := map[string]any{"iss": issuer, "aud": publicURL, "sub": alice, "scope": readWrite,
		"client_id": "test-client", "iat": at, "exp": at + 300}
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"}
	if c != nil {
		for name, value := range c.Claims {
			all[name] = value
		}
		for name, seconds := range c.Seconds {
			all[name] = float64(at) + seconds
		}
		for _, name := range c.Without {
			delete(all, name)
		}
		for name, value := range c.Header {
			header[name] = value
		}
	}
	// By hand, since a library would not sign every one of these.
	part := func(of any) string { return base64.RawURLEncoding.EncodeToString(must(json.Marshal(of))) }
	text := part(header) + "." + part(all)
	sum := sha256.Sum256([]byte(text))
	return text + "." + base64.RawURLEncoding.EncodeToString(must(rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])))
}

// Requests in each version of the protocol, well formed and not, with headers, tokens, bodies
// and paths that are wrong in many ways; README.md there says which are left out. The answers are the Python server's, and so is what it logged.
func TestEveryRequestIsAnsweredAsThePythonServerAnsweredIt(t *testing.T) {
	type request struct {
		Send    string
		Headers []string
		Token   *recordedToken
		Body    python.Text
		Base64  []byte
		Status  int
		Answer  python.Text
		Given   map[string]any `json:"answer_headers"`
	}
	var file struct {
		Shared []python.Text
		Groups []struct {
			Name     string
			Requests []request
			Logged   [][]string
		}
	}
	python.Load(t, "http.json", &file)
	if len(file.Groups) < 12 {
		t.Fatalf("%d groups", len(file.Groups))
	}
	compared := []string{"www-authenticate", "allow", "cache-control", "access-control-allow-origin", "mcp-session-id"}
	for _, group := range file.Groups {
		t.Run(group.Name, func(t *testing.T) {
			r := newRecordedRig(t)
			address := strings.TrimPrefix(r.URL, "http://")
			for n, q := range group.Requests {
				sent := string(q.Base64)
				if q.Base64 == nil {
					sent = q.Body.In(t, file.Shared)
				}
				var head strings.Builder
				fmt.Fprintf(&head, "%s HTTP/1.1\r\n", q.Send)
				for _, line := range q.Headers {
					head.WriteString(strings.Replace(latin1(line), "{token}", q.Token.signed(t), 1) + "\r\n")
				}
				fmt.Fprintf(&head, "Content-Length: %d\r\n\r\n", len(sent))
				status, header, body := answered(t, address, head.String()+sent)

				wrong := func(what string, got, want any) {
					t.Errorf("request %d, %s %v %.300s\n%s is  %v\nand was %v", n, q.Send, q.Headers, sent, what, got, want)
				}
				if status != q.Status {
					wrong("the status", status, q.Status)
				}
				if text, plain := q.Answer.Is("text"); plain {
					if body != text {
						wrong("the answer", body, text)
					}
				} else if want := q.Answer.In(t, file.Shared); !python.SameJSON(python.Plain(body), want) {
					wrong("the answer", body, want)
				}
				for _, name := range compared {
					var got any
					if value := header.Get(name); name == "allow" && value != "" {
						methods := strings.Split(value, ", ")
						slices.Sort(methods)
						got = fmt.Sprint(methods)
					} else if value != "" {
						got = value
					}
					want := q.Given[name]
					if list, ok := want.([]any); ok {
						want = fmt.Sprint(list)
					}
					if got != want {
						wrong(name, got, want)
					}
				}
			}
			var logged, were []string
			for _, e := range r.audit() {
				logged = append(logged, python.Plain(fmt.Sprint([]string{e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail})))
			}
			for _, row := range group.Logged {
				were = append(were, fmt.Sprint(row))
			}
			if !slices.Equal(logged, were) {
				t.Errorf("logged\n%s\nand the Python server\n%s", strings.Join(logged, "\n"), strings.Join(were, "\n"))
			}
		})
	}
}

// newRecordedRig serves with the scope file that the answers were recorded with: a program
// beside the people, and limits that so many requests do not reach.
func newRecordedRig(t *testing.T) *rig {
	t.Helper()
	text := string(must(os.ReadFile("../../config/scopes.toml")))
	for name, subject := range users {
		header := "[users." + name + "]\n"
		text = strings.Replace(text, header, header+"subject = \""+subject+"\"\n", 1)
	}
	text = regexp.MustCompile(`(?m)^((all_users_)?calls_per_minute) = \d+`).ReplaceAllString(text, "$1 = 10000")
	policy := must(domain.ParsePolicy([]byte(text + "\n[users.robot]\nsubject = \"" + robot + "\"\nservice = true\n" +
		"may_add_work_notes = true\ntools = [\"get_ticket\", \"update_ticket\"]\nassignment_groups = [\"Service Desk\"]\n")))
	return newRigOf(t, "", func(_ *remote.Config, base *service.Config, _ *slog.Logger) { base.Policy = policy })
}

// answered sends one request as it is, and returns the whole answer.
func answered(t *testing.T, address, text string) (int, http.Header, string) {
	t.Helper()
	connection := must(net.Dial("tcp", address))
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(30 * time.Second))
	_, _ = io.WriteString(connection, text)
	response := must(http.ReadResponse(bufio.NewReader(connection), nil))
	defer func() { _ = response.Body.Close() }()
	return response.StatusCode, response.Header, string(must(io.ReadAll(response.Body)))
}
