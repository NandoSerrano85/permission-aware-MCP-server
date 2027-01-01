package remote_test

// Remote mode: tokens signed by a key made for the test, sent to the real handler.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/fake"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/servicenow"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/sqlite"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/samples"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const (
	publicURL = "http://127.0.0.1:8000/mcp"
	issuer    = "https://idp.example.test"
	alice     = "00u-alice-7f3a"
	bob       = "00u-bob-91c2"
	robot     = "nightly-triage"
	readWrite = "tickets:read tickets:write"
)

var (
	key, otherKey = rsaKey(), rsaKey()
	users         = map[string]string{"alice": alice, "bob": bob}
)

func rsaKey() *rsa.PrivateKey {
	made, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return made
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func now() float64 { return float64(time.Now().UnixMicro()) / 1e6 }

type claims map[string]any

// with changes some claims of an ordinary token of alice's; a nil value removes one.
func with(changes claims) claims {
	at := time.Now().Unix()
	all := claims{"iss": issuer, "aud": publicURL, "sub": alice, "iat": at, "exp": at + 300,
		"scope": "tickets:read", "client_id": "test-client"}
	maps.Copy(all, changes)
	maps.DeleteFunc(all, func(_ string, value any) bool { return value == nil })
	return all
}

func sign(c claims, algorithm jose.SignatureAlgorithm, kid string, with any) string {
	return signRaw(must(json.Marshal(c)), algorithm, kid, with)
}

func signRaw(claims []byte, algorithm jose.SignatureAlgorithm, kid string, with any) string {
	options := (&jose.SignerOptions{}).WithHeader("kid", kid)
	signer := must(jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: with}, options))
	return must(must(signer.Sign(claims)).CompactSerialize())
}

func signed(c claims) string { return sign(c, jose.RS256, "k1", key) }

func token(subject, scope string) string { return signed(with(claims{"sub": subject, "scope": scope})) }

// issuerKeys is an identity provider's key endpoint.
type issuerKeys struct {
	*httptest.Server
	mu      sync.Mutex
	keys    []any
	answer  http.HandlerFunc // instead of the keys, when set
	fetched int
}

func newIssuer(t *testing.T, keys ...any) *issuerKeys {
	t.Helper()
	i := &issuerKeys{keys: keys}
	i.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		i.fetched++
		answer, keys := i.answer, i.keys
		i.mu.Unlock()
		if answer != nil {
			answer(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(i.Close)
	return i
}

func (i *issuerKeys) set(answer http.HandlerFunc, keys ...any) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.answer, i.keys = answer, keys
}

func (i *issuerKeys) count() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.fetched
}

func public(kid string, key *rsa.PrivateKey) any {
	return jose.JSONWebKey{Key: key.Public(), KeyID: kid, Use: "sig"}
}

type rig struct {
	*testing.T
	*httptest.Server
	prefix  string // of its paths, when it is one of several tenants
	handler *remote.Handler
	state   *sqlite.State
	policy  *domain.ScopePolicy
	logs    *logged
}

// logged is what the server wrote to its log.
type logged struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *logged) Write(data []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(data)
}

func (l *logged) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// newRig serves with the repository's scope file, its users given the subjects above, and
// extra added to it.
func newRig(t *testing.T, extra string) *rig {
	t.Helper()
	return newRigWith(t, extra, func(*remote.Config) {})
}

// newRigWith is newRig with a change to how the server is set up.
func newRigWith(t *testing.T, extra string, change func(*remote.Config)) *rig {
	t.Helper()
	return newRigOf(t, extra, func(config *remote.Config, _ *service.Config, _ *slog.Logger) { change(config) })
}

// newRigOf is newRig with a change to how the server is set up and to what every user's
// service is made of. log is the server's own.
func newRigOf(t *testing.T, extra string, change func(config *remote.Config, base *service.Config, log *slog.Logger)) *rig {
	t.Helper()
	text := string(must(os.ReadFile("../../config/scopes.toml")))
	for name, subject := range users {
		header := "[users." + name + "]\n"
		if !strings.Contains(text, header) {
			t.Fatal("no user " + name)
		}
		text = strings.Replace(text, header, header+"subject = \""+subject+"\"\n", 1)
	}
	policy, err := domain.ParsePolicy([]byte(text + extra))
	if err != nil {
		t.Fatal(err)
	}
	state := must(sqlite.Open(filepath.Join(t.TempDir(), "state.sqlite")))
	t.Cleanup(func() { _ = state.Close() })
	config := remote.Config{PublicURL: publicURL, Issuer: issuer, JWKSURL: newIssuer(t, public("k1", key)).URL}
	logs := &logged{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	base := service.Config{Backend: must(fake.New(samples.Tickets)), Policy: policy, State: state, Clock: now}
	change(&config, &base, log)
	handler, err := remote.New(config, base, log, 0)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	t.Cleanup(handler.Close)
	return &rig{t, server, "", handler, state, policy, logs}
}

type reply struct {
	status int
	header http.Header
	body   string
}

func (r reply) result(t *testing.T) map[string]any {
	t.Helper()
	var message struct{ Result map[string]any }
	if err := json.Unmarshal([]byte(r.body), &message); err != nil || r.status != 200 || message.Result == nil {
		t.Fatalf("%d %s", r.status, r.body)
	}
	return message.Result
}

func (r *rig) send(method, path, body string, header map[string]string) reply {
	r.Helper()
	request := must(http.NewRequest(method, r.URL+path, strings.NewReader(body)))
	for name, value := range header {
		if name == "Host" {
			request.Host = value
		} else {
			for _, line := range strings.Split(value, "\n") { // each a header of its own
				request.Header.Add(name, line)
			}
		}
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response := must(client.Do(request))
	defer func() { _ = response.Body.Close() }()
	return reply{response.StatusCode, response.Header, string(must(io.ReadAll(response.Body)))}
}

// post sends a request as a client of 2026-07-28 does. An empty header value leaves the
// usual one out.
func (r *rig) post(method string, params map[string]any, bearer string, extra map[string]string) reply {
	r.Helper()
	params["_meta"] = map[string]any{
		"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
	header := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": method}
	if name, ok := params["name"].(string); ok {
		header["Mcp-Name"] = name
	}
	if bearer != "" {
		header["Authorization"] = "Bearer " + bearer
	}
	maps.Copy(header, extra)
	maps.DeleteFunc(header, func(_, value string) bool { return value == "" })
	body := must(json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
	return r.send("POST", r.prefix+"/mcp", string(body), header)
}

func (r *rig) tools(bearer string) []string {
	r.Helper()
	names := []string{}
	for _, tool := range r.post("tools/list", map[string]any{}, bearer, nil).result(r.T)["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	slices.Sort(names)
	return names
}

func (r *rig) call(bearer, tool string, arguments map[string]any) (isError bool, text string) {
	r.Helper()
	result := r.post("tools/call", map[string]any{"name": tool, "arguments": arguments}, bearer, nil).result(r.T)
	return result["isError"].(bool), result["content"].([]any)[0].(map[string]any)["text"].(string)
}

func (r *rig) audit() []domain.AuditEntry {
	r.Helper()
	entries, head, err := r.state.AuditSnapshot()
	if err != nil {
		r.Fatal(err)
	}
	if seq, broken := domain.FirstProblem(entries, head); broken {
		r.Fatalf("the audit log is broken at %d", seq)
	}
	return entries
}

// last checks the newest audit entry's user, tool and outcome, and returns its detail.
func (r *rig) last(user, tool, outcome string) string {
	r.Helper()
	entries := r.audit()
	if len(entries) == 0 {
		r.Fatal("nothing was logged")
	}
	e := entries[len(entries)-1]
	if e.User != user || e.Tool != tool || e.Outcome != outcome {
		r.Fatalf("logged %q %q %q %q", e.User, e.Tool, e.Outcome, e.Detail)
	}
	return e.Detail
}

func (r *rig) silent(outcome string) {
	r.Helper()
	for _, e := range r.audit() {
		if e.Outcome == outcome {
			r.Fatalf("logged %+v", e)
		}
	}
}

func contains(t *testing.T, text string, wanted ...string) {
	t.Helper()
	for _, want := range wanted {
		if !strings.Contains(text, want) {
			t.Fatalf("%q is not in %q", want, text)
		}
	}
}

func equal[T comparable](t *testing.T, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// --- tokens ------------------------------------------------------------------------

func TestARequestWithoutATokenGetsAChallengeNamingTheMetadata(t *testing.T) {
	r := newRig(t, "")
	got := r.post("tools/list", map[string]any{}, "", nil)
	equal(t, got.status, 401)
	challenge := got.header.Get("WWW-Authenticate")
	contains(t, challenge, `resource_metadata="http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp"`)
	if strings.Contains(challenge, "error=") {
		t.Fatal("no token was sent, so none was wrong: " + challenge)
	}
}

func TestTheMetadataNamesThisResourceAndItsAuthorizationServer(t *testing.T) {
	got := newRig(t, "").send("GET", "/.well-known/oauth-protected-resource/mcp", "", nil)
	equal(t, got.status, 200)
	var metadata struct {
		Resource string
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal([]byte(got.body), &metadata); err != nil {
		t.Fatal(err)
	}
	equal(t, metadata.Resource, publicURL)
	equal(t, strings.TrimRight(strings.Join(metadata.Servers, " "), "/"), issuer)
	equal(t, strings.Join(metadata.Scopes, " "), readWrite)
}

// The classic confusion attack: the issuer's public key used as a shared secret.
func hs256WithPublicKey() string {
	part := func(value any) string {
		return base64.RawURLEncoding.EncodeToString(must(json.Marshal(value)))
	}
	text := part(claims{"alg": "HS256", "typ": "JWT", "kid": "k1"}) + "." + part(with(nil))
	secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: must(x509.MarshalPKIXPublicKey(key.Public()))})
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(text))
	return text + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func unsigned(c claims) string {
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(must(json.Marshal(c))) + "."
}

func TestATokenWithACriticalExtensionIsRefused(t *testing.T) {
	r := newRig(t, "")
	good := with(claims{"sub": alice, "scope": "tickets:read"})
	for _, header := range []map[string]any{
		{"crit": []string{"b64"}, "b64": true}, {"crit": []string{"exp"}}, {"b64": true}, {"crit": []string{}},
	} {
		options := (&jose.SignerOptions{}).WithHeader("kid", "k1")
		for name, value := range header {
			options.WithHeader(jose.HeaderKey(name), value)
		}
		signer := must(jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, options))
		text := must(must(signer.Sign(must(json.Marshal(good)))).CompactSerialize())
		if got := r.post("tools/list", map[string]any{}, text, nil); got.status != 401 {
			t.Errorf("%v: %d %s", header, got.status, got.body)
		}
	}
}

func TestABadTokenIsRefused(t *testing.T) {
	at := time.Now().Unix()
	good := signed(with(nil))
	parts := strings.Split(good, ".")
	r := newRig(t, "")
	equal(t, r.post("tools/list", map[string]any{}, good, nil).status, 200)
	for name, bad := range map[string]string{
		"other audience":         signed(with(claims{"aud": "https://other.example.test/mcp"})),
		"audience with a slash":  signed(with(claims{"aud": publicURL + "/"})),
		"no such audience":       signed(with(claims{"aud": []any{"https://other.example.test/mcp"}})),
		"odd audience":           signed(with(claims{"aud": []any{publicURL, 5}})),
		"audience of a number":   signed(with(claims{"aud": 5})),
		"no audience":            signed(with(claims{"aud": nil})),
		"empty audience":         signed(with(claims{"aud": ""})),
		"other issuer":           signed(with(claims{"iss": "https://evil.example.test"})),
		"issuer with a slash":    signed(with(claims{"iss": issuer + "/"})),
		"issuer in a list":       signed(with(claims{"iss": []any{issuer}})),
		"no issuer":              signed(with(claims{"iss": nil})),
		"expired":                signed(with(claims{"exp": at - 3600})),
		"just expired":           signed(with(claims{"exp": at - 2})),
		"no expiry":              signed(with(claims{"exp": nil})),
		"odd expiry":             signed(with(claims{"exp": "soon"})),
		"expiry in a list":       signed(with(claims{"exp": []any{at + 300}})),
		"not issued yet":         signed(with(claims{"iat": at + 300})),
		"issued past the leeway": signed(with(claims{"iat": at + 45})),
		"valid past the leeway":  signed(with(claims{"nbf": at + 45})),
		"no time of issue":       signed(with(claims{"iat": nil})),
		"not valid yet":          signed(with(claims{"nbf": at + 300})),
		"odd id":                 signed(with(claims{"jti": 5})),
		"no subject":             signed(with(claims{"sub": nil})),
		"empty subject":          signed(with(claims{"sub": ""})),
		"subject of a number":    signed(with(claims{"sub": 7})),
		"wrong key":              sign(with(nil), jose.RS256, "k1", otherKey),
		"unknown key id":         sign(with(nil), jose.RS256, "k9", key),
		"no key id":              sign(with(nil), jose.RS256, "", key),
		"algorithm not allowed":  sign(with(nil), jose.PS256, "k1", key),
		"other kind of key":      sign(with(nil), jose.ES256, "k1", must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))),
		"HS256 with public key":  hs256WithPublicKey(),
		"unsigned":               unsigned(with(nil)),
		"signature removed":      parts[0] + "." + parts[1] + ".",
		"claims changed":         parts[0] + "." + strings.Split(token(bob, "tickets:read"), ".")[1] + "." + parts[2],
		"half a pair in a claim": signRaw([]byte(strings.Replace(string(must(json.Marshal(with(claims{"name": "HALF"})))), "HALF", `\ud800`, 1)), jose.RS256, "k1", key),
		"garbage":                "not-a-jwt",
		"dots":                   "..",
	} {
		t.Run(name, func(t *testing.T) {
			got := r.post("tools/list", map[string]any{}, bad, nil)
			equal(t, got.status, 401)
			contains(t, got.header.Get("WWW-Authenticate"), `error="invalid_token"`)
		})
	}
	equal(t, len(r.audit()), 0)
}

// The issuer's clock and this server's may differ a little on when a token starts to be
// valid. On when it stops, not at all: TestABadTokenIsRefused has one two seconds too old.
func TestClocksMayDifferByLessThanTheLeeway(t *testing.T) {
	at := time.Now().Unix()
	r := newRig(t, "")
	for name, good := range map[string]string{
		"issued a little ahead": signed(with(claims{"iat": at + 20})),
		"valid a little ahead":  signed(with(claims{"nbf": at + 20})),
		"valid for long":        signed(with(claims{"nbf": at - 3600})),
		"about to expire":       signed(with(claims{"exp": at + 5})),
	} {
		t.Run(name, func(t *testing.T) {
			equal(t, r.post("tools/list", map[string]any{}, good, nil).status, 200)
		})
	}
}

func TestAKeyIsUsedOnlyForTheAlgorithmItsIssuerNames(t *testing.T) {
	named := jose.JSONWebKey{Key: key.Public(), KeyID: "named", Use: "sig", Algorithm: "RS256"}
	r := newRigWith(t, "", func(config *remote.Config) {
		config.Algorithms = []string{"RS256", "PS256"}
		config.JWKSURL = newIssuer(t, public("k1", key), named).URL
	})
	for _, c := range []struct {
		kid       string
		algorithm jose.SignatureAlgorithm
		status    int
	}{
		{"named", jose.RS256, 200},
		{"named", jose.PS256, 401}, // allowed here, and rightly signed, but not what the key is for
		{"k1", jose.RS256, 200},
		{"k1", jose.PS256, 200}, // its issuer names no algorithm for this one
	} {
		t.Run(c.kid+" "+string(c.algorithm), func(t *testing.T) {
			got := r.post("tools/list", map[string]any{}, sign(with(nil), c.algorithm, c.kid, key), nil)
			equal(t, got.status, c.status)
		})
	}
	contains(t, r.logs.String(), "its key is for another algorithm")
}

func TestAKeyOfAnotherKindThanTheAlgorithmsVerifiesNothing(t *testing.T) {
	curve := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	r := newRigWith(t, "", func(config *remote.Config) {
		config.Algorithms = []string{"RS256", "ES256"}
		config.JWKSURL = newIssuer(t, public("k1", key), jose.JSONWebKey{Key: curve.Public(), KeyID: "e1", Use: "sig"}).URL
	})
	for _, c := range []struct {
		name      string
		kid       string
		algorithm jose.SignatureAlgorithm
		with      any
		status    int
	}{
		{"each its own", "e1", jose.ES256, curve, 200},
		{"ES256 naming the RSA key", "k1", jose.ES256, curve, 401},
		{"RS256 naming the curve's key", "e1", jose.RS256, key, 401},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := r.post("tools/list", map[string]any{}, sign(with(nil), c.algorithm, c.kid, c.with), nil)
			equal(t, got.status, c.status)
		})
	}
}

func TestATokenWithoutTheReadScopeIsRefused(t *testing.T) {
	r := newRig(t, "")
	for _, scope := range []any{"profile", "", nil, 5, "tickets:reader", "tickets:write"} {
		got := r.post("tools/list", map[string]any{}, signed(with(claims{"scope": scope})), nil)
		equal(t, got.status, 403)
		contains(t, got.header.Get("WWW-Authenticate"), "insufficient_scope")
	}
}

func TestScopesAndAudiencesMayComeAsAList(t *testing.T) {
	bearer := signed(with(claims{"sub": bob, "scope": nil, "scp": []any{"tickets:read", 5},
		"aud": []any{"https://other.example.test", publicURL}}))
	equal(t, len(newRig(t, "").tools(bearer)), 3)
}

// --- keys --------------------------------------------------------------------------

// steppedKeys are an issuer's keys with a clock the test moves.
func steppedKeys(t *testing.T, i *issuerKeys) (*remote.Keys, *time.Time) {
	t.Helper()
	at := time.Unix(1_000_000, 0)
	return remote.NewKeys(i.URL, func() time.Time { return at }), &at
}

func TestAKeyTheIssuerWithdrawsIsNotTrustedForLong(t *testing.T) {
	i := newIssuer(t, public("old", key))
	keys, at := steppedKeys(t, i)
	if _, err := keys.Find("old"); err != nil {
		t.Fatal(err)
	}
	i.set(nil, public("new", otherKey))
	*at = at.Add(5 * time.Minute)
	if _, err := keys.Find("old"); err == nil {
		t.Fatal("the withdrawn key is still trusted")
	}
	if _, err := keys.Find("new"); err != nil {
		t.Fatal(err)
	}
}

func TestANewKeyIsFetchedWhenATokenNamesIt(t *testing.T) {
	i := newIssuer(t, public("old", key))
	keys, at := steppedKeys(t, i)
	_, _ = keys.Find("old")
	i.set(nil, public("old", key), public("new", otherKey))
	// Not at once: tokens with made-up key ids must not have the issuer asked each time.
	for range 5 {
		if _, err := keys.Find("made up"); err == nil {
			t.Fatal("found")
		}
	}
	equal(t, i.count(), 1)
	*at = at.Add(30 * time.Second)
	if _, err := keys.Find("new"); err != nil {
		t.Fatal(err)
	}
	equal(t, i.count(), 2)
}

func TestKeysThatCannotBeFetchedAreAskedForAgainOnlyAfterAPause(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"an error": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"no JSON":  func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>") },
		"no keys":  func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"keys":[]}`) },
		"a flood": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"keys":[],"x":"`+strings.Repeat("x", 2<<20)+`"}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			i := newIssuer(t, public("k1", key))
			i.set(answer, public("k1", key))
			keys, at := steppedKeys(t, i)
			for range 3 {
				if _, err := keys.Find("k1"); err == nil {
					t.Fatal("found")
				}
			}
			equal(t, i.count(), 1)
			i.set(nil, public("k1", key))
			*at = at.Add(5 * time.Second)
			if _, err := keys.Find("k1"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestARedirectToOtherKeysIsNotFollowed(t *testing.T) {
	elsewhere := newIssuer(t, public("k1", otherKey))
	i := newIssuer(t)
	i.set(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, elsewhere.URL, http.StatusFound) })
	keys, _ := steppedKeys(t, i)
	if _, err := keys.Find("k1"); err == nil {
		t.Fatal("found")
	}
	equal(t, elsewhere.count(), 0)
}

func TestOnlyPublicSigningKeysAreUsed(t *testing.T) {
	i := newIssuer(t,
		map[string]any{"kty": "oct", "kid": "shared", "k": "c2VjcmV0"},
		map[string]any{"kty": "new-kind", "kid": "unknown"},
		"not a key",
		jose.JSONWebKey{Key: key, KeyID: "private", Use: "sig"},
		jose.JSONWebKey{Key: key.Public(), KeyID: "encryption", Use: "enc"},
		jose.JSONWebKey{Key: key.Public(), Use: "sig"},
		jose.JSONWebKey{Key: key.Public(), KeyID: "good"},
	)
	keys, _ := steppedKeys(t, i)
	for _, kid := range []string{"shared", "unknown", "private", "encryption", ""} {
		if _, err := keys.Find(kid); err == nil {
			t.Errorf("key %q was used", kid)
		}
	}
	if _, err := keys.Find("good"); err != nil {
		t.Error(err)
	}
}

// A slow issuer must not hold up tokens whose key is at hand.
func TestAKeyAtHandIsUsedWhileOthersAreFetched(t *testing.T) {
	i := newIssuer(t, public("k1", key))
	at := time.Unix(1_000_000, 0)
	var mu sync.Mutex
	keys := remote.NewKeys(i.URL, func() time.Time { mu.Lock(); defer mu.Unlock(); return at })
	_, _ = keys.Find("k1")
	asked, finish := make(chan struct{}), make(chan struct{})
	i.set(func(http.ResponseWriter, *http.Request) { close(asked); <-finish })
	mu.Lock()
	at = at.Add(time.Minute)
	mu.Unlock()
	done := make(chan struct{})
	go func() { _, _ = keys.Find("new"); close(done) }()
	<-asked
	found := make(chan error, 1)
	go func() { _, err := keys.Find("k1"); found <- err }()
	select {
	case err := <-found:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("waited for the issuer")
	}
	close(finish)
	<-done
}

// --- identity ----------------------------------------------------------------------

func TestEachTokenSeesItsOwnUsersTools(t *testing.T) {
	r := newRig(t, "")
	equal(t, strings.Join(r.tools(token(alice, "tickets:read")), " "),
		"get_ticket search_knowledge search_tickets update_ticket")
	equal(t, strings.Join(r.tools(token(bob, "tickets:read")), " "), "get_ticket search_knowledge search_tickets")
}

func TestCallsAreScopedAndLoggedAsTheTokensUser(t *testing.T) {
	r := newRig(t, "")
	isError, text := r.call(token(bob, "tickets:read"), "get_ticket", map[string]any{"number": "INC0010002"})
	equal(t, isError, false)
	contains(t, text, `"number":"INC0010002"`)
	r.last("bob", "get_ticket", "allowed")
}

func TestACallRefusedForItsShapeIsLoggedAsTheTokensUser(t *testing.T) {
	r := newRig(t, "")
	got := r.post("tools/call", map[string]any{"name": "get_ticket", "arguments": []any{"SECRET"}}, token(bob, "tickets:read"), nil)
	contains(t, got.body, "-32602")
	equal(t, r.last("bob", "get_ticket", "denied"), "refused before reaching a tool: Invalid request parameters")
}

func TestASubjectThatNamesNoUserGetsNothingAndIsLogged(t *testing.T) {
	r := newRig(t, "")
	stranger := token("00u-stranger", "tickets:read")
	equal(t, len(r.tools(stranger)), 0)
	isError, text := r.call(stranger, "get_ticket", map[string]any{"number": "INC0010001"})
	equal(t, isError, true)
	if strings.Contains(text, "INC0010001") {
		t.Fatal(text)
	}
	r.last("unmapped:00u-stranger", "get_ticket", "denied")
	// The name is cut to 64 characters, and is a user's under no spelling.
	r.call(token(strings.Repeat("é", 100), "tickets:read"), "get_ticket", nil)
	r.last("unmapped:"+strings.Repeat("é", 64), "get_ticket", "denied")
}

func TestASubjectEqualToAUserNameIsNotThatUser(t *testing.T) {
	r := newRig(t, "")
	for _, subject := range []string{"alice", strings.ToUpper(alice), alice + " "} {
		equal(t, len(r.tools(token(subject, "tickets:read"))), 0)
	}
}

// --- writes ------------------------------------------------------------------------

var dryRun = map[string]any{"mode": "dry_run", "number": "INC0010001", "work_note": "checked the VPN logs"}

func TestAWriteWithoutTheWriteScopeGetsAStepUpChallenge(t *testing.T) {
	r := newRig(t, "")
	got := r.post("tools/call", map[string]any{"name": "update_ticket", "arguments": dryRun}, token(alice, "tickets:read"), nil)
	equal(t, got.status, 403)
	contains(t, got.header.Get("WWW-Authenticate"), `error="insufficient_scope"`,
		`scope="tickets:read tickets:write"`, "resource_metadata=")
	r.last("alice", "update_ticket", "denied")
}

// Asking bob to sign in again for more access would only lead to a refusal.
func TestNoStepUpForAUserWhoseScopeForbidsWriting(t *testing.T) {
	r := newRig(t, "")
	isError, _ := r.call(token(bob, "tickets:read"), "update_ticket", dryRun)
	equal(t, isError, true)
	r.last("bob", "update_ticket", "denied")
}

// The challenge relies on Mcp-Name. The refusal does not: an older client sends no such
// header, and its call reaches the service.
func TestTheServiceRefusesAWriteWithoutTheToolHeader(t *testing.T) {
	r := newRig(t, "")
	params := map[string]any{"name": "update_ticket", "arguments": dryRun}
	got := r.post("tools/call", params, token(alice, "tickets:read"), map[string]string{"Mcp-Name": ""})
	equal(t, got.status, 400)
	got = r.post("tools/call", params, token(alice, "tickets:read"),
		map[string]string{"Mcp-Name": "", "Mcp-Method": "", "Mcp-Protocol-Version": "2025-11-25"})
	equal(t, got.result(t)["isError"], any(true))
	delete(params, "_meta")
	body := must(json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}))
	got = r.send("POST", "/mcp", string(body), map[string]string{"Content-Type": "application/json",
		"Accept": "application/json", "Authorization": "Bearer " + token(alice, "tickets:read")})
	equal(t, got.result(t)["isError"], any(true))
	contains(t, r.last("alice", "update_ticket", "denied"), "tickets:write")
	r.silent("previewed")
}

func TestAChangeIsBoundToTheUserWhoseTokenProposedIt(t *testing.T) {
	r := newRig(t, "")
	writer := token(alice, readWrite)
	isError, text := r.call(writer, "update_ticket", dryRun)
	equal(t, isError, false)
	var preview struct {
		ID string `json:"change_id"`
	}
	if err := json.Unmarshal([]byte(text), &preview); err != nil {
		t.Fatal(err)
	}
	approval, err := service.Approve(context.Background(), r.state, preview.ID, "operator", r.policy.Limits, now)
	if err != nil {
		t.Fatal(err)
	}
	commit := map[string]any{"mode": "commit", "change_id": preview.ID, "approval_token": approval}
	for _, subject := range []string{bob, "00u-stranger"} {
		isError, _ = r.call(token(subject, readWrite), "update_ticket", commit)
		equal(t, isError, true)
	}
	isError, text = r.call(writer, "update_ticket", commit)
	if isError {
		t.Fatal(text)
	}
	r.last("alice", "update_ticket", "committed")
}

// --- programs ----------------------------------------------------------------------

const robotScope = `
[users.robot]
subject = "` + robot + `"
tools = ["get_ticket", "update_ticket"]
assignment_groups = ["Service Desk"]
may_add_work_notes = true
`

func TestAProgramsTokenIsRecognised(t *testing.T) {
	r := newRig(t, robotScope+"service = true\n")
	person := newRig(t, robotScope)
	for name, c := range map[string]struct {
		claims  claims
		machine bool
	}{
		"RFC 9068": {claims{"sub": robot, "client_id": robot}, true},
		"Entra":    {claims{"sub": robot, "client_id": nil, "azp": "app-1", "idtyp": "app"}, true},
		"Auth0":    {claims{"sub": robot, "client_id": nil, "azp": "c1", "gty": "client-credentials"}, true},
		"Okta":     {claims{"sub": robot, "client_id": nil, "cid": robot}, true},
		"Entra v1": {claims{"sub": robot, "client_id": nil, "appid": robot}, true},
		"a person": {claims{"sub": robot, "client_id": "agent-client"}, false},
		"unsaid":   {claims{"sub": robot, "client_id": nil}, false},
	} {
		t.Run(name, func(t *testing.T) {
			bearer := signed(with(c.claims))
			if isError, text := r.call(bearer, "get_ticket", map[string]any{"number": "INC0010001"}); isError {
				t.Fatal(text)
			}
			// Where the scope file takes it for a person, a program can do nothing.
			isError, _ := person.call(bearer, "get_ticket", map[string]any{"number": "INC0010001"})
			equal(t, isError, c.machine)
			if c.machine {
				person.last("unmarked-service:robot", "get_ticket", "denied")
			}
		})
	}
}

func TestAProgramsChangeWaitsForAPersonThoughApprovalIsAutomatic(t *testing.T) {
	r := newRig(t, robotScope+"service = true\n")
	r.policy.Approvals.LowRiskPriorities = []string{"1 - Critical", "2 - High", "3 - Moderate", "4 - Low"}
	if _, err := r.state.SetSetting("auto_approve", "on"); err != nil {
		t.Fatal(err)
	}
	isError, text := r.call(signed(with(claims{"sub": robot, "client_id": robot, "scope": readWrite})), "update_ticket", dryRun)
	equal(t, isError, false)
	contains(t, text, `"risk":"low"`, `"written":false`)
	if strings.Contains(text, "approval_token\":") {
		t.Fatal(text)
	}
}

// --- transport ---------------------------------------------------------------------

func TestForeignHostsAndOriginsAreRefused(t *testing.T) {
	r := newRig(t, "")
	for _, c := range []struct {
		name, value string
		status      int
	}{
		{"Host", "evil.example.test", 421},
		{"Host", "127.0.0.1.evil.example.test:8000", 421},
		{"Host", "127.0.0.1:8000@evil.example.test", 421},
		{"Host", "LOCALHOST:9", 200},
		{"Origin", "https://evil.example.test", 403},
		{"Origin", "null", 403},
		{"Origin", "http://127.0.0.1:80x", 403},
		{"Origin", "http://localhost.evil.example.test:80", 403},
		{"Origin", "http://localhost:3000\nhttps://evil.example.test", 403},
		{"Origin", "http://localhost:3000", 200},
	} {
		got := r.post("tools/list", map[string]any{}, token(alice, "tickets:read"), map[string]string{c.name: c.value})
		if got.status != c.status {
			t.Errorf("%s %s: %d %s", c.name, c.value, got.status, got.body)
		}
	}
}

func TestOnlyPostIsServed(t *testing.T) {
	r := newRig(t, "")
	for _, method := range []string{"GET", "DELETE", "PUT"} {
		for _, version := range []string{"2025-06-18", "2026-07-28"} {
			got := r.send(method, "/mcp", "", map[string]string{"Authorization": "Bearer " + token(alice, "tickets:read"),
				"Mcp-Protocol-Version": version, "Accept": "text/event-stream"})
			equal(t, got.status, 405)
			equal(t, got.header.Get("Allow"), "POST")
		}
	}
}

func TestHeadersThatDisagreeWithTheBodyAreRefused(t *testing.T) {
	r := newRig(t, "")
	params := map[string]any{"name": "update_ticket", "arguments": dryRun}
	for _, extra := range []map[string]string{
		{"Mcp-Name": "get_ticket"}, {"Mcp-Name": ""}, {"Mcp-Name": "=?base64?!!?="},
		{"Mcp-Method": "tools/list"}, {"Mcp-Method": ""}, {"Mcp-Protocol-Version": "2027-01-01"},
		{"Mcp-Name": "update_ticket\nget_ticket"}, {"Mcp-Protocol-Version": "2026-07-28\n2026-07-28"},
	} {
		got := r.post("tools/call", params, token(alice, readWrite), extra)
		equal(t, got.status, 400)
		contains(t, got.body, "-32020")
		contains(t, r.last("alice", "update_ticket", "denied"), "refused before reaching a tool: ")
	}
	equal(t, len(r.audit()), 8) // once each
	r.silent("previewed")
	encoded := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("update_ticket")) + "?="
	r.post("tools/call", params, token(alice, readWrite), map[string]string{"Mcp-Name": encoded}).result(t)
}

func TestACallThatIsNotAWellFormedRequestIsLogged(t *testing.T) {
	r := newRig(t, "")
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		header := map[string]string{"Content-Type": "application/json", "Accept": "application/json",
			"Mcp-Protocol-Version": version, "Authorization": "Bearer " + token(alice, "tickets:read")}
		for _, body := range []string{
			`{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{}}}`,
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{"x":"\ud800"}}}`,
		} {
			before := len(r.audit())
			equal(t, r.send("POST", "/mcp", body, header).status, 400)
			contains(t, r.last("alice", "get_ticket", "denied"), "refused before reaching a tool: ")
			equal(t, len(r.audit()), before+1)
		}
		before := len(r.audit())
		equal(t, r.send("POST", "/mcp", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, header).status, 400)
		equal(t, len(r.audit()), before) // not a call
	}
}

// in is text in UTF-16 or UTF-32, as Python's codecs of these names write it.
func in(encoding, text string) string {
	var out []byte
	order := binary.AppendByteOrder(binary.LittleEndian)
	if strings.HasSuffix(encoding, "-be") {
		order = binary.BigEndian
	}
	switch encoding {
	case "utf-8-sig":
		return "\ufeff" + text
	case "utf-16":
		out = []byte{0xFF, 0xFE}
	case "utf-32":
		out = []byte{0xFF, 0xFE, 0, 0}
	}
	if strings.HasPrefix(encoding, "utf-16") {
		for _, unit := range utf16.Encode([]rune(text)) {
			out = order.AppendUint16(out, unit)
		}
		return string(out)
	}
	for _, char := range text {
		out = order.AppendUint32(out, uint32(char))
	}
	return string(out)
}

func TestOnlyUTF8IsServedAndACallInAnotherEncodingIsLogged(t *testing.T) {
	r := newRig(t, "")
	call := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_ticket","arguments":{"number":"INC0010001"}}}`
	enveloped := strings.Replace(call, `"arguments"`, `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",`+
		`"io.modelcontextprotocol/clientCapabilities":{}},"arguments"`, 1)
	bearer := "Bearer " + token(alice, "tickets:read")
	for _, c := range []struct {
		body   string
		header map[string]string
	}{
		{call, map[string]string{}},
		{enveloped, map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "get_ticket"}},
	} {
		header := map[string]string{"Content-Type": "application/json", "Accept": "application/json", "Authorization": bearer}
		maps.Copy(header, c.header)
		r.send("POST", "/mcp", c.body, header).result(t) // as UTF-8 it is served
		for _, encoding := range []string{"utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"} {
			before := len(r.audit())
			got := r.send("POST", "/mcp", in(encoding, c.body), header)
			if got.status != 400 || !strings.Contains(got.body, `"id":7`) || !strings.Contains(got.body, "Parse error") {
				t.Fatalf("%s: %d %s", encoding, got.status, got.body)
			}
			equal(t, r.last("alice", "get_ticket", "denied"), "refused before reaching a tool: Parse error")
			equal(t, len(r.audit()), before+1)
			// Not a call: answered with its id, and not logged.
			got = r.send("POST", "/mcp", in(encoding, `{"jsonrpc":"2.0","id":"p","method":"ping"}`), header)
			equal(t, got.status, 400)
			contains(t, got.body, `"id":"p"`)
			equal(t, len(r.audit()), before+1)
		}
	}
}

func TestEveryRequestIsLoggedWithoutItsToken(t *testing.T) {
	r := newRig(t, "")
	bearer := token(alice, "tickets:read")
	r.post("tools/list", map[string]any{}, bearer, nil).result(t)
	equal(t, r.post("tools/list", map[string]any{}, "not-a-token", nil).status, 401)
	equal(t, r.send("GET", "/nothing%0Alevel=ERROR%20msg=forged?secret=1", "", nil).status, 404)
	// A token of nobody's: rightly signed, for a subject that is not in the scope file.
	const stranger = "00u-stranger-4c1d"
	_, said := r.call(token(stranger, "tickets:read"), "get_ticket", map[string]any{"number": "INC0010001"})
	contains(t, said, "not permitted")
	equal(t, r.audit()[0].User, "unmapped:"+stranger)
	// A method and a path as long as a client likes.
	equal(t, r.send("BREW"+strings.Repeat("W", 5000), "/"+strings.Repeat("a", 5000), "", nil).status, 404)
	wanted := []string{
		`msg=request method=POST path=/mcp status=200 user=alice `,
		`msg=request method=POST path=/mcp status=401 user="" `,
		`msg=request method=GET path="/nothing\nlevel=ERROR msg=forged" status=404 `,
		`msg=request method=POST path=/mcp status=200 user=unmapped `,
		`msg=request method=OTHER path=/` + strings.Repeat("a", 199) + ` status=404 `,
	}
	var text string
	for tries := 0; ; tries++ { // a line is written once its request has been answered
		text = r.logs.String()
		if !slices.ContainsFunc(wanted, func(line string) bool { return !strings.Contains(text, line) }) {
			break
		}
		if tries == 200 {
			t.Fatalf("not all of %q are in the log:\n%s", wanted, text)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, hidden := range []string{bearer, "not-a-token", "secret", stranger, "BREW"} {
		if strings.Contains(text, hidden) {
			t.Fatalf("%q is in the log:\n%s", hidden, text)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.HasPrefix(line, "time=") {
			t.Fatalf("a line the server did not start: %q", line)
		}
		if len(line) > 600 {
			t.Fatalf("a line of %d characters: %q", len(line), line)
		}
	}
}

// raw sends text to the server as it is, and returns what comes back before the server
// closes the connection.
func raw(t *testing.T, address, text string) string {
	t.Helper()
	connection := must(net.Dial("tcp", address))
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
	must(io.WriteString(connection, text))
	answer, err := io.ReadAll(connection)
	if err != nil {
		t.Fatalf("the server kept the connection: %v", err)
	}
	return string(answer)
}

func TestAClientThatIsTooSlowIsToldSoAndThenLetGo(t *testing.T) {
	r := newRig(t, "")
	server := remote.NewServer(r.handler)
	server.ReadHeaderTimeout, server.ReadTimeout = 100*time.Millisecond, 200*time.Millisecond
	front := httptest.NewUnstartedServer(nil)
	front.Config = server
	front.Start()
	defer front.Close()
	address := front.Listener.Addr().String()
	head := "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nContent-Type: application/json\r\n" +
		"Accept: application/json\r\nContent-Length: 500\r\n"
	bearer := "Authorization: Bearer " + token(alice, "tickets:read") + "\r\n"

	// The body never comes in full. Who sent it is known, so it is told.
	answer := raw(t, address, head+bearer+"\r\n{\"jsonrpc\":")
	contains(t, answer, "HTTP/1.1 408 Request Timeout", "Connection: close", "\r\n\r\nRequest Timeout")
	// Without a token nothing of the body is waited for.
	contains(t, raw(t, address, head+"\r\n{"), "HTTP/1.1 401 Unauthorized")
	// The headers never end. There is no request to answer.
	equal(t, raw(t, address, head), "")
}

// settled waits, for no longer than wait, until no more goroutines run than atMost, and
// returns how many do.
func settled(atMost int, wait time.Duration) int {
	var running int
	for range int(wait / (10 * time.Millisecond)) {
		http.DefaultTransport.(*http.Transport).CloseIdleConnections()
		if running = runtime.NumGoroutine(); running <= atMost {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return running
}

func TestNothingIsLeftRunningAfterRequestsThatWentWrong(t *testing.T) {
	r := newRig(t, "")
	bearer := token(alice, "tickets:read")
	header := map[string]string{"Content-Type": "application/json", "Accept": "application/json",
		"Authorization": "Bearer " + bearer}
	listen := `{"jsonrpc":"2.0","id":"s","method":"subscriptions/listen","params":{"notifications":{},` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	address := r.Listener.Addr().String()
	round := func() {
		r.post("tools/list", map[string]any{}, bearer, nil).result(t)
		equal(t, r.post("tools/list", map[string]any{}, "not-a-token", nil).status, 401)
		equal(t, r.send("POST", "/mcp", strings.Repeat(" ", 4<<20+1), header).status, 413)
		equal(t, r.send("POST", "/mcp", "{", header).status, 400)
		// A client that leaves in the middle of its request.
		gone := must(net.Dial("tcp", address))
		must(io.WriteString(gone, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nContent-Type: application/json\r\n"+
			"Accept: application/json\r\nAuthorization: Bearer "+bearer+"\r\nContent-Length: 500\r\n\r\n{"))
		_ = gone.Close()
		// And one that leaves a subscription without a word.
		listener := must(net.Dial("tcp", address))
		must(fmt.Fprintf(listener, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nContent-Type: application/json\r\n"+
			"Accept: application/json, text/event-stream\r\nMcp-Protocol-Version: 2026-07-28\r\n"+
			"Mcp-Method: subscriptions/listen\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s",
			bearer, len(listen), listen))
		_ = listener.SetReadDeadline(time.Now().Add(10 * time.Second))
		begun := make([]byte, 512)
		contains(t, string(begun[:must(listener.Read(begun))]), "text/event-stream")
		_ = listener.Close()
	}
	round() // what is started once and kept, as the connection to the issuer, is not counted
	before := settled(0, time.Second)
	for range 5 {
		round()
	}
	if after := settled(before, 15*time.Second); after > before {
		buffer := make([]byte, 1<<20)
		t.Fatalf("%d goroutines were running before, and %d after:\n%s", before, after, buffer[:runtime.Stack(buffer, true)])
	}
}

func TestABodyThatIsTooLongIsRefused(t *testing.T) {
	r := newRig(t, "")
	header := map[string]string{"Content-Type": "application/json", "Accept": "application/json",
		"Authorization": "Bearer " + token(alice, "tickets:read")}
	equal(t, r.send("POST", "/mcp", strings.Repeat(" ", 4<<20+1), header).status, 413)
	equal(t, r.send("POST", "/mcp", strings.Repeat(" ", 4<<20), header).status, 400)
	// One that does not say how long it is.
	request := must(http.NewRequest("POST", r.URL+"/mcp", io.MultiReader(bytes.NewReader(make([]byte, 4<<20+1)))))
	for name, value := range header {
		request.Header.Set(name, value)
	}
	response := must(http.DefaultClient.Do(request))
	defer func() { _ = response.Body.Close() }()
	equal(t, response.StatusCode, 413)
}

func TestASubscriptionStaysOpenPastTheTimeToReadARequest(t *testing.T) {
	r := newRig(t, "")
	server := remote.NewServer(r.handler)
	server.ReadTimeout = 100 * time.Millisecond
	front := httptest.NewUnstartedServer(nil)
	front.Config = server
	front.Start()
	defer front.Close()
	body := `{"jsonrpc":"2.0","id":"s","method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	request := must(http.NewRequest("POST", front.URL+"/mcp", strings.NewReader(body)))
	for name, value := range map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "subscriptions/listen",
		"Authorization": "Bearer " + token(alice, "tickets:read")} {
		request.Header.Set(name, value)
	}
	response := must(http.DefaultClient.Do(request))
	defer func() { _ = response.Body.Close() }()
	equal(t, response.Header.Get("Content-Type"), "text/event-stream")
	buffer := make([]byte, 1024)
	n := must(response.Body.Read(buffer))
	contains(t, string(buffer[:n]), "event: message\r\ndata: ", "notifications/subscriptions/acknowledged")
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, response.Body); close(ended) }()
	select {
	case <-ended:
		t.Fatal("the stream was cut")
	case <-time.After(400 * time.Millisecond):
	}
	r.handler.Close() // the server is stopping
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived the server")
	}
}

func TestSixteenSessionsAtOnceKeepOneUnbrokenAuditChain(t *testing.T) {
	r := newRig(t, "")
	r.policy.Limits.CallsPerMinute, r.policy.Limits.AllUsersCallsPerMinute = 10_000, 10_000
	bearers := []string{token(alice, "tickets:read"), token(bob, "tickets:read")}
	var group sync.WaitGroup
	for session := range 16 {
		group.Go(func() {
			for range 10 {
				if isError, text := r.call(bearers[session%2], "search_tickets", map[string]any{"text": "vpn"}); isError {
					t.Error(text)
				}
			}
		})
	}
	group.Wait()
	equal(t, len(r.audit()), 160) // which also checks the chain
}

// --- configuration -----------------------------------------------------------------

func TestUnsafeConfigurationIsRefused(t *testing.T) {
	good := remote.Config{PublicURL: "https://mcp.example.test/mcp", Issuer: issuer, JWKSURL: issuer + "/keys"}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		change func(*remote.Config)
		say    string
	}{
		{func(c *remote.Config) { c.PublicURL = "http://mcp.example.test/mcp" }, "https"},
		{func(c *remote.Config) { c.PublicURL = "ftp://mcp.example.test/mcp" }, "http or https URL"},
		{func(c *remote.Config) { c.PublicURL = "https:///mcp" }, "http or https URL"},
		{func(c *remote.Config) { c.PublicURL = "https://mcp.example.test/api" }, "end in /mcp"},
		{func(c *remote.Config) { c.PublicURL = "https://mcp.example.test/mcp?x=1" }, "query"},
		{func(c *remote.Config) { c.PublicURL = "https://mcp.example.test/mcp#x" }, "query"},
		{func(c *remote.Config) { c.PublicURL = "https://mcp.example.test/mcp?" }, "query"},
		{func(c *remote.Config) { c.PublicURL = "https://mcp.example.test/mcp#" }, "query"},
		{func(c *remote.Config) { c.PublicURL = "https://someone@mcp.example.test/mcp" }, "user name"},
		{func(c *remote.Config) { c.Issuer = "http://idp.example.test" }, "issuer must use https"},
		{func(c *remote.Config) { c.JWKSURL = "http://idp.example.test/keys" }, "JWKS URL must use https"},
		{func(c *remote.Config) { c.JWKSURL = "http://localhost.example.test/keys" }, "JWKS URL must use https"},
		{func(c *remote.Config) { c.Algorithms = []string{"HS256"} }, "asymmetric"},
		{func(c *remote.Config) { c.Algorithms = []string{"RS256", "none"} }, "asymmetric"},
		{func(c *remote.Config) { c.AllowedOrigins = []string{"https://app.example.test/path"} }, "scheme and host"},
		{func(c *remote.Config) { c.AllowedOrigins = []string{"*"} }, "scheme and host"},
	} {
		config := good
		c.change(&config)
		err := config.Check()
		if err == nil {
			t.Fatalf("accepted, want %q", c.say)
		}
		contains(t, err.Error(), c.say)
	}
}

func TestAPublicDeploymentChecksItsOwnHostAndOrigin(t *testing.T) {
	config := remote.Config{PublicURL: "https://MCP.example.test/mcp", Issuer: issuer, JWKSURL: issuer + "/keys",
		AllowedOrigins: []string{"https://app.example.test"}}
	hosts, origins := config.Allowed()
	equal(t, fmt.Sprint(hosts), "[mcp.example.test]")
	equal(t, fmt.Sprint(origins), "[https://app.example.test https://mcp.example.test]")
}

// --- each person's own account in the ticketing system ---------------------------------

// serviceNow is a stand-in instance that keeps who each request came from.
type serviceNow struct {
	mu      sync.Mutex
	from    []string // "exchange <user>", or the Authorization of a table's request
	limited string   // the token whose requests are answered with a 429
}

func (s *serviceNow) RoundTrip(request *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	answer := func(status int, body string, header http.Header) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	}
	if request.URL.Path == "/oauth_token.do" {
		form := must(io.ReadAll(request.Body))
		assertion := must(jose.ParseSignedCompact(must(neturl.ParseQuery(string(form))).Get("assertion"),
			[]jose.SignatureAlgorithm{jose.RS256}))
		var claims struct{ Sub string }
		if err := json.Unmarshal(must(assertion.Verify(key.Public())), &claims); err != nil {
			return nil, err
		}
		s.from = append(s.from, "exchange "+claims.Sub)
		return answer(200, `{"access_token":"tok-`+claims.Sub+`","token_type":"Bearer","expires_in":1800}`, nil)
	}
	sender := request.Header.Get("Authorization")
	s.from = append(s.from, sender)
	if s.limited != "" && sender == "Bearer "+s.limited {
		return answer(429, "", http.Header{"Retry-After": {"120"}})
	}
	return answer(200, `{"result":[{"number":"INC0010001","sys_id":"abc123","short_description":"Wi-Fi down",`+
		`"state":"New","assignment_group":"Service Desk","priority":"3 - Moderate","sys_mod_count":"4"}]}`, nil)
}

func (s *serviceNow) seen() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.from, ", ")
}

func (s *serviceNow) limit(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.limited = token
}

func TestWithAnAccountForEachPersonACallIsMadeAsWhoeverItsTokenIsFor(t *testing.T) {
	stand := &serviceNow{}
	everyone := must(servicenow.NewPerUser("https://dev00000.service-now.com", "client-0001", "not-a-real-secret", key, "key-1",
		map[string]string{"alice": "alice.smith@example.com", "bob": "bob.jones@example.com"},
		servicenow.Options{Transport: stand}))
	r := newRigWith(t, "", func(config *remote.Config) { config.BackendFor = everyone.For })
	number := map[string]any{"number": "INC0010001"}
	read := func(subject string) (bool, string) {
		t.Helper()
		return r.call(token(subject, "tickets:read"), "get_ticket", number)
	}
	for _, subject := range []string{alice, bob, alice} {
		if isError, text := read(subject); isError || !strings.Contains(text, "Wi-Fi down") {
			t.Fatal(text)
		}
	}
	const asAlice, asBob = "Bearer tok-alice.smith@example.com", "Bearer tok-bob.jones@example.com"
	sent := "exchange alice.smith@example.com, " + asAlice + ", exchange bob.jones@example.com, " + asBob + ", " + asAlice
	equal(t, stand.seen(), sent)
	// A token that is nobody's reaches the instance as nobody: not at all.
	if isError, _ := read("00u-stranger"); !isError {
		t.Fatal("a stranger was served")
	}
	equal(t, stand.seen(), sent)
	// When the instance tells one person to slow down, that person waits and no other.
	stand.limit("tok-alice.smith@example.com")
	isError, text := read(alice)
	equal(t, isError, true)
	contains(t, text, "try again in 120 seconds")
	for hold, want := range map[string]bool{"account:user:alice": true, "account:user:bob": false, "account:shared": false} {
		_, held, err := r.state.HeldUntil(hold)
		if err != nil || held != want {
			t.Fatalf("%s held: %v (%v)", hold, held, err)
		}
	}
	if isError, text := read(bob); isError {
		t.Fatal(text)
	}
	sent += ", " + asAlice + ", " + asBob
	equal(t, stand.seen(), sent)
	if isError, _ := read(alice); !isError {
		t.Fatal("a held account was used")
	}
	equal(t, stand.seen(), sent)
}

// A body of 2026-07-28 that this server could only read in part is not read at all. The
// Python server took these, so no recording has them.
func TestABodyThatCannotBeReadWholeIsRefusedAndLogged(t *testing.T) {
	r := newRig(t, "")
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	deep := strings.Repeat("[", 250) + strings.Repeat("]", 250)
	digits := strings.Repeat("9", 5000)
	header := func(method string) map[string]string {
		of := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
			"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": method, "Authorization": "Bearer " + token(alice, readWrite)}
		if method == "tools/call" {
			of["Mcp-Name"] = "get_ticket"
		}
		return of
	}
	call := func(arguments string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{` + arguments + `},` + meta + `}}`
	}
	if got := r.send("POST", "/mcp", call(`"number":"INC0010001"`), header("tools/call")); got.status != 200 {
		t.Fatal("the same request with nothing wrong:", got)
	}
	logged := len(r.audit())
	for name, arguments := range map[string]string{
		"half a pair":              `"number":"\ud800"`,
		"half a pair in a name":    `"number":"INC0010001","\udc00":1`,
		"the halves the other way": `"number":"\udc00\ud800"`,
		"nested too deep":          `"number":"x","x":` + deep,
		"a fraction too long":      `"number":` + digits + `.5`,
		"an exponent too long":     `"number":` + digits + `e1`,
	} {
		got := r.send("POST", "/mcp", call(arguments), header("tools/call"))
		if got.status != 400 || !strings.Contains(got.body, `"code":-32700`) {
			t.Errorf("%s: %d %.200s", name, got.status, got.body)
		}
		if logged++; len(r.audit()) != logged {
			t.Fatalf("%s: %d entries, want %d", name, len(r.audit()), logged)
		}
		if detail := r.last("alice", "get_ticket", "denied"); detail != "refused before reaching a tool: Parse error" {
			t.Errorf("%s: %s", name, detail)
		}
	}
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"\ud800",` + meta + `}}`
	if got := r.send("POST", "/mcp", ping, header("ping")); got.status != 400 || !strings.Contains(got.body, `"code":-32700`) || len(r.audit()) != logged {
		t.Errorf("a ping: %d %.200s, %d entries", got.status, got.body, len(r.audit()))
	}
}

// As in the Python server. Two keys with one id are the issuer's mistake, and the answer
// must not depend on the order of a map.
func TestTheFirstOfTwoKeysWithOneIdCounts(t *testing.T) {
	keys, _ := steppedKeys(t, newIssuer(t, public("k1", key), public("k1", otherKey)))
	found, err := keys.Find("k1")
	if err != nil || !key.PublicKey.Equal(found.Public) {
		t.Errorf("another key: %v", err)
	}
}
