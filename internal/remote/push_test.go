package remote_test

// The remote server's part in approval by push: whose ID tokens are believed, what the
// approval page says of a change that a push released, and a commit over HTTP.

import (
	"context"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const pushClient = "ticket-mcp-push"

// idToken is an ID token as the identity provider gives this server's push client.
func idToken(changes claims) string {
	all := with(claims{"aud": pushClient, "sub": carol, "scope": nil, "client_id": nil})
	for name, value := range changes {
		if all[name] = value; value == nil {
			delete(all, name)
		}
	}
	return signed(all)
}

func TestOnlyAValidIDTokenForThePushClientIsBelieved(t *testing.T) {
	keys := newIssuer(t, public("k1", key))
	config := remote.Config{PublicURL: publicURL, Issuer: issuer, JWKSURL: keys.URL}
	verify, asked := config.IDTokens(pushClient, now), math.Floor(now())+0.9
	for name, text := range map[string]string{
		"ordinary": idToken(nil), "among other audiences": idToken(claims{"aud": []string{"x", pushClient}}),
		"with a nonce":              idToken(claims{"nonce": "n", "auth_time": 1, "azp": pushClient}),
		"by a clock that is behind": idToken(claims{"iat": int(asked) - 30}),
	} {
		if subject, err := verify(text, asked); err != nil || subject != carol {
			t.Errorf("%s: %q, %v", name, subject, err)
		}
	}
	ago := now() - 600
	for name, text := range map[string]string{
		"nothing":                  "",
		"not a token":              "id-token-carol",
		"for this server's API":    idToken(claims{"aud": publicURL}),
		"for no audience":          idToken(claims{"aud": nil}),
		"for the page's client":    idToken(claims{"aud": pageClient}),
		"of another issuer":        idToken(claims{"iss": "https://other.example.test"}),
		"expired":                  idToken(claims{"iat": int(ago), "exp": int(ago) + 300}),
		"with no end":              idToken(claims{"exp": nil}),
		"with no beginning":        idToken(claims{"iat": nil}),
		"about nobody":             idToken(claims{"sub": nil}),
		"about an empty name":      idToken(claims{"sub": ""}),
		"signed by another":        sign(with(claims{"aud": pushClient, "sub": carol}), jose.RS256, "k1", otherKey),
		"with a key not there":     sign(with(claims{"aud": pushClient, "sub": carol}), jose.RS256, "k2", key),
		"signed by our secret":     sign(with(claims{"aud": pushClient, "sub": carol}), jose.HS256, "k1", []byte(strings.Repeat("s", 32))),
		"not signed":               unsigned(with(claims{"aud": pushClient, "sub": carol})),
		"made before the question": idToken(claims{"iat": int(asked) - 31}),
		"given to another client":  idToken(claims{"aud": []string{pushClient, pageClient}, "azp": pageClient}),
		"given to nobody that is":  idToken(claims{"azp": 7}),
		"with another algorithm":   sign(with(claims{"aud": pushClient, "sub": carol}), jose.RS512, "k1", key),
	} {
		if subject, err := verify(text, asked); err == nil || subject != "" {
			t.Errorf("%s: believed to be %q", name, subject)
		} else if text != "" && strings.Contains(err.Error(), text) {
			t.Errorf("%s: the refusal holds the token", name)
		}
	}
	// An ID token opens nothing here: it is for the push client.
	r := newPageRig(t, "")
	if got, _ := r.page("GET", "/approve/api/overview", idToken(claims{"scope": approve, "client_id": pageClient}), ""); got.status != 401 {
		t.Errorf("the page answered an ID token with %d", got.status)
	}
}

// What the log says of a refused ID token holds no address, whatever became of the keys.
func TestKeysThatCannotBeFetchedAreNamedWithoutTheirAddress(t *testing.T) {
	keys := newIssuer(t, public("k1", key))
	keys.answer = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100") // and then no more: the answer is cut short
	}
	config := remote.Config{PublicURL: publicURL, Issuer: issuer, JWKSURL: keys.URL + "/secret-path"}
	_, short := config.IDTokens(pushClient, now)(idToken(nil), now())
	keys.Close()
	_, gone := config.IDTokens(pushClient, now)(idToken(nil), now())
	for _, err := range []error{short, gone} {
		if err == nil || !strings.Contains(err.Error(), "cannot fetch the issuer's keys: ") ||
			strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "secret-path") {
			t.Errorf("said %v", err)
		}
	}
}

// releasing is push approvals that send nothing, and release what a test releases.
type releasing struct{}

func (releasing) Send(domain.PendingChange) int       { return 1 }
func (releasing) ReleaseToken(changeID string) string { return "release of " + changeID }
func (r releasing) Released(p domain.PendingChange) bool {
	return p.TokenHash != nil && *p.TokenHash == domain.HashToken(r.ReleaseToken(p.ChangeID), p.Fingerprint)
}

func TestThePageSaysWhatAPushDid(t *testing.T) {
	r := newRigOf(t, operators, func(config *remote.Config, base *service.Config, _ *slog.Logger) {
		config.ApprovalClientID, base.Push = pageClient, releasing{}
	})
	view := func(change string) (status, byPush any) {
		t.Helper()
		_, shown := r.page("GET", changePath+change, operatorToken(carol), "")
		return shown["status"], shown["by_push"]
	}
	move := map[string]any{"number": "INC0010001", "state": "In Progress"}
	byPush, onThePage := r.preview(move), r.preview(move)
	if status, pushed := view(byPush); status != "awaiting approval" || pushed != false {
		t.Errorf("before: %v, %v", status, pushed)
	}
	stored := must(r.state.Pending(byPush))
	if err := service.ReleaseAsShown(context.Background(), r.state, byPush, "dana", stored.Fingerprint, r.policy.Limits, now, "push",
		releasing{}.ReleaseToken(byPush)); err != nil {
		t.Fatal(err)
	}
	r.approveShown(onThePage, carol)
	if status, pushed := view(byPush); status != "approved" || pushed != true {
		t.Errorf("released: %v, %v", status, pushed)
	}
	if status, pushed := view(onThePage); status != "approved" || pushed != false {
		t.Errorf("approved here: %v, %v", status, pushed)
	}
	// And over HTTP, only the released one is committed without a token.
	commit := func(change string) (bool, string) {
		return r.call(token(alice, readWrite), "update_ticket", map[string]any{"mode": "commit", "change_id": change})
	}
	if failed, said := commit(onThePage); !failed || !strings.Contains(said, "was not released by push") {
		t.Errorf("committed without its token: %s", said)
	}
	if failed, said := commit(byPush); failed {
		t.Error(said)
	}
}
