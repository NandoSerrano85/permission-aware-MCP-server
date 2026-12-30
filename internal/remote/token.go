package remote

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// The clocks of the issuer and of this server may differ by this many seconds when a token
// says from when it is valid. It is never accepted past its expiry.
const leeway = 30

// token is what an access token that passed every check says.
type token struct {
	subject string
	scopes  []string
	machine bool   // issued to a program for itself, with no person
	client  string // the client it was issued to, or "unknown"
	issued  float64
	party   any // its azp as it is, or nil
}

func (t token) has(scope string) bool { return slices.Contains(t.scopes, scope) }

// verifier checks JWT access tokens (RFC 9068).
type verifier struct {
	issuer, audience string
	algorithms       []jose.SignatureAlgorithm
	find             func(kid string) (Key, error)
	clock            service.Clock
}

// IDTokens returns what checks the ID tokens issued to one client of the authorization
// server, and says who each is about. An ID token is for the client that asked for it, and
// not for this server's API. One made before asked, when the person was asked, is an answer
// to something else.
func (c Config) IDTokens(clientID string, clock service.Clock) func(text string, asked float64) (subject string, err error) {
	v := verifier{issuer: c.Issuer, audience: clientID, clock: clock, find: NewKeys(c.JWKSURL, time.Now).Find,
		algorithms: c.signatures()}
	return func(text string, asked float64) (string, error) {
		made, err := v.verify(text)
		switch {
		case err != nil:
			return "", err
		case made.issued < math.Floor(asked)-leeway: // it is in whole seconds
			return "", errors.New("it was issued before the person was asked")
		case made.party != nil && made.party != clientID: // OpenID Connect Core, section 3.1.3.7
			return "", errors.New("it was issued to another client")
		}
		return made.subject, nil
	}
}

// verify checks a token's signature first, and only then reads what it claims.
func (v verifier) verify(text string) (token, error) {
	signed, err := jose.ParseSignedCompact(text, v.algorithms)
	if err != nil {
		var algorithm *jose.ErrUnexpectedSignatureAlgorithm
		if errors.As(err, &algorithm) {
			return token{}, errors.New("its signing algorithm is not allowed")
		}
		return token{}, errors.New("it is not a signed token")
	}
	header := signed.Signatures[0].Protected
	// Extensions that change what is signed or must be understood. An access token has none.
	for _, name := range []jose.HeaderKey{"crit", "b64"} {
		if _, found := header.ExtraHeaders[name]; found {
			return token{}, errors.New("its header has an extension that is not supported")
		}
	}
	if header.KeyID == "" {
		return token{}, errors.New("it names no key")
	}
	key, err := v.find(header.KeyID)
	if err != nil {
		return token{}, err
	}
	if key.Algorithm != "" && key.Algorithm != header.Algorithm {
		return token{}, errors.New("its key is for another algorithm")
	}
	// A key of another kind than the algorithm's, as an RSA key for ES256, verifies nothing.
	payload, err := signed.Verify(key.Public)
	if err != nil {
		return token{}, errors.New("its signature is wrong")
	}
	value, err := domain.Decode(payload)
	claims, isObject := value.(domain.Object)
	if err != nil || !isObject || domain.LoneSurrogate(payload) {
		return token{}, errors.New("its claims are not a JSON object")
	}
	return v.check(claims)
}

func (v verifier) check(claims domain.Object) (token, error) {
	refuse := func(why string) (token, error) { return token{}, errors.New(why) }
	now := v.clock()
	issued, ok := seconds(claims, "iat")
	if !ok || issued > now+leeway {
		return refuse("it does not say when it was issued, or that is still to come")
	}
	if _, given := claims.Get("nbf"); given {
		if from, ok := seconds(claims, "nbf"); !ok || from > now+leeway {
			return refuse("it is not valid yet")
		}
	}
	if until, ok := seconds(claims, "exp"); !ok || until < math.Floor(now) {
		return refuse("it has expired, or does not say when it does")
	}
	if issuer, _ := claims.Get("iss"); issuer != v.issuer {
		return refuse("another issuer made it")
	}
	if audience, _ := claims.Get("aud"); !isFor(audience, v.audience) {
		return refuse("it was issued for another server")
	}
	if id, given := claims.Get("jti"); given {
		if _, isText := id.(string); !isText {
			return refuse("its id is not text")
		}
	}
	subject := claimed(claims, "sub")
	if subject == "" {
		return refuse("it has no subject")
	}
	client := issuedTo(claims)
	party, _ := claims.Get("azp")
	made := token{subject: subject, scopes: scopes(claims), machine: isMachine(claims, subject, client), client: client,
		issued: issued, party: party}
	if client == "" {
		made.client = "unknown"
	}
	return made, nil
}

// claimed is a claim that must be text, or "".
func claimed(claims domain.Object, name string) string {
	value, _ := claims.Get(name)
	text, _ := value.(string)
	return text
}

// seconds is a claim that holds a time in seconds since 1970, without any fraction.
func seconds(claims domain.Object, name string) (float64, bool) {
	value, _ := claims.Get(name)
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	at, err := strconv.ParseFloat(string(number), 64)
	return math.Trunc(at), err == nil
}

// isFor reports whether an audience, one or a list, names this server exactly.
func isFor(audience any, server string) bool {
	if list, isList := audience.([]any); isList {
		for _, item := range list {
			if _, isText := item.(string); !isText {
				return false
			}
		}
		return slices.Contains(list, any(server))
	}
	return audience == server
}

// issuedTo is the client a token was issued to, or "": client_id (RFC 9068), azp (Auth0,
// Entra and Keycloak), cid (Okta) or appid (Entra's older tokens).
func issuedTo(claims domain.Object) string {
	for _, name := range []string{"client_id", "azp", "cid", "appid"} {
		if client := claimed(claims, name); client != "" {
			return client
		}
	}
	return ""
}

// isMachine reports a token that says it was issued to a program for itself: its subject is
// the client it was issued to (RFC 9068), or Entra's idtyp or Auth0's gty says so. Not every
// authorization server says, so this is a backstop to `service = true` in the scope file.
func isMachine(claims domain.Object, subject, client string) bool {
	return subject == client || claimed(claims, "idtyp") == "app" || claimed(claims, "gty") == "client-credentials"
}

// scopes come from scope, words in one text (RFC 9068), or from scp, a list as Entra and
// Okta send it.
func scopes(claims domain.Object) []string {
	raw, given := claims.Get("scope")
	if !given {
		raw, _ = claims.Get("scp")
	}
	if text, isText := raw.(string); isText {
		return domain.Words(text)
	}
	var found []string
	list, _ := raw.([]any)
	for _, item := range list {
		if text, isText := item.(string); isText && text != "" {
			found = append(found, text)
		}
	}
	return found
}
