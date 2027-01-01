package servicenow

// Calling ServiceNow as each person, not as one shared integration account.
//
// ServiceNow's OAuth JWT bearer grant: the server signs a short JWT whose sub names a
// ServiceNow user, posts it to /oauth_token.do with the OAuth client's id and secret, and
// gets an access token for that user. ServiceNow checks the signature against the
// certificate its admin registered for the key id, and matches sub against the user field
// the admin chose (user name or email). Every call then runs with that user's roles and
// ACLs, and the ticket's history names that user.
//
// The grant issues no refresh token, so a new JWT is exchanged when the access token is
// about to expire, or once after ServiceNow refuses one.
//
// The private key, the client secret and the tokens are in no log line, no error and
// nothing a value of this file prints as.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const (
	grantType        = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	assertionSeconds = 300
	// A new token is exchanged this long before the current one expires.
	earlySeconds = 60
	tokenPath    = "/oauth_token.do"
	// The longest key file read. A 16384-bit RSA key in PEM is under 13,000 bytes.
	longestKeyFile = 64 << 10
	// The longest answer read from the token endpoint. One is a few hundred bytes.
	longestToken = 64 << 10
)

const unexpectedToken = ports.BackendError("ticketing system returned an unexpected token response")

// LoadSigningKey reads the RSA private key the server signs its JWTs with. The file must
// be readable by its owner alone, and hold an unencrypted RSA private key in PEM form, of
// 2048 bits or more.
func LoadSigningKey(path string) (*rsa.PrivateKey, error) {
	if path == "" {
		return nil, ports.BackendError("SERVICENOW_JWT_KEY_FILE must name the server's private key file")
	}
	unreadable := ports.BackendError("SERVICENOW_JWT_KEY_FILE cannot be read")
	file, err := os.Open(path)
	if err != nil {
		return nil, unreadable
	}
	defer func() { _ = file.Close() }()
	// The file that was opened is the one that is checked and read, whatever its name
	// comes to point at meanwhile.
	about, err := file.Stat()
	if err != nil || !about.Mode().IsRegular() || about.Size() > longestKeyFile {
		return nil, unreadable
	}
	data := make([]byte, about.Size())
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, unreadable
	}
	// Windows has no such bits: there the file's own access list says who may read it.
	if runtime.GOOS != "windows" && about.Mode().Perm()&0o077 != 0 {
		return nil, ports.BackendError("SERVICENOW_JWT_KEY_FILE is readable by other users; run chmod 600 on it")
	}
	notAKey := ports.BackendError("SERVICENOW_JWT_KEY_FILE is not an unencrypted PEM private key")
	block, rest := pem.Decode(data)
	for block != nil && !strings.HasSuffix(block.Type, "PRIVATE KEY") { // its certificate may come first
		block, rest = pem.Decode(rest)
	}
	if block == nil || block.Headers["Proc-Type"] != "" {
		return nil, notAKey
	}
	var parsed any
	switch block.Type {
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	default: // an encrypted key
		return nil, notAKey
	}
	if err != nil {
		return nil, notAKey
	}
	key, isRSA := parsed.(*rsa.PrivateKey)
	if !isRSA || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, ports.BackendError("SERVICENOW_JWT_KEY_FILE must hold an RSA key of 2048 bits or more")
	}
	return key, nil
}

// client is the OAuth client and the key it signs with, the same for every user.
type client struct {
	id, secret string
	keyID      string
	signer     jose.Signer
}

// person signs requests as one ServiceNow user, with a token exchanged for a JWT.
type person struct {
	tokenURL string
	client   client
	user     string // the ServiceNow user
	http     *http.Client
	clock    func() float64

	mu        sync.Mutex
	token     string
	expiresAt float64
}

func (p *person) renews() bool { return true }
func (p *person) close()       { p.http.CloseIdleConnections() }

func (p *person) sign(request *http.Request, refused string) (string, error) {
	token, err := p.current(refused)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	return token, nil
}

// current is the user's token, exchanged anew when there is none, when it is about to
// expire, or when it is the one that was refused and no other request has replaced it yet.
func (p *person) current(refused string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	stale := refused != "" && p.token == refused
	if stale || p.token == "" || p.clock() >= p.expiresAt-earlySeconds {
		if err := p.exchange(); err != nil {
			return "", err
		}
	}
	return p.token, nil
}

func (p *person) assertion() (string, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	now := int64(p.clock())
	claims := domain.Object{}.Set("iss", p.client.id).Set("aud", p.client.id).Set("sub", p.user).
		Set("iat", now).Set("exp", now+assertionSeconds).Set("jti", base64.RawURLEncoding.EncodeToString(id))
	signed, err := p.client.signer.Sign([]byte(domain.Result.Encode(claims)))
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}

func (p *person) exchange() error {
	assertion, err := p.assertion()
	if err != nil { // which could say something of the key
		return ports.BackendError("the server could not sign as this user")
	}
	form := url.Values{
		"grant_type": {grantType}, "client_id": {p.client.id}, "client_secret": {p.client.secret},
		"assertion": {assertion},
	}
	request, err := newRequest(http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	answer, err := httpcall.Do(p.http, request, longestToken)
	if errors.Is(err, httpcall.Unexpected) { // too long to be a token
		return unexpectedToken
	}
	if err != nil {
		return err
	}
	if answer.Status != http.StatusOK {
		// The body is not repeated: it may echo what was sent.
		return ports.BackendError("ticketing system would not issue a token for this user (HTTP " +
			strconv.Itoa(answer.Status) + "); check the user mapping and the OAuth client")
	}
	decoded, err := answer.JSON()
	body, isObject := decoded.(domain.Object)
	if err != nil || !isObject {
		return unexpectedToken
	}
	given, _ := body.Get("access_token")
	token, isText := given.(string)
	lifetime, isNumber := seconds(body)
	if !isText || token == "" || !isNumber || !(lifetime > 0) {
		return unexpectedToken
	}
	p.token, p.expiresAt = token, p.clock()+lifetime
	return nil
}

// seconds is how long a token lasts: a number, or one written as text.
func seconds(body domain.Object) (float64, bool) {
	value, _ := body.Get("expires_in")
	text := ""
	switch value := value.(type) {
	case json.Number:
		text = value.String()
	case string:
		text = domain.Strip(value)
	default:
		return 0, false
	}
	lifetime, err := strconv.ParseFloat(text, 64)
	return lifetime, err == nil && !math.IsNaN(lifetime) && !math.IsInf(lifetime, 0)
}

// PerUser makes the ServiceNow connection of each user, which acts as that user.
type PerUser struct {
	base    string
	client  client
	users   map[string]string // each user's ServiceNow user
	options Options

	mu   sync.Mutex
	made map[string]*Backend
}

// NewPerUser checks the instance address and the OAuth client. users maps each user of the
// scope file to their ServiceNow user.
func NewPerUser(instanceURL, clientID, clientSecret string, key *rsa.PrivateKey, keyID string, users map[string]string, options Options) (*PerUser, error) {
	base, err := InstanceBase(instanceURL)
	if err != nil {
		return nil, err
	}
	if clientID == "" || clientSecret == "" || keyID == "" {
		return nil, ports.BackendError("SERVICENOW_CLIENT_ID, SERVICENOW_CLIENT_SECRET and SERVICENOW_JWT_KEY_ID " +
			"must all be set")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", keyID))
	if err != nil {
		return nil, ports.BackendError("SERVICENOW_JWT_KEY_FILE must hold an RSA key of 2048 bits or more")
	}
	mapped := make(map[string]string, len(users))
	for user, account := range users {
		if account != "" {
			mapped[user] = account
		}
	}
	return &PerUser{
		base: base, client: client{clientID, clientSecret, keyID, signer}, users: mapped, options: options,
		made: map[string]*Backend{},
	}, nil
}

// String hides everything.
func (p *PerUser) String() string { return "PerUserServiceNow(<instance and credentials hidden>)" }

// GoString is String, for %#v.
func (p *PerUser) GoString() string { return p.String() }

// For is the backend that calls ServiceNow as user's ServiceNow account. A user gets the
// same one every time, and so keeps their token. A user with no ServiceNow account gets a
// backend that refuses every call: no request is ever made as anyone else.
func (p *PerUser) For(user string) ports.TicketBackend {
	account, mapped := p.users[user]
	if !mapped {
		return NoIdentity{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if made, found := p.made[user]; found {
		return made
	}
	made := &Backend{
		base: p.base, client: httpcall.NewClient(p.options.Transport), clock: p.options.clock(),
		signer: &person{
			tokenURL: p.base + tokenPath, client: p.client, user: account,
			http: httpcall.NewClient(p.options.Transport), clock: p.options.clock(),
		},
	}
	p.made[user] = made
	return made
}

// Close lets go of every user's connections.
func (p *PerUser) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, made := range p.made {
		_ = made.Close()
	}
	return nil
}

// NoIdentity refuses every call, for a user who has no ServiceNow account configured.
type NoIdentity struct{}

var _ ports.TicketBackend = NoIdentity{}

const noAccount = ports.BackendError("no ServiceNow account is configured for this user")

// TicketNumber is a ticket number as ServiceNow writes it.
func (NoIdentity) TicketNumber(text string) (string, error) { return domain.TicketNumber(text) }

// CheckNote has nothing to check: nothing is stored.
func (NoIdentity) CheckNote(string) error { return nil }

// CheckChange has nothing to check: nothing can be written.
func (NoIdentity) CheckChange(context.Context, domain.Ticket, domain.Change) error { return nil }

func (NoIdentity) SearchTickets(context.Context, string, int, []string, int) ([]domain.Ticket, error) {
	return nil, noAccount
}
func (NoIdentity) GetTicket(context.Context, string) (*domain.Ticket, error) { return nil, noAccount }
func (NoIdentity) SearchKnowledge(context.Context, string, int) ([]domain.Article, error) {
	return nil, noAccount
}
func (NoIdentity) UpdateTicket(context.Context, domain.Ticket, domain.Change) (domain.Ticket, error) {
	return domain.Ticket{}, noAccount
}
func (NoIdentity) ReadBack(context.Context, domain.Ticket, string) (*domain.AfterWrite, error) {
	return nil, noAccount
}
