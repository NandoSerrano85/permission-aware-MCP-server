// Package remote is remote mode: the server over Streamable HTTP, as an OAuth 2.1 resource
// server.
//
// It only checks tokens. An external authorization server signs users in and issues them;
// each is checked here and mapped to a user in the scope file by its subject. Nothing else
// names the user: not the client, not a header, not an argument. Every request carries its
// own token, so one process serves many users.
package remote

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

// The scopes a token needs: ReadScope for every request, WriteScope for the write tool too.
const (
	ReadScope  = "tickets:read"
	WriteScope = "tickets:write"
)

const (
	mcpPath      = "/mcp"
	metadataPath = "/.well-known/oauth-protected-resource"
	tenantsPath  = "/t/"
)

// Asymmetric only. "none" and the HMAC family are refused outright: with HS256 the
// issuer's public key could be used as a shared secret to forge a token.
var allowedAlgorithms = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
}

var defaultAlgorithms = []string{"RS256", "ES256"}

// Config is how the server is reached and whose tokens it accepts. PublicURL is the URL
// clients use. It is also the resource identifier: every token's audience must be it.
type Config struct {
	PublicURL      string
	Issuer         string
	JWKSURL        string
	Algorithms     []string // RS256 and ES256 when empty
	AllowedOrigins []string
	// ApprovalClientID is the OAuth client the approval page signs operators in with.
	// Without it there is no approval page.
	ApprovalClientID string
	// ApprovalConnectOrigins are the origins the approval page may call besides the
	// issuer's: a token endpoint on another host.
	ApprovalConnectOrigins []string
	// Slack is set where operators approve in Slack too. Without it there is no endpoint
	// for Slack to call.
	Slack *Slack
	// Tenant is the tenant this is the server for, when one process serves several. All its
	// paths are then under /t/<tenant>/.
	Tenant string
	// BackendFor, when set, is the ticketing system as each user's own account there. Each
	// user is then held to their own rate limits by the ticketing system.
	BackendFor func(user string) ports.TicketBackend
}

// ConfigError is a configuration that would not be safe to run.
type ConfigError string

func (e ConfigError) Error() string { return string(e) }

func unsafe(format string, args ...any) error { return ConfigError(fmt.Sprintf(format, args...)) }

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

// split parses a URL. One that cannot be parsed is as good as empty: every check refuses it.
func split(text string) *url.URL {
	parsed, err := url.Parse(text)
	if err != nil {
		return &url.URL{}
	}
	return parsed
}

func hostname(u *url.URL) string { return strings.ToLower(u.Hostname()) }

// Check refuses a configuration that would not be safe.
func (c Config) Check() error {
	public := split(c.PublicURL)
	switch {
	case (public.Scheme != "http" && public.Scheme != "https") || public.Hostname() == "":
		return unsafe("the public URL must be an http or https URL")
	case public.User != nil:
		return unsafe("the public URL must not hold a user name or password")
	case c.Tenant != "" && domain.CheckTenantName(c.Tenant) != nil:
		return unsafe("%v", domain.CheckTenantName(c.Tenant))
	case strings.TrimRight(public.Path, "/") != c.prefix()+mcpPath:
		if c.Tenant != "" {
			return unsafe("tenant %s's public URL must end in %s", c.Tenant, c.prefix()+mcpPath)
		}
		return unsafe("the public URL must end in %s", mcpPath)
	case strings.ContainsAny(c.PublicURL, "?#"):
		return unsafe("the public URL must not have a query or fragment")
	case public.Scheme != "https" && !isLoopback(hostname(public)):
		return unsafe("the public URL must use https unless it is on this machine")
	}
	for _, part := range []struct{ label, value string }{{"issuer", c.Issuer}, {"JWKS URL", c.JWKSURL}} {
		parsed := split(part.value)
		if parsed.Hostname() == "" ||
			(parsed.Scheme != "https" && (parsed.Scheme != "http" || !isLoopback(hostname(parsed)))) {
			return unsafe("the %s must use https", part.label)
		}
	}
	var refused []string
	for _, algorithm := range c.Algorithms {
		if !slices.Contains(allowedAlgorithms, algorithm) && !slices.Contains(refused, algorithm) {
			refused = append(refused, algorithm)
		}
	}
	if refused != nil {
		slices.Sort(refused)
		return unsafe("refused signing algorithms %s: only asymmetric ones are allowed", domain.ReprList(refused))
	}
	for _, origin := range c.AllowedOrigins {
		parsed := split(origin)
		if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.Path != "" {
			return unsafe("allowed origin %s must be a scheme and host, such as https://app.example.com",
				domain.Repr(origin))
		}
	}
	if c.ApprovalClientID != "" &&
		(domain.Strip(c.ApprovalClientID) == "" || !domain.Printable(c.ApprovalClientID)) {
		return unsafe("the approval page's client id must be a non-empty string")
	}
	for _, origin := range c.ApprovalConnectOrigins {
		parsed := split(origin)
		if parsed.Scheme != "https" || !isSource(origin, parsed) {
			return unsafe("approval page origin %s must be https and a host only, such as https://login.example.com",
				domain.Repr(origin))
		}
	}
	if issuer := split(c.Issuer); c.ApprovalClientID != "" && !isSource(issuer.Scheme+"://"+issuer.Host, issuer) {
		return unsafe("the issuer's address is not one the approval page's security policy can name: " +
			"it must be a scheme, a host and at most a port")
	}
	return nil
}

// isSource reports an origin that can stand in a content security policy as it is: a scheme,
// a host and at most a port, in the characters a host name is written in. Anything else
// could end the list of sources it stands in and start a directive of its own.
func isSource(origin string, parsed *url.URL) bool {
	_, host, found := strings.Cut(origin, "://")
	if !found || parsed.Hostname() == "" || parsed.User != nil || host != parsed.Host {
		return false
	}
	return strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_*:[]") == ""
}

// connectSources is what the approval page may call: this server, the issuer, and the
// origins it was given besides.
func (c Config) connectSources() string {
	issuer := split(c.Issuer)
	origins := append([]string{issuer.Scheme + "://" + issuer.Host}, c.ApprovalConnectOrigins...)
	slices.Sort(origins)
	return strings.Join(append([]string{"'self'"}, slices.Compact(origins)...), " ")
}

// prefix is where this server's paths start: at the root, or under its tenant.
func (c Config) prefix() string {
	if c.Tenant == "" {
		return ""
	}
	return tenantsPath + c.Tenant
}

// Resource is this server as a token names it: its public URL, with no slash after it.
func (c Config) Resource() string { return strings.TrimRight(c.PublicURL, "/") }

// signatures are the algorithms a token may be signed with.
func (c Config) signatures() []jose.SignatureAlgorithm {
	var allowed []jose.SignatureAlgorithm
	for _, algorithm := range c.algorithms() {
		allowed = append(allowed, jose.SignatureAlgorithm(algorithm))
	}
	return allowed
}

func (c Config) algorithms() []string {
	if len(c.Algorithms) == 0 {
		return defaultAlgorithms
	}
	return c.Algorithms
}

// metadataURL is where a client finds the document that names the authorization server
// (RFC 9728).
func (c Config) metadataURL() string {
	public := split(c.PublicURL)
	return public.Scheme + "://" + canonicalHost(public) + metadataPath + c.prefix() + mcpPath
}

// canonicalHost is the host and port without a port that goes without saying.
func canonicalHost(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if port := u.Port(); (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		host = strings.TrimSuffix(host, ":"+port)
	}
	return host
}

// Allowed is the Host and Origin values served, whatever address the server listens on, so
// that a page on another site cannot reach it through a user's browser (DNS rebinding). An
// entry that ends in ":*" allows any port.
func (c Config) Allowed() (hosts, origins []string) {
	public := split(c.PublicURL)
	hosts = []string{strings.ToLower(public.Host), hostname(public)}
	origins = []string{public.Scheme + "://" + strings.ToLower(public.Host)}
	for _, origin := range c.AllowedOrigins {
		origins = append(origins, strings.ToLower(origin))
	}
	if isLoopback(hostname(public)) {
		for _, host := range []string{"127.0.0.1:*", "localhost:*", "[::1]:*"} {
			hosts, origins = append(hosts, host), append(origins, "http://"+host)
		}
	}
	slices.Sort(hosts)
	slices.Sort(origins)
	return slices.Compact(hosts), slices.Compact(origins)
}

func isAllowed(value string, allowed []string) bool {
	value = strings.ToLower(value)
	if slices.Contains(allowed, value) {
		return true
	}
	at := strings.LastIndexByte(value, ':')
	if at < 0 || at == len(value)-1 || strings.Trim(value[at+1:], "0123456789") != "" {
		return false
	}
	return slices.Contains(allowed, value[:at]+":*")
}
