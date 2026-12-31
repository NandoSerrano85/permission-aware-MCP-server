package remote

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/mcpserver"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// Handler serves the MCP endpoint, the document that names its authorization server, and
// the approval page when a client is set up for it.
type Handler struct {
	prefix     string // where its paths start: "", or "/t/" and its tenant
	verifier   verifier
	users      *directory
	log        *slog.Logger
	maxMessage int
	hosts      []string
	origins    []string
	metadata   []byte
	challenge  string // the part of a challenge that is always the same
	posts      *mcpserver.Posts
	page       *page         // nil without a client for it
	slack      *slackActions // nil without Slack's settings
}

// New makes a Handler. base is what every user's service has in common; maxMessage is the
// longest request body read, mcpserver.DefaultMaxMessage when it is 0.
func New(config Config, base service.Config, log *slog.Logger, maxMessage int) (*Handler, error) {
	if err := config.Check(); err != nil {
		return nil, err
	}
	if maxMessage <= 0 {
		maxMessage = mcpserver.DefaultMaxMessage
	}
	issuer := config.Issuer
	if split(issuer).Path == "" {
		issuer += "/" // as the Python server writes it
	}
	metadata, err := json.Marshal(struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported"`
		Methods  []string `json:"bearer_methods_supported"`
	}{config.Resource(), []string{issuer}, []string{ReadScope, WriteScope}, []string{"header"}})
	if err != nil {
		return nil, err
	}
	h := &Handler{
		prefix: config.prefix(),
		verifier: verifier{issuer: config.Issuer, audience: config.Resource(), clock: base.Clock,
			algorithms: config.signatures(), find: NewKeys(config.JWKSURL, time.Now).Find},
		users: &directory{base: base, backendFor: config.BackendFor, sessions: map[string]string{}},
		log:   log, maxMessage: maxMessage, metadata: metadata, posts: mcpserver.NewPosts(),
		challenge: fmt.Sprintf(`resource_metadata="%s", scope="%s %s"`, config.metadataURL(), ReadScope, WriteScope),
	}
	h.hosts, h.origins = config.Allowed()
	if config.ApprovalClientID != "" {
		// The verifier as it is when a request comes, not as it is now.
		verify := func(text string) (token, error) { return h.verifier.verify(text) }
		if h.page, err = newPage(config, base, verify, log); err != nil {
			return nil, err
		}
	}
	if config.Slack != nil {
		if h.slack, err = newSlackActions(*config.Slack, config.prefix()+slackPath, base, log); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// Close ends the open subscriptions. Requests under way are not cut off.
func (h *Handler) Close() { h.posts.Close() }

// Tenants serves several tenants, each through a Handler of its own under /t/<tenant>/.
// Which one is settled by the path alone, and proven by the token: its issuer and its
// audience must be that tenant's, so that a token for one is refused at every other.
type Tenants struct {
	log    *slog.Logger
	served map[string]*Handler // by the prefix of their paths
}

// NewTenants makes the front of the tenants' Handlers.
func NewTenants(log *slog.Logger, handlers ...*Handler) (*Tenants, error) {
	t := &Tenants{log: log, served: map[string]*Handler{}}
	for _, h := range handlers {
		if h.prefix == "" {
			return nil, unsafe("every server served together needs its tenant")
		}
		if t.served[h.prefix] != nil {
			return nil, unsafe("two servers for one tenant")
		}
		t.served[h.prefix] = h
	}
	return t, nil
}

// ServeHTTP hands the request to its tenant's Handler. One for no tenant finds nothing,
// and is logged as every request is.
func (t *Tenants) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, metadataPath)
	if name, found := strings.CutPrefix(path, tenantsPath); found {
		name, _, _ = strings.Cut(name, "/")
		if h := t.served[tenantsPath+name]; h != nil {
			h.ServeHTTP(w, r)
			return
		}
	}
	logged(t.log, w, r, "", func(w http.ResponseWriter, _ *http.Request) { plain(w, http.StatusNotFound, "Not Found") })
}

// Names are the tenants served, in the order of their names.
func (t *Tenants) Names() []string {
	var names []string
	for prefix := range t.served {
		names = append(names, strings.TrimPrefix(prefix, tenantsPath))
	}
	slices.Sort(names)
	return names
}

// Close ends every tenant's open subscriptions.
func (t *Tenants) Close() {
	for _, h := range t.served {
		h.Close()
	}
}

// Finish returns once Slack has been told what came of every press answered so far, or
// could not be. Each answer ends within the Slack client's time limit.
func (h *Handler) Finish() {
	if h.slack != nil {
		h.slack.finish()
	}
}

// NewServer is an HTTP server for a Handler, with limits on how long a client may take to
// send a request. It sets none on answering one: each answer sets its own.
func NewServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
	}
}

// recorder notes how a request was answered, and for whom, for the access log.
type recorder struct {
	http.ResponseWriter
	status int
	user   string
}

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(data []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(data)
}

// Unwrap is how http.ResponseController reaches the connection, to flush it and to set
// its deadlines.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Only what is listed is logged as a request's method: a client may send any word, of any
// length, as one.
var loggedMethods = []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
	http.MethodPatch, http.MethodDelete, http.MethodOptions}

// inLog is a user as the access log names one: a name from the scope file, or "unmapped"
// for a token that is nobody's. The subject of such a token is in the audit log only. It is
// an identifier of a person, and there may be as many as the issuer has accounts.
func inLog(user string) string {
	if strings.HasPrefix(user, unmapped) {
		return "unmapped"
	}
	return user
}

// ServeHTTP answers a request, and then writes one line about it to the log: a
// subscription's when it ends. No header is ever logged, since that is where the token is,
// and no query. The path is the client's own text: it is cut short, and the log's handler
// quotes it, so it cannot start a line of its own.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	logged(h.log, w, r, h.named(r.URL.Path), h.route)
}

// named is a path of this server's own as a trace names it, or "" for any other: that is
// the client's own text, or holds the id of a change.
func (h *Handler) named(path string) string {
	if path == h.prefix+mcpPath || path == metadataPath+h.prefix+mcpPath ||
		(h.slack != nil && path == h.slack.path) || (h.page != nil && h.page.fixed(path)) {
		return path
	}
	return ""
}

// followed begins the span of a request, under the caller's if it names one, and returns
// the request in it. route is "" for a path that is not to be named.
func followed(r *http.Request, method, route string) (*http.Request, telemetry.Span) {
	about := []telemetry.Attribute{telemetry.Text("http.request.method", method)}
	name := method
	if route != "" {
		name += " " + route
		about = append(about, telemetry.Text("http.route", route))
	}
	ctx := r.Context()
	if parents := r.Header.Values("Traceparent"); len(parents) == 1 { // the standard allows no more
		ctx = telemetry.From(ctx, parents[0])
	}
	ctx, span := telemetry.Start(ctx, name, telemetry.Server, about...)
	return r.WithContext(ctx), span
}

func logged(log *slog.Logger, w http.ResponseWriter, r *http.Request, route string, answers http.HandlerFunc) {
	began := time.Now()
	answer := &recorder{ResponseWriter: w}
	method, known := r.Method, slices.Contains(loggedMethods, r.Method)
	if !known {
		method = "OTHER"
	}
	status := func() int {
		if answer.status == 0 { // nothing was written, which the HTTP server sends as this
			return http.StatusOK
		}
		return answer.status
	}
	defer func() {
		log.Info("request", "method", method, "path", domain.Truncate(r.URL.Path, 200), "status", status(),
			"user", inLog(answer.user), "ms", time.Since(began).Milliseconds(), "from", r.RemoteAddr)
	}()
	inTrace := method
	if !known {
		inTrace = "_OTHER" // the word OpenTelemetry has for it
	}
	r, span := followed(r, inTrace, route)
	defer span.Crashed()
	answers(answer, r)
	span.Set(telemetry.Number("http.response.status_code", status()))
	if status() >= http.StatusInternalServerError {
		span.Fail(strconv.Itoa(status()))
	}
	span.End()
}

func (h *Handler) route(w http.ResponseWriter, r *http.Request) {
	endpoint, metadata := h.prefix+mcpPath, metadataPath+h.prefix+mcpPath
	switch r.URL.Path {
	case endpoint:
		h.serveMCP(w, r)
	case metadata:
		h.serveMetadata(w, r)
	case endpoint + "/", metadata + "/":
		to := url.URL{Path: strings.TrimSuffix(r.URL.Path, "/"), RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, to.String(), http.StatusTemporaryRedirect)
	default:
		if (h.slack == nil || !h.slack.serve(w, r)) && (h.page == nil || !h.page.serve(w, r)) {
			plain(w, http.StatusNotFound, "Not Found")
		}
	}
}

func plain(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text)
}

// serveMetadata answers anyone, from any page: there is nothing in it to protect.
func (h *Handler) serveMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != "" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(h.metadata)
	case http.MethodOptions:
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "mcp-protocol-version")
		w.WriteHeader(http.StatusOK)
	default:
		w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		plain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	}
}

// bearer is the token a request carries, if any.
func bearer(r *http.Request) (text string, sent bool) {
	const scheme = "bearer "
	header := r.Header.Get("Authorization")
	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return "", false
	}
	return header[len(scheme):], true
}

// refuse answers a request whose token will not do, and says what would.
func (h *Handler) refuse(w http.ResponseWriter, status int, code, description string, sent bool) {
	challenge := "Bearer "
	if sent { // where no token was sent, none was wrong (RFC 6750, section 3.1)
		challenge += fmt.Sprintf(`error="%s", error_description="%s", `, code, description)
	}
	w.Header().Set("WWW-Authenticate", challenge+h.challenge)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error": "%s", "error_description": "%s"}`, code, description)
}

func (h *Handler) serveMCP(w http.ResponseWriter, r *http.Request) {
	text, sent := bearer(r)
	if !sent {
		h.refuse(w, http.StatusUnauthorized, "invalid_token", "Authentication required", false)
		return
	}
	caller, err := h.verifier.verify(text)
	if err != nil {
		h.log.Warn("token refused", "reason", err) // which never holds any of the token
		h.refuse(w, http.StatusUnauthorized, "invalid_token", "Authentication required", true)
		return
	}
	user, unmarked := h.users.user(caller)
	if unmarked {
		h.log.Warn("the token was issued to a program, and its user is not marked as a service", "user", user)
	}
	if answer, noted := w.(*recorder); noted {
		answer.user = user
	}
	calls := h.users.service(user, caller).In(r.Context())
	if h.needsStepUp(r, user, caller) {
		if err := calls.RecordRefusal(domain.WriteTool, "step-up: the access token lacks the "+WriteScope+" scope"); err != nil {
			h.log.Error("could not audit the refused call", "error", err)
			plain(w, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		h.refuse(w, http.StatusForbidden, "insufficient_scope", "Required scope: "+WriteScope, true)
		return
	}
	if !caller.has(ReadScope) {
		h.refuse(w, http.StatusForbidden, "insufficient_scope", "Required scope: "+ReadScope, true)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(h.maxMessage)))
	var tooLong *http.MaxBytesError
	switch {
	case errors.As(err, &tooLong):
		plain(w, http.StatusRequestEntityTooLarge, "Request body too large")
		return
	case errors.Is(err, os.ErrDeadlineExceeded): // the server's limit on sending a request
		plain(w, http.StatusRequestTimeout, "Request Timeout")
		return
	case err != nil: // the client went away
		plain(w, http.StatusBadRequest, "Bad Request")
		return
	}
	if status, problem := h.unsafe(r); problem != "" {
		h.log.Warn("request refused", "reason", problem)
		plain(w, status, problem)
		return
	}
	server := &mcpserver.Server{Service: calls, Log: h.log}
	server.ServeHTTP(w, r, body, h.posts)
}

// needsStepUp reports a call to the write tool by a user who may write, with a token that
// may not. The client is then told which scope to ask for (step-up). A request of 2026
// names its tool in a header, which must agree with its body, so the body need not be read
// for this. One without the header is refused by the service all the same.
func (h *Handler) needsStepUp(r *http.Request, user string, caller token) bool {
	return r.Method == http.MethodPost && r.Header.Get("Mcp-Method") == "tools/call" &&
		r.Header.Get("Mcp-Name") == domain.WriteTool && !caller.has(WriteScope) &&
		h.users.base.Policy.CheckTool(user, domain.WriteTool) == ""
}

// unsafe refuses a request that a page on another site may have had a browser send.
func (h *Handler) unsafe(r *http.Request) (status int, problem string) {
	if r.Method == http.MethodPost &&
		!strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return http.StatusBadRequest, "Invalid Content-Type header"
	}
	if !isAllowed(r.Host, h.hosts) {
		return http.StatusMisdirectedRequest, "Invalid Host header"
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != "" && !isAllowed(origins[0], h.origins)) {
		return http.StatusForbidden, "Invalid Origin header"
	}
	return 0, ""
}
