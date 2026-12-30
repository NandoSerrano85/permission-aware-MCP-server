package remote

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/mcpserver"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// Handler serves the MCP endpoint, the document that names its authorization server, and
// the approval page when a client is set up for it.
type Handler struct {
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
	}{config.resource(), []string{issuer}, []string{ReadScope, WriteScope}, []string{"header"}})
	if err != nil {
		return nil, err
	}
	h := &Handler{
		verifier: verifier{issuer: config.Issuer, audience: config.resource(), clock: base.Clock,
			find: NewKeys(config.JWKSURL, time.Now).Find},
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
		if h.slack, err = newSlackActions(*config.Slack, base, log); err != nil {
			return nil, err
		}
	}
	for _, algorithm := range config.algorithms() {
		h.verifier.algorithms = append(h.verifier.algorithms, jose.SignatureAlgorithm(algorithm))
	}
	return h, nil
}

// Close ends the open subscriptions. Requests under way are not cut off.
func (h *Handler) Close() { h.posts.Close() }

// Finish returns once Slack has been told what came of every press answered so far, or
// could not be. Each answer ends within the Slack client's time limit.
func (h *Handler) Finish() {
	if h.slack != nil {
		h.slack.sending.Wait()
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
	began := time.Now()
	answer := &recorder{ResponseWriter: w}
	defer func() {
		status := answer.status
		if status == 0 { // nothing was written, which the HTTP server sends as this
			status = http.StatusOK
		}
		method := r.Method
		if !slices.Contains(loggedMethods, method) {
			method = "OTHER"
		}
		h.log.Info("request", "method", method, "path", domain.Truncate(r.URL.Path, 200), "status", status,
			"user", inLog(answer.user), "ms", time.Since(began).Milliseconds(), "from", r.RemoteAddr)
	}()
	h.route(answer, r)
}

func (h *Handler) route(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case mcpPath:
		h.serveMCP(w, r)
	case metadataPath + mcpPath:
		h.serveMetadata(w, r)
	case mcpPath + "/", metadataPath + mcpPath + "/":
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusTemporaryRedirect)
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
	if answer, logged := w.(*recorder); logged {
		answer.user = user
	}
	calls := h.users.service(user, caller)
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
