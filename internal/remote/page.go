package remote

// The approval page: operators approve pending changes in a browser.
//
// The page is a static browser app. It signs the operator in with the same authorization
// server the MCP clients use (authorization code with PKCE, RFC 7636), asking for a token
// whose audience is this server and whose scope includes tickets:approve. It then calls
// the endpoints below with that token as a bearer. The server stays a resource server: it
// keeps no session and sets no cookie, so another site cannot make an operator's browser
// approve anything.
//
// An operator is a user in the scope file with may_approve = true and a subject. The token
// must also have been issued to this page's own client. An agent's client can get a token
// for the same person, with no one present to see it, and it must not be able to approve
// with it. That puts operators and requesters in one namespace, so a high-risk change is
// refused to the person who asked for it here as at the terminal.
//
// What the operator approves is what they were shown: the page sends back the fingerprint
// of the change it displayed, and nothing is approved if the stored change differs. The
// token is shown once, to the operator whose approval completes the change.

import (
	"embed"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const (
	// ApproveScope is the scope a token needs to approve a change, or to see the console.
	ApproveScope = "tickets:approve"

	pagePath    = "/approve"
	changesPath = "/api/changes/" // under the page's own
	// Refusals of the page are audited under this session.
	pageSession = "approval-page"
	pageChannel = "approval page"
	// The longest approval read. One holds a fingerprint, which is 64 characters.
	maxApproval = 4096
	changeIDMax = 64
)

// The page's files are the Python server's own, byte for byte: see TestThePagesFilesAreThePythonServersOwn.
//
//go:embed assets/index.html assets/app.css assets/app.js assets/dashboard.js assets/charts.js
var assets embed.FS

// The page's files besides index.html. The scripts are ES modules that import each other.
var assetKinds = map[string]string{
	"app.css":      "text/css; charset=utf-8",
	"app.js":       "text/javascript; charset=utf-8",
	"dashboard.js": "text/javascript; charset=utf-8",
	"charts.js":    "text/javascript; charset=utf-8",
}

type asset struct {
	kind string
	body []byte
}

// page serves the approval page, bound to one state store and scope file.
type page struct {
	clientID string
	resource string
	policy   string           // the page's content security policy
	path     string           // where the page is
	files    map[string]asset // by path
	verify   func(text string) (token, error)
	scopes   *domain.ScopePolicy
	state    ports.StateStore
	clock    service.Clock
	push     ports.PushApprover // nil where push approvals are not set up
	log      *slog.Logger
}

func newPage(config Config, base service.Config, verify func(string) (token, error), log *slog.Logger) (*page, error) {
	p := &page{
		clientID: config.ApprovalClientID, resource: config.Resource(), verify: verify,
		scopes: base.Policy, state: base.State, clock: base.Clock, push: base.Push, log: log,
		policy: "default-src 'none'; script-src 'self'; style-src 'self'; connect-src " + config.connectSources() +
			"; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		path: config.prefix() + pagePath, files: map[string]asset{},
	}
	index, err := assets.ReadFile("assets/index.html")
	if err != nil {
		return nil, err
	}
	p.files[p.path] = asset{"text/html; charset=utf-8", index}
	for name, kind := range assetKinds {
		body, err := assets.ReadFile("assets/" + name)
		if err != nil {
			return nil, err
		}
		p.files[p.path+"/"+name] = asset{kind, body}
	}
	// What the page needs to sign an operator in.
	p.files[p.path+"/config.json"] = asset{"application/json", []byte(domain.Result.Encode(domain.Object{
		{Key: "issuer", Value: config.Issuer},
		{Key: "client_id", Value: config.ApprovalClientID},
		{Key: "resource", Value: config.Resource()},
		{Key: "scope", Value: ApproveScope},
	}))}
	return p, nil
}

// has reports a path the page answers, by whatever method.
func (p *page) has(path string) bool {
	_, isFile := p.files[path]
	_, isChange := p.changeIn(path)
	return isFile || isChange || path == p.path+"/api/overview"
}

// fixed reports a path of the page that is the same for every change.
func (p *page) fixed(path string) bool {
	_, isChange := p.changeIn(path)
	return p.has(path) && !isChange
}

// changeIn is the change id that ends a path, which is any text without a slash.
func (p *page) changeIn(path string) (id string, found bool) {
	id, found = strings.CutPrefix(path, p.path+changesPath)
	return id, found && id != "" && !strings.Contains(id, "/")
}

// serve answers a request for one of the page's paths, and reports whether it was one.
func (p *page) serve(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if !p.has(path) {
		trimmed := strings.TrimRight(path, "/")
		if trimmed == path || !p.has(trimmed) {
			return false
		}
		// The same answer as for /mcp/, and what the Python server's router gives.
		w.Header().Set("Location", (&url.URL{Path: trimmed, RawQuery: r.URL.RawQuery}).String())
		w.Header().Set("Content-Length", "0") // which Go leaves out of the answer to a HEAD
		w.WriteHeader(http.StatusTemporaryRedirect)
		return true
	}
	reading := r.Method == http.MethodGet || r.Method == http.MethodHead
	file, isFile := p.files[path]
	id, isChange := p.changeIn(path)
	switch {
	case isChange && r.Method == http.MethodPost:
		p.guarded(w, r, id, p.approve)
	case !reading:
		w.Header().Set("Allow", "GET, HEAD")
		plain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	case isFile:
		p.static(w, file)
	case isChange:
		p.guarded(w, r, id, p.show)
	default:
		p.overview(w, r)
	}
	return true
}

// static serves one of the page's own files. The policy lets the page load nothing but
// those files, run no script written into it, and call only this server and the issuer.
func (p *page) static(w http.ResponseWriter, file asset) {
	header := w.Header()
	header.Set("Content-Type", file.kind)
	header.Set("Content-Length", strconv.Itoa(len(file.body)))
	header.Set("Content-Security-Policy", p.policy)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Cache-Control", "no-cache")
	_, _ = w.Write(file.body)
}

// --- the API ---

// refusal is why a request to the API is not answered, and with which status.
type refusal struct {
	status    int
	message   string
	challenge string
}

func refuse(status int, message string) *refusal { return &refusal{status: status, message: message} }

var errInternal = &refusal{status: http.StatusInternalServerError}

// answer writes the API's answer: JSON that no cache may keep.
func (p *page) answer(w http.ResponseWriter, status int, body domain.Object) {
	text := domain.Result.Encode(body)
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Content-Length", strconv.Itoa(len(text)))
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text)
}

func (p *page) refused(w http.ResponseWriter, why *refusal) {
	if why == errInternal {
		plain(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if why.challenge != "" {
		w.Header().Set("WWW-Authenticate", why.challenge)
	}
	p.answer(w, why.status, domain.Object{{Key: "error", Value: why.message}})
}

// failed is what a failure of the state store comes to: it is logged, and the request is
// answered with nothing of it.
func (p *page) failed(err error) *refusal {
	p.log.Error("the approval page could not use the state store", "error", err)
	return errInternal
}

// latin1Space reports a byte that Python's str.strip removes from a header's value, which
// the Python server reads as Latin-1.
func latin1Space(b byte) bool {
	return b == ' ' || (b >= '\t' && b <= '\r') || (b >= 0x1c && b <= 0x1f) || b == 0x85 || b == 0xa0
}

// bearerOf is the token of an Authorization header, as the Python server's page reads one:
// the scheme is all that comes before the first space.
func bearerOf(header string) string {
	scheme, text, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "bearer") { // no other letters fold to these
		return ""
	}
	for text != "" && latin1Space(text[0]) {
		text = text[1:]
	}
	for text != "" && latin1Space(text[len(text)-1]) {
		text = text[:len(text)-1]
	}
	return text
}

// operator is the scope-file user that the request's token names, if they may approve.
// Who asks is settled before anything else of the request is read.
func (p *page) operator(w http.ResponseWriter, r *http.Request) (string, *refusal) {
	challenge := `Bearer resource="` + p.resource + `", scope="` + ApproveScope + `"`
	text := bearerOf(r.Header.Get("Authorization"))
	if text == "" {
		return "", &refusal{http.StatusUnauthorized, "sign in to approve changes", challenge}
	}
	caller, err := p.verify(text)
	if err != nil {
		p.log.Warn("token refused", "reason", err) // which never holds any of the token
		return "", &refusal{http.StatusUnauthorized, "the sign-in is not valid; sign in again", challenge}
	}
	if !caller.has(ApproveScope) {
		return "", &refusal{http.StatusForbidden, "the sign-in lacks the " + ApproveScope + " scope",
			`Bearer error="insufficient_scope", scope="` + ApproveScope + `"`}
	}
	user, known := p.scopes.UserForSubject(caller.subject)
	name := user
	if !known {
		name = unmapped + domain.Truncate(caller.subject, 64)
	}
	if answer, logged := w.(*recorder); logged {
		answer.user = name
	}
	audit := func(detail, message string) *refusal {
		if _, err := p.state.AppendAudit(p.clock(), pageSession, name, "approve",
			domain.HashArguments(domain.Object{}), "refused", pageChannel+": "+detail); err != nil {
			return p.failed(err)
		}
		return refuse(http.StatusForbidden, message)
	}
	if caller.machine || caller.client != p.clientID {
		return "", audit("the token is a program's, or was issued to another client ("+
			domain.Visible(domain.Truncate(caller.client, 64))+")", "this sign-in was not made by the approval page")
	}
	if !known || !p.scopes.Users[user].MayApprove {
		return "", audit("not an operator", "you are not an operator on this server")
	}
	return user, nil
}

type guardedHandler func(w http.ResponseWriter, r *http.Request, operator, changeID string) (domain.Object, *refusal)

// guarded answers a request about one change, once an operator is known to be asking.
func (p *page) guarded(w http.ResponseWriter, r *http.Request, changeID string, handler guardedHandler) {
	operator, refused := p.operator(w, r)
	if refused == nil && (!strings.HasPrefix(changeID, "chg_") || domain.Length(changeID) > changeIDMax) {
		refused = refuse(http.StatusNotFound, service.ErrUnknownChange.Error())
	}
	var body domain.Object
	if refused == nil {
		body, refused = handler(w, r, operator, changeID)
	}
	if refused != nil {
		p.refused(w, refused)
		return
	}
	p.answer(w, http.StatusOK, body)
}

// show is the change as the terminal shows it, with what the page needs to say how it stands.
func (p *page) show(_ http.ResponseWriter, _ *http.Request, operator, changeID string) (domain.Object, *refusal) {
	pending, err := p.state.Pending(changeID)
	if err != nil {
		return nil, p.failed(err)
	}
	if pending == nil {
		return nil, refuse(http.StatusNotFound, service.ErrUnknownChange.Error())
	}
	approvers, err := p.state.Approvals(changeID)
	if err != nil {
		return nil, p.failed(err)
	}
	now := p.clock()
	status := "awaiting approval"
	switch {
	case domain.WasRejected(pending.Outcome):
		status = "rejected"
	case pending.UsedAt != nil:
		status = "committed"
	case pending.TokenHash != nil:
		status = "approved"
	case now >= pending.ExpiresAt:
		status = "expired"
	}
	if err := service.ShowTo(p.state, *pending, operator, pageChannel, now); err != nil {
		return nil, p.failed(err)
	}
	return domain.Object{
		{Key: "change_id", Value: pending.ChangeID},
		{Key: "ticket", Value: domain.Visible(pending.TicketNumber)},
		{Key: "requested_by", Value: domain.Visible(pending.User)},
		{Key: "risk", Value: pending.Risk},
		{Key: "approvals_needed", Value: pending.ApprovalsNeeded},
		{Key: "approved_by", Value: visibleAll(approvers)},
		{Key: "status", Value: status},
		// Whether an approval on an operator's own device completed it: it has no token then.
		{Key: "by_push", Value: p.push != nil && p.push.Released(*pending)},
		{Key: "expires_in_seconds", Value: max(0, int(pending.ExpiresAt-now))},
		// The same screen the terminal shows, escaped the same way.
		{Key: "screen", Value: service.Describe(*pending, approvers)},
		{Key: "fingerprint", Value: pending.Fingerprint},
		{Key: "you", Value: domain.Visible(operator)},
	}, nil
}

func visibleAll(names []string) []any {
	shown := make([]any, len(names))
	for i, name := range names {
		shown[i] = domain.Visible(name)
	}
	return shown
}

// shownIn is the fingerprint an approval names: the text that is the "fingerprint" of a
// JSON object, in UTF-8. Of a member given twice the decoder keeps the last, as Python does.
func shownIn(body []byte) (string, bool) {
	if !utf8.Valid(body) {
		return "", false
	}
	value, err := domain.Decode(body)
	if err != nil {
		return "", false
	}
	sent, _ := value.(domain.Object)
	named, _ := sent.Get("fingerprint")
	shown, isText := named.(string)
	return shown, isText
}

// approve records the operator's approval of the change they were shown.
func (p *page) approve(w http.ResponseWriter, r *http.Request, operator, changeID string) (domain.Object, *refusal) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxApproval))
	var tooLong *http.MaxBytesError
	switch {
	case errors.As(err, &tooLong):
		return nil, refuse(http.StatusRequestEntityTooLarge, "the request is too large")
	case errors.Is(err, os.ErrDeadlineExceeded): // the server's limit on sending a request
		return nil, refuse(http.StatusRequestTimeout, "the request took too long to arrive")
	case err != nil: // the client went away
		return nil, refuse(http.StatusBadRequest, "the request did not arrive whole")
	}
	shown, sent := shownIn(body)
	if !sent {
		return nil, refuse(http.StatusBadRequest, "send the fingerprint of the change you were shown")
	}
	progress, err := service.ApproveAsShown(r.Context(), p.state, changeID, operator, shown, p.scopes.Limits, p.clock,
		pageChannel, pageSession)
	var cannot service.ApprovalError
	switch {
	case errors.Is(err, service.ErrUnknownChange):
		return nil, refuse(http.StatusNotFound, err.Error())
	case errors.As(err, &cannot):
		return nil, refuse(http.StatusConflict, err.Error())
	case err != nil:
		return nil, p.failed(err)
	}
	var token any // shown once, to the operator whose approval completes the change
	if progress.Token != "" {
		token = progress.Token
	}
	return domain.Object{
		{Key: "approved_by", Value: visibleAll(progress.Approvers)},
		{Key: "approvals_needed", Value: progress.Needed},
		{Key: "token", Value: token},
		{Key: "token_minutes", Value: p.scopes.Limits.ApprovalTokenMinutes},
	}, nil
}

// overview is the console: the queue, outcomes and approvals over a range, and the limits.
func (p *page) overview(w http.ResponseWriter, r *http.Request) {
	operator, refused := p.operator(w, r)
	if refused != nil {
		p.refused(w, refused)
		return
	}
	asked := queryOf(r.URL.RawQuery)
	zone, rangeName := "0", "7d"
	if given, set := asked["tz"]; set {
		zone = given
	}
	if given, set := asked["range"]; set {
		rangeName = given
	}
	minutes, isNumber := wholeNumber(zone)
	if !isNumber {
		p.refused(w, refuse(http.StatusBadRequest, "tz must be minutes east of UTC"))
		return
	}
	view, err := service.Overview(p.state, p.scopes, p.clock(), rangeName, minutes)
	var notOffered service.RangeError
	switch {
	case errors.As(err, &notOffered):
		p.refused(w, refuse(http.StatusBadRequest, err.Error()))
	case err != nil:
		p.refused(w, p.failed(err))
	default:
		p.answer(w, http.StatusOK, append(view, domain.Field{Key: "you", Value: domain.Visible(operator)}))
	}
}

// queryOf reads a query as the Python server does (urllib.parse.parse_qsl, keeping empty
// values): pairs are split at "&" only, and of a name given twice the last counts. A
// percent sign that does not start an escape stands for itself.
func queryOf(raw string) map[string]string {
	asked := map[string]string{}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		asked[unquote(name, true)] = unquote(value, true)
	}
	return asked
}

func unhex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	}
	return 0, false
}

// unquote undoes the escaping of one name or value of a query or a form. What is escaped
// is UTF-8. Bytes sent as they are, are Latin-1 in a query, as the Python server takes
// them, and stay what they are in a form, which is UTF-8 throughout.
func unquote(text string, latin1 bool) string {
	var out strings.Builder
	var escaped []byte
	flush := func() {
		out.WriteString(strings.ToValidUTF8(string(escaped), "\ufffd"))
		escaped = escaped[:0]
	}
	for i := 0; i < len(text); i++ {
		b := text[i]
		switch {
		case b >= 0x80:
			flush()
			if latin1 {
				out.WriteRune(rune(b))
			} else {
				out.WriteByte(b)
			}
			continue
		case b == '+':
			b = ' '
		case b == '%' && i+2 < len(text):
			high, isHigh := unhex(text[i+1])
			low, isLow := unhex(text[i+2])
			if isHigh && isLow {
				b = high<<4 | low
				i += 2
			}
		}
		escaped = append(escaped, b)
	}
	flush()
	return out.String()
}

// wholeNumber reads a number as Python's int() reads text, in the digits 0 to 9: space
// around it, a sign, and single underscores between digits. One too long to be a time
// zone is given as one that is out of range, and one of more digits than Python reads is
// not a number.
func wholeNumber(text string) (int, bool) {
	const (
		most       = 1 << 30
		mostDigits = 4300
	)
	text = domain.Strip(text)
	negative := strings.HasPrefix(text, "-")
	if negative || strings.HasPrefix(text, "+") {
		text = text[1:]
	}
	value, digits := 0, 0
	for i := 0; i < len(text); i++ {
		switch b := text[i]; {
		case b >= '0' && b <= '9':
			digits++
			value = min(most, value*10+int(b-'0'))
		case b == '_' && i > 0 && text[i-1] != '_' && i+1 < len(text):
		default:
			return 0, false
		}
	}
	if digits == 0 || digits > mostDigits {
		return 0, false
	}
	if negative {
		value = -value
	}
	return value, true
}
