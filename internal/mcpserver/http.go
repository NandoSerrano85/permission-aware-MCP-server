package mcpserver

// One message over HTTP, answered as the Python server's SDK answers it. Every request
// stands alone: there are no protocol sessions, so any replica can serve any of them.
// recorded_test.go in internal/remote replays what that server answered.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

const (
	codeHeaderMismatch = -32020

	versionHeader = "Mcp-Protocol-Version"
	methodHeader  = "Mcp-Method"
	nameHeader    = "Mcp-Name"

	// The version of a request that names none.
	unnamedVersion = "2025-03-26"

	pingEvery   = 15 * time.Second // so that a proxy does not take an open stream for a dead one
	writeWithin = 30 * time.Second // or the client is taken to be gone
)

// Posts is what the requests served over HTTP share.
type Posts struct {
	slots    chan struct{} // holds one for each call under way, whoever's it is
	stopping chan struct{}
	stop     sync.Once

	mu      sync.Mutex
	streams int
}

// NewPosts makes a Posts.
func NewPosts() *Posts {
	return &Posts{slots: make(chan struct{}, maxCalls), stopping: make(chan struct{})}
}

// Close ends the open subscriptions, which would otherwise keep a server from stopping.
func (p *Posts) Close() { p.stop.Do(func() { close(p.stopping) }) }

func (p *Posts) open() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.streams >= maxSubscriptions {
		return false
	}
	p.streams++
	return true
}

func (p *Posts) closed() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.streams--
}

// ServeHTTP answers one HTTP request, whose body has been read and whose sender is known. The
// server's Service must be in the trace of the request.
// The header that names the protocol's version says which of its eras the request is of.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request, body []byte, shared *Posts) {
	version := unnamedVersion
	if given := r.Header.Values(versionHeader); len(given) > 0 {
		version = given[0]
	}
	modern := !slices.Contains(handshakeVersions, version)
	wantsJSON, wantsStream := accepts(r.Header.Get("Accept"))
	refuse := func(status int, said string) {
		if modern { // which has no words for these, only the status
			w.WriteHeader(status)
			return
		}
		respond(w, status, failure(nil, fault(codeInvalidRequest, said)))
	}
	switch {
	case r.Method != http.MethodPost:
		w.Header().Set("Allow", http.MethodPost)
		refuse(http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	case !wantsJSON:
		refuse(http.StatusNotAcceptable, "Not Acceptable: Client must accept application/json")
		return
	case !modern && !isJSON(r.Header.Get("Content-Type")):
		refuse(http.StatusUnsupportedMediaType, "Unsupported Media Type: Content-Type must be application/json")
		return
	}
	m, refusal := readPost(body, modern)
	if refusal != nil {
		text, _ := inUTF8(body)
		if name, isCall := malformedCall(text); isCall {
			problem, _ := refusal.Get("error")
			// Its arguments may not be readable, so none are passed on.
			s.malformed(name, nil, problem.(domain.Object))
		}
		respond(w, http.StatusBadRequest, refusal)
		return
	}
	if m.id == nil {
		if modern && version != modernVersion {
			respond(w, http.StatusBadRequest, failure(nil, unsupported(version)))
			return
		}
		if !modern && m.method != "" { // and no response
			params, _ := m.params.(domain.Object)
			_, span := (&conversation{server: s, ctx: r.Context(), version: version}).trace(m, params)
			span.End()
		}
		w.WriteHeader(http.StatusAccepted) // nothing a client can notify of means anything here
		return
	}
	if m.method == "subscriptions/listen" && modern && !wantsStream {
		w.WriteHeader(http.StatusNotAcceptable)
		return
	}
	s.exchange(w, r, m, modern, version, shared)
}

// exchange answers one request.
func (s *Server) exchange(w http.ResponseWriter, r *http.Request, m *message, modern bool, version string, shared *Posts) {
	var reply domain.Object
	c := &conversation{
		// Whoever sends it, a request is taken to come after its handshake.
		server: s, ctx: r.Context(), opened: true, modern: modern, accepted: true, version: version,
		running: map[string]*pending{}, broken: make(chan struct{}), slots: shared.slots,
		answered: func(message domain.Object) { reply = message },
	}
	params, _ := m.params.(domain.Object)
	var refused domain.Object
	routed := true // the envelope and the headers agree
	if modern {
		refused = checkRoute(r.Header, m.method, params)
		routed = refused == nil
	}
	switch {
	case !routed:
		c.turnAway(m, params, refused)
	case m.method == "subscriptions/listen" && c.admit(m, params) == nil:
		_, span := c.trace(m, params)
		defer span.Done(nil)
		s.stream(w, r, span, m.id, params, shared)
		return
	default:
		c.serve(m, params)
	}
	_ = c.finish()
	status := http.StatusOK
	if modern {
		meta, _ := params.Get("_meta")
		status = statusOf(reply, routed && envelopeShape.is(meta))
	}
	respond(w, status, reply)
}

// statusOf is the HTTP status of a reply. A fault that is not in the message's own form is
// for the caller to read, and is sent with 200.
func statusOf(reply domain.Object, wellFormed bool) int {
	problem, failed := reply.Get("error")
	if !failed {
		return http.StatusOK
	}
	switch code, _ := problem.(domain.Object).Get("code"); code {
	case codeMethodNotFound:
		return http.StatusNotFound
	case codeInvalidRequest, codeInvalidParams:
		if wellFormed {
			return http.StatusOK
		}
		return http.StatusBadRequest
	case codeHeaderMismatch, codeUnsupportedVersion:
		return http.StatusBadRequest
	}
	return http.StatusOK
}

func respond(w http.ResponseWriter, status int, message domain.Object) {
	w.Header().Set("Content-Type", "application/json")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeWithin))
	w.WriteHeader(status)
	_, _ = w.Write([]byte(domain.Result.Encode(message))) // a call is made and audited whether or not it is read
}

// accepts reports whether an Accept header takes JSON, and a stream of events.
func accepts(header string) (wantsJSON, wantsStream bool) {
	for _, kind := range strings.Split(header, ",") {
		kind, _, _ = strings.Cut(kind, ";")
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "*/*":
			wantsJSON, wantsStream = true, true
		case "application/json", "application/*":
			wantsJSON = true
		case "text/event-stream", "text/*":
			wantsStream = true
		}
	}
	return wantsJSON, wantsStream
}

func isJSON(contentType string) bool {
	kinds, _, _ := strings.Cut(contentType, ";")
	for _, kind := range strings.Split(kinds, ",") {
		if strings.TrimSpace(kind) == "application/json" {
			return true
		}
	}
	return false
}

// readPost reads a body as one message. One with no id is a notification, or before 2026 a
// response: neither is answered. Otherwise it returns the error to answer with.
func readPost(body []byte, modern bool) (*message, domain.Object) {
	if text, other := inUTF8(body); other {
		if refusal := unreadable(text); refusal != nil {
			return nil, refusal
		}
		return nil, failure(nil, fault(codeParse, "Parse error"))
	}
	if !utf8.Valid(body) {
		return nil, failure(nil, fault(codeParse, "Parse error"))
	}
	value, err := domain.Decode(body)
	if err != nil || domain.LoneSurrogate(body) {
		if err == nil || errors.Is(err, domain.ErrTooBig) {
			if refusal := unreadable(body); refusal != nil {
				return nil, refusal
			}
		}
		return nil, failure(nil, fault(codeParse, "Parse error"))
	}
	said := "Body must be a single JSON-RPC message"
	if modern {
		said = "Body must be a single JSON-RPC request or notification object"
	}
	object, _ := value.(domain.Object)
	id, hasID := object.Get("id")
	version, _ := object.Get("jsonrpc")
	given, hasMethod := object.Get("method")
	method, named := given.(string)
	params, _ := object.Get("params")
	fits := version == "2.0" && named && (params == nil || isObject(params))
	switch {
	case fits && usableID(id):
		return &message{id, method, params}, nil
	case fits && !hasID,
		// Before 2026 a notification may carry a placeholder for the id it does not have.
		fits && !modern && strings.HasPrefix(method, "notifications/"),
		!modern && version == "2.0" && isResponse(object):
		return &message{method: method, params: params}, nil
	case !hasMethod || !usableID(id):
		id = nil
	}
	return nil, failure(id, fault(codeInvalidRequest, said))
}

// inUTF8 is a body as UTF-8, and whether it was sent as anything else: UTF-16, UTF-32, or
// UTF-8 behind a byte order mark, told apart as Python's json module tells them. Only UTF-8
// is served, as the specification requires: whatever stands between a client and this
// server reads the body as UTF-8, and must see what is run here. The text is made out all
// the same, so that the refusal names its request and a refused call is audited.
func inUTF8(body []byte) (text []byte, other bool) {
	starts := func(prefix ...byte) bool { return bytes.HasPrefix(body, prefix) }
	big, little := binary.ByteOrder(binary.BigEndian), binary.ByteOrder(binary.LittleEndian)
	switch {
	case starts(0, 0, 0xFE, 0xFF):
		return fromUTF32(body[4:], big), true
	case starts(0xFF, 0xFE, 0, 0):
		return fromUTF32(body[4:], little), true
	case starts(0xFE, 0xFF):
		return fromUTF16(body[2:], big), true
	case starts(0xFF, 0xFE):
		return fromUTF16(body[2:], little), true
	case starts(0xEF, 0xBB, 0xBF):
		return body[3:], true
	case len(body) >= 4 && body[0] == 0 && body[1] == 0:
		return fromUTF32(body, big), true
	case len(body) >= 4 && body[0] == 0, len(body) == 2 && body[0] == 0:
		return fromUTF16(body, big), true
	case len(body) >= 4 && body[1] == 0 && body[2] == 0 && body[3] == 0:
		return fromUTF32(body, little), true
	case len(body) >= 4 && body[1] == 0, len(body) == 2 && body[1] == 0:
		return fromUTF16(body, little), true
	}
	return body, false
}

func fromUTF16(body []byte, order binary.ByteOrder) []byte {
	units := make([]uint16, len(body)/2)
	for i := range units {
		units[i] = order.Uint16(body[2*i:])
	}
	return []byte(string(utf16.Decode(units)))
}

func fromUTF32(body []byte, order binary.ByteOrder) []byte {
	out := make([]byte, 0, len(body)/4)
	for ; len(body) >= 4; body = body[4:] {
		char := rune(utf8.RuneError)
		if value := order.Uint32(body); value <= unicode.MaxRune {
			char = rune(value)
		}
		out = utf8.AppendRune(out, char)
	}
	return out
}

func isResponse(object domain.Object) bool {
	id, hasID := object.Get("id")
	if result, _ := object.Get("result"); isObject(result) && usableID(id) {
		return true
	}
	problem, _ := object.Get("error")
	return hasID && (id == nil || usableID(id)) &&
		shape{"code": must(isWhole), "message": must(isText)}.is(problem)
}

// checkRoute refuses a request of 2026 whose envelope is incomplete, or whose headers say
// something other than its body: a gateway may have let it through for what the headers say.
func checkRoute(header http.Header, method string, params domain.Object) domain.Object {
	mismatch := func(text string) domain.Object { return fault(codeHeaderMismatch, text) }
	for _, name := range []string{versionHeader, methodHeader, nameHeader} {
		if len(header.Values(name)) > 1 {
			return mismatch(strings.ToLower(name) + " header appears more than once")
		}
	}
	meta, refused := envelope(params)
	if refused != nil {
		return refused
	}
	// says reports whether a header is there and holds this value.
	says := func(name string, value any) bool {
		given := header.Values(name)
		return len(given) == 1 && any(given[0]) == value
	}
	if version, _ := meta.Get(metaVersion); !says(versionHeader, version) {
		return mismatch("mcp-protocol-version header does not match the request envelope's protocol version")
	}
	if !says(methodHeader, method) {
		return mismatch("mcp-method header does not match the request body's method")
	}
	key := map[string]string{"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}[method]
	if named, _ := params.Get(key); key != "" && named != nil {
		if text, ok := plain(header.Get(nameHeader)); !ok || any(text) != named || len(header.Values(nameHeader)) == 0 {
			return mismatch("mcp-name header does not match the request body's '" + key + "' parameter")
		}
	}
	return checkVersion(meta)
}

// plain is a header's value, which is wrapped in base64 when it could not be sent as it is.
func plain(value string) (text string, ok bool) {
	inside, prefixed := strings.CutPrefix(value, "=?base64?")
	inside, suffixed := strings.CutSuffix(inside, "?=")
	if !prefixed || !suffixed {
		return value, true
	}
	decoded, err := base64.StdEncoding.DecodeString(inside)
	// Only as an encoder writes it, so that one name has one spelling.
	return string(decoded), err == nil && base64.StdEncoding.EncodeToString(decoded) == inside && utf8.Valid(decoded)
}

// stream opens a subscription. Nothing this server lists ever changes, so all it sends is
// the acknowledgement, and then signs of life until the client or the server goes.
func (s *Server) stream(w http.ResponseWriter, r *http.Request, span telemetry.Span, id any, params domain.Object, shared *Posts) {
	if !shared.open() {
		refused := fault(codeInternal, "Subscription limit reached")
		markRefused(span, refused)
		respond(w, http.StatusOK, failure(id, refused))
		return
	}
	defer shared.closed()
	control := http.NewResponseController(w)
	// The request has been read. Were its deadline left, the connection would end with it.
	_ = control.SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	send := func(text string) bool {
		_ = control.SetWriteDeadline(time.Now().Add(writeWithin))
		_, err := w.Write([]byte(text))
		return err == nil && control.Flush() == nil
	}
	alive := time.NewTicker(pingEvery)
	defer alive.Stop()
	open := send("event: message\r\ndata: " + domain.Result.Encode(acknowledgement(id, params)) + "\r\n\r\n")
	for open {
		select {
		case <-alive.C:
			open = send(": ping\r\n\r\n")
		case <-r.Context().Done():
			return
		case <-shared.stopping:
			return
		}
	}
}
