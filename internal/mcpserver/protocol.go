package mcpserver

// The part of the Model Context Protocol this server speaks, answered as the Python
// server's SDK answers it. http.go has what only Streamable HTTP needs, stdio.go what only
// stdio does. tests/test_go_protocol.py sends both servers the same lines, and
// tests/test_go_remote.py the same HTTP requests.
//
// The Go SDK is not used for this. It speaks the protocol by rules of its own: it runs one
// of several calls that share an id, rounds ids past 64 bits, sorts the tool list, refuses
// a second handshake and leaves out members the Python server sends. Correcting each reply
// took more code than answering. Its client tests this server.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// The protocol has two eras. Up to 2025 a connection opens with a handshake that settles a
// version; from 2026 every request carries its version in an envelope. The first request
// decides which a connection speaks.
const (
	latestHandshake = "2025-11-25"
	modernVersion   = "2026-07-28"

	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaClient       = "io.modelcontextprotocol/clientInfo"
	metaLogLevel     = "io.modelcontextprotocol/logLevel"
	metaServer       = "io.modelcontextprotocol/serverInfo"
	metaSubscription = "io.modelcontextprotocol/subscriptionId"

	maxSubscriptions = 1024

	// Calls take turns at the state store, so more at once would only wait in memory. While
	// this many run, no further message is read.
	maxCalls = 64
)

var handshakeVersions = []string{"2024-11-05", "2025-03-26", "2025-06-18", latestHandshake}

// conversation is one connection. receive and finish are called from one goroutine; the
// tool calls it starts run beside it.
type conversation struct {
	server *Server
	ctx    context.Context // the trace its requests belong to, unless they say otherwise

	opened   bool   // the first request has come
	modern   bool   // it carried an envelope
	accepted bool   // the handshake is done
	version  string // settled by the handshake, or by the era

	subscriptions []*pending

	calls sync.WaitGroup
	slots chan struct{} // holds one for each call under way

	answered func(domain.Object) // takes what is sent, over HTTP, in place of out

	mu      sync.Mutex // guards what follows
	out     io.Writer
	failed  error
	broken  chan struct{}       // closed when out can no longer be written
	running map[string]*pending // by id, the newest if several share one
}

// pending is a request not yet answered.
type pending struct {
	id        any
	span      telemetry.Span // a subscription's, which ends with it
	cancelled bool           // the client no longer wants the answer
}

// receive handles one line.
func (c *conversation) receive(line []byte) {
	m, refusal := parse(line)
	switch {
	case refusal != nil:
		if name, isCall := malformedCall(line); isCall {
			fault, _ := refusal.Get("error")
			// Its arguments may not be readable, so none are passed on.
			c.server.malformed(name, nil, fault.(domain.Object))
		}
		c.send(refusal)
	case m == nil:
	case m.id == nil:
		c.notified(m)
	default:
		c.requested(m)
	}
}

func (c *conversation) requested(m *message) {
	params, _ := m.params.(domain.Object)
	if !c.opened {
		c.opened, c.modern = true, m.method != "initialize" && enveloped(params)
	}
	if c.modern {
		c.version = modernVersion
	}
	if refused := c.gate(m, params); refused != nil {
		c.turnAway(m, params, refused)
		return
	}
	c.serve(m, params)
}

// turnAway answers a request that is not one of this era. It is given no span of its own:
// nothing it says of itself can be relied on.
func (c *conversation) turnAway(m *message, params, refused domain.Object) {
	c.server.refusedCall(m, params, refused)
	c.send(failure(m.id, refused))
}

// refusedCall audits a request answered with a protocol error, if it is a tool call.
func (s *Server) refusedCall(m *message, params, refused domain.Object) {
	if m.method == "tools/call" {
		name, _ := params.Get("name")
		arguments, _ := params.Get("arguments")
		s.malformed(name, arguments, refused)
	}
}

// serve answers a request of this era, in a span of its own.
func (c *conversation) serve(m *message, params domain.Object) {
	ctx, span := c.trace(m, params)
	server := c.server.in(ctx)
	if refused := c.admit(m, params); refused != nil {
		server.refusedCall(m, params, refused)
		c.refuse(m.id, refused, span)
		return
	}
	switch m.method {
	case "tools/call":
		c.callTool(server, span, m.id, params)
		return
	case "subscriptions/listen":
		c.listen(span, m.id, params)
		return
	}
	result, refused := c.answer(m.method, params)
	if refused != nil {
		c.refuse(m.id, refused, span)
		return
	}
	span.End()
	c.reply(m.id, result)
}

// refuse answers a request with a protocol error, and ends its span with the error's code.
func (c *conversation) refuse(id any, refused domain.Object, span telemetry.Span) {
	code, _ := refused.Get("code")
	text := fmt.Sprint(code)
	span.Set(telemetry.Text("rpc.response.status_code", text))
	span.Fail(text)
	span.End()
	c.send(failure(id, refused))
}

// gate refuses a request of the wrong era.
func (c *conversation) gate(m *message, params domain.Object) domain.Object {
	if c.modern {
		return checkEnvelope(m.method, params)
	}
	if m.method != "initialize" && enveloped(params) {
		return fault(codeInvalidRequest, "this connection serves the handshake protocol era; "+
			"requests carrying the 2026-07-28 envelope are not accepted on it")
	}
	return nil
}

// admit refuses a request of the wrong version, method, shape or moment.
func (c *conversation) admit(m *message, params domain.Object) domain.Object {
	// State a server hands out when it needs another round. This one never does, so any that
	// comes back is made up.
	if state, _ := params.Get("requestState"); state != nil && carriesState(m.method) {
		return fault(codeInvalidParams, "Invalid or expired requestState",
			domain.Object{{Key: "reason", Value: "invalid_request_state"}})
	}
	known, ok := methods[m.method]
	if !ok || c.version < known.since || (known.until != "" && c.version > known.until) {
		return fault(codeMethodNotFound, "Method not found", m.method)
	}
	// The shape is checked first even for a method this server does not offer.
	if !known.fits(m.params, c.modern) {
		return fault(codeInvalidParams, "Invalid request parameters", "")
	}
	if !known.served {
		return fault(codeMethodNotFound, "Method not found", m.method)
	}
	if !c.modern && !c.accepted && m.method != "initialize" && m.method != "ping" {
		return fault(codeInvalidParams, "Received request before initialization was complete", "")
	}
	// A client's answers to what a server asked it. This one never asks. The Python server
	// ignores answers that are well formed; here any at all are refused.
	if answers, _ := params.Get("inputResponses"); answers != nil && carriesState(m.method) {
		if object, ok := answers.(domain.Object); !ok || len(object) > 0 {
			return fault(codeInvalidParams, "Invalid request parameters", "")
		}
	}
	return nil
}

// carriesState reports a method that a server may answer by asking for another round.
func carriesState(method string) bool {
	return method == "tools/call" || method == "prompts/get" || method == "resources/read"
}

func enveloped(params domain.Object) bool {
	meta, _ := params.Get("_meta")
	object, _ := meta.(domain.Object)
	_, found := object.Get(metaVersion)
	return found
}

var supportedVersions = domain.Field{Key: "supported", Value: []string{modernVersion}}

func unsupported(version any) domain.Object {
	return fault(codeUnsupportedVersion, "Unsupported protocol version",
		domain.Object{supportedVersions, {Key: "requested", Value: version}})
}

func checkEnvelope(method string, params domain.Object) domain.Object {
	if method == "initialize" {
		data := domain.Object{supportedVersions}
		if requested, _ := params.Get("protocolVersion"); isText(requested) {
			data = append(data, domain.Field{Key: "requested", Value: requested})
		}
		return fault(codeUnsupportedVersion, "connection is serving the 2026-07-28 protocol; "+
			"the initialize handshake is not accepted", data)
	}
	meta, refused := envelope(params)
	if refused != nil {
		return refused
	}
	return checkVersion(meta)
}

// envelope is what a request of 2026 carries about itself, or why it is not one.
func envelope(params domain.Object) (meta, refused domain.Object) {
	given, _ := params.Get("_meta")
	meta, ok := given.(domain.Object)
	if !ok {
		return nil, fault(codeInvalidParams, "params._meta must be an object carrying the required '"+
			metaVersion+"' and '"+metaCapabilities+"' envelope keys")
	}
	var missing []string
	for _, key := range []string{metaVersion, metaCapabilities} {
		if _, found := meta.Get(key); !found {
			missing = append(missing, key)
		}
	}
	if missing != nil {
		return nil, fault(codeInvalidParams,
			"params._meta is missing the required envelope key(s): "+strings.Join(missing, ", "))
	}
	return meta, nil
}

func checkVersion(meta domain.Object) domain.Object {
	version, _ := meta.Get(metaVersion)
	switch {
	case !isText(version):
		return fault(codeInvalidParams, "the protocol-version envelope value must be a string")
	case version != modernVersion:
		return unsupported(version)
	}
	return nil
}

// answer is the result of every method that needs no goroutine and is answered at once.
func (c *conversation) answer(method string, params domain.Object) (result, refused domain.Object) {
	text := func(name string) string {
		value, _ := params.Get(name)
		s, _ := value.(string)
		return s
	}
	empty := func(name string) (result, refused domain.Object) {
		return c.cached(domain.Object{{Key: name, Value: []any{}}}, 0), nil
	}
	switch method {
	case "initialize":
		c.accepted, c.version = true, latestHandshake
		if asked := text("protocolVersion"); slices.Contains(handshakeVersions, asked) {
			c.version = asked
		}
		return domain.Object{
			{Key: "protocolVersion", Value: c.version},
			{Key: "capabilities", Value: capabilities(false)},
			{Key: "serverInfo", Value: serverInfo()},
			{Key: "instructions", Value: c.server.instructions()},
		}, nil
	case "server/discover":
		return c.cached(domain.Object{
			{Key: "supportedVersions", Value: []string{modernVersion}},
			{Key: "capabilities", Value: capabilities(true)},
			{Key: "instructions", Value: c.server.instructions()},
		}, 0), nil
	case "tools/list":
		tools, err := c.server.visible()
		if err != nil {
			c.server.Log.Error("could not list the tools", "error", err)
			return nil, fault(codeInternal, "Internal server error")
		}
		return c.cached(domain.Object{{Key: "tools", Value: tools}}, toolListTTL), nil
	case "resources/list":
		return empty("resources")
	case "resources/templates/list":
		return empty("resourceTemplates")
	case "prompts/list":
		return empty("prompts")
	case "resources/read":
		return nil, fault(codeInvalidParams, "Unknown resource: "+text("uri"),
			domain.Object{{Key: "uri", Value: text("uri")}})
	case "prompts/get":
		return nil, fault(codeInvalidParams, "Unknown prompt: "+text("name"))
	}
	return domain.Object{}, nil // ping
}

// capabilities are what the server says it offers. The Python server says that lists may
// change, in the later era, because its SDK could tell a client so; they never do.
func capabilities(changes bool) domain.Object {
	changed := domain.Field{Key: "listChanged", Value: changes}
	return domain.Object{
		{Key: "prompts", Value: domain.Object{changed}},
		{Key: "resources", Value: domain.Object{{Key: "subscribe", Value: changes}, changed}},
		{Key: "tools", Value: domain.Object{changed}},
	}
}

func serverInfo() domain.Object {
	return domain.Object{{Key: "name", Value: "ticket-mcp"}, {Key: "version", Value: Version}}
}

// cached says how long a result may be kept, which only the later era has words for.
// "private", because what is listed depends on the user.
func (c *conversation) cached(result domain.Object, milliseconds int) domain.Object {
	if !c.modern {
		return result
	}
	return append(result, domain.Field{Key: "ttlMs", Value: milliseconds},
		domain.Field{Key: "cacheScope", Value: "private"})
}

func (c *conversation) callTool(server *Server, span telemetry.Span, id any, params domain.Object) {
	name, _ := params.Get("name")
	given, _ := params.Get("arguments")
	tool, _ := name.(string)
	arguments, _ := given.(domain.Object)
	if arguments == nil {
		arguments = domain.Object{}
	}
	select {
	case c.slots <- struct{}{}:
	case <-c.broken:
		span.Fail("cancelled")
		span.End()
		return
	}
	p := c.begin(id)
	c.calls.Go(func() {
		defer func() { <-c.slots }()
		text, isError := server.call(tool, arguments)
		if isError {
			span.Fail("tool_error")
		}
		span.End()
		// A cancelled call has still been made and audited; only its answer is dropped.
		if c.end(p) {
			c.reply(id, domain.Object{
				{Key: "content", Value: []any{domain.Object{{Key: "type", Value: "text"}, {Key: "text", Value: text}}}},
				{Key: "isError", Value: isError},
			})
		}
	})
}

// listen opens a subscription. Nothing this server lists ever changes, so all it sends is
// the acknowledgement, and the request stays open until it is cancelled.
func (c *conversation) listen(span telemetry.Span, id any, params domain.Object) {
	if len(c.subscriptions) >= maxSubscriptions {
		c.refuse(id, fault(codeInternal, "Subscription limit reached"), span)
		return
	}
	p := c.begin(id)
	p.span = span
	c.subscriptions = append(c.subscriptions, p)
	c.send(acknowledgement(id, params))
}

// acknowledgement says which of the changes a client asked to hear of it will hear of.
func acknowledgement(id any, params domain.Object) domain.Object {
	given, _ := params.Get("notifications")
	filter, _ := given.(domain.Object)
	honored := domain.Object{}
	for _, kind := range []string{"toolsListChanged", "promptsListChanged", "resourcesListChanged"} {
		if wanted, _ := filter.Get(kind); truthy(wanted) {
			honored = append(honored, domain.Field{Key: kind, Value: true})
		}
	}
	if uris, _ := filter.Get("resourceSubscriptions"); uris != nil {
		if list, ok := uris.([]any); ok && len(list) > 0 {
			honored = append(honored, domain.Field{Key: "resourceSubscriptions", Value: list})
		}
	}
	return domain.Object{
		{Key: "jsonrpc", Value: "2.0"},
		{Key: "method", Value: "notifications/subscriptions/acknowledged"},
		{Key: "params", Value: domain.Object{
			{Key: "notifications", Value: honored},
			{Key: "_meta", Value: domain.Object{{Key: metaSubscription, Value: id}}},
		}},
	}
}

func (c *conversation) notified(m *message) {
	params, _ := m.params.(domain.Object)
	_, span := c.trace(m, params)
	defer span.End()
	switch m.method {
	case "notifications/initialized":
		if !c.modern {
			c.accepted = true
		}
	case "notifications/cancelled":
		id, _ := params.Get("requestId")
		c.mu.Lock()
		defer c.mu.Unlock()
		if p := c.running[key(id)]; p != nil && usableID(id) {
			p.cancelled = true
			if at := slices.Index(c.subscriptions, p); at >= 0 {
				c.subscriptions = slices.Delete(c.subscriptions, at, at+1)
				delete(c.running, key(id))
				p.span.End()
			}
		}
	}
}

// key is what a request is found by when it is cancelled. As in the Python server, "7"
// finds 7.
func key(id any) string {
	switch v := id.(type) {
	case string:
		return v
	case json.Number:
		return string(v)
	}
	return ""
}

func (c *conversation) begin(id any) *pending {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := &pending{id: id}
	c.running[key(id)] = p
	return p
}

// end reports whether the request is still to be answered.
func (c *conversation) end(p *pending) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[key(p.id)] == p { // not a newer request with the same id
		delete(c.running, key(p.id))
	}
	return !p.cancelled
}

// finish waits for the calls under way, so that each is audited and answered, and ends the
// subscriptions. It returns what went wrong with writing, if anything did.
func (c *conversation) finish() error {
	c.calls.Wait()
	for _, p := range c.subscriptions {
		p.span.End()
		c.send(failure(p.id, fault(codeClosed, "Connection closed")))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failed
}

// gone reports that nobody can be answered any more, so nothing new is started.
func (c *conversation) gone() bool {
	select {
	case <-c.broken:
		return true
	default:
		return false
	}
}

func (c *conversation) reply(id any, result domain.Object) {
	if c.modern {
		result = append(result, domain.Field{Key: "resultType", Value: "complete"},
			domain.Field{Key: "_meta", Value: domain.Object{{Key: metaServer, Value: serverInfo()}}})
	}
	c.send(domain.Object{{Key: "jsonrpc", Value: "2.0"}, {Key: "id", Value: id}, {Key: "result", Value: result}})
}

func (c *conversation) send(message domain.Object) {
	if c.answered != nil {
		c.answered(message)
		return
	}
	line := append([]byte(domain.Result.Encode(message)), '\n')
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed != nil {
		return
	}
	if _, err := c.out.Write(line); err != nil {
		c.failed = err
		close(c.broken)
	}
}
