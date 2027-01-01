package mcpserver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

func TestOnlyWellFormedMessagesAreActedOn(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"`
	for _, test := range []struct {
		line   string
		method string // of the message read, when there is one
		code   int    // of the answer, when there is one
		id     string // in that answer
	}{
		{ping + `}`, "ping", 0, ""},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, "notifications/initialized", 0, ""},
		{`not json`, "", 0, ""},
		{`{}`, "", 0, ""},
		{`[]`, "", 0, ""},
		{`[` + ping + `}]`, "", 0, ""},
		{ping + `} {}`, "", 0, ""},
		{`{"jsonrpc":"2.0","id":1,"result":{}}`, "", 0, ""},
		{`{"jsonrpc":"1.0","id":1,"method":"ping"}`, "", codeInvalidRequest, "1"},
		{`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, "", codeInvalidRequest, "null"},
		{`{"jsonrpc":"2.0","id":true,"method":"ping"}`, "", codeInvalidRequest, "null"},
		{`{"jsonrpc":"2.0","id":NaN,"method":"ping"}`, "", codeInvalidRequest, "null"},
		{`{"jsonrpc":"2.0","id":1,"method":5}`, "", codeInvalidRequest, "1"},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":5}`, "", codeInvalidRequest, "1"},
		{ping + `,"params":NaN}`, "", codeInvalidRequest, "1"},
		{ping + `,"params":{"x":"\ud800"}}`, "", codeParse, "1"},
		{ping + `,"params":{"x":[NaN,Infinity,-Infinity,"NaN \" Infinity"]}}`, "ping", 0, ""},
		{ping + `,"params":{"x":1NaN}}`, "", 0, ""},
		{ping + `,"params":null,"x":1e400}`, "ping", 0, ""},
		{ping + `,"error":1}`, "ping", 0, ""},
		{`{"jsonrpc":5,"jsonrpc":"2.0","id":1,"method":"ping"} ` + "\t", "ping", 0, ""},
		{nested(198, "]"), "tools/call", 0, ""},
		{strings.Replace(nested(198, "]"), "[]", "[1]", 1), "", codeParse, "1"}, // a value counts too
		{nested(199, "]"), "", codeParse, "1"},
		// Past the 10,000 levels at which Go's own decoder gives up.
		{nested(20_000, "]"), "", codeParse, "1"},
		{nested(20_000, "}"), "", 0, ""},
		{ping + `,"x":` + strings.Repeat("9", domain.MaxDigits) + `}`, "ping", 0, ""},
		{ping + `,"x":1` + strings.Repeat("9", domain.MaxDigits) + `}`, "", codeParse, "null"},
		{ping + `,"x":1` + strings.Repeat("9", domain.MaxDigits) + `.5}`, "", codeParse, "1"},
	} {
		message, answer := parse([]byte(test.line))
		method, code, id := "", 0, ""
		if message != nil {
			method = message.method
		}
		if answer != nil {
			var said struct {
				ID    json.RawMessage
				Error struct{ Code int }
			}
			if err := json.Unmarshal([]byte(domain.Result.Encode(answer)), &said); err != nil {
				t.Fatal(test.line, err)
			}
			code, id = said.Error.Code, string(said.ID)
		}
		if method != test.method || code != test.code || id != test.id {
			t.Errorf("%.120s: read %q, answered %d to %s", test.line, method, code, id)
		}
	}
}

// A line longer than the limit is refused, not kept, and the next one is read as usual.
func TestAMessageMayBeAsLongAsTheLimit(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	const pong = `{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"
	const refused = `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Message longer than 70000 bytes"}}` + "\n"
	long := func(length int) string {
		const before, after = `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"`, `"}}`
		return before + strings.Repeat("x", length-len(before)-len(after)) + after
	}
	for name, test := range map[string]struct {
		limit      int
		sent, want string
	}{
		"at the limit":         {70_000, long(70_000) + "\n" + ping, pong + pong},
		"past the limit":       {70_000, long(70_001) + "\n" + ping, refused + pong},
		"far past the limit":   {70_000, long(5_000_000) + "\n" + ping, refused + pong},
		"past it, and the end": {70_000, long(70_001), refused},
		"by default":           {0, long(DefaultMaxMessage) + "\n", pong},
		"raised":               {17 << 20, long(17 << 20), pong},
		// White space, wherever they are: two messages on one line are none.
		"carriage returns": {0, ping + "\r\n\r\n{\r" + ping[1:] + "\n" + ping + "\r" + ping, pong + pong},
	} {
		var out bytes.Buffer
		server := &Server{Service: service.New(service.Config{}), MaxMessage: test.limit, Log: slog.New(slog.DiscardHandler)}
		if err := server.Serve(strings.NewReader(test.sent), &out); err != nil {
			t.Fatal(name, err)
		}
		if out.String() != test.want {
			t.Errorf("%s: %q", name, out.String())
		}
	}
}

// The setting cannot be so low that a call the tools accept is refused.
func TestTheLeastLimitFitsTheLongestCall(t *testing.T) {
	note := strings.Repeat(`\ud83d\ude00`, domain.MaxNoteChars)
	if len(note)*2 > LeastMaxMessage {
		t.Errorf("a note may take %d bytes of the %d", len(note), LeastMaxMessage)
	}
}

// What Python's bytes.decode("utf-8", "replace") makes of broken sequences.
func TestBrokenTextIsReadAsPythonReadsIt(t *testing.T) {
	const r = "\ufffd"
	for in, want := range map[string]string{
		"\xe2\x82": r, "\xf0\x80\x80": r + r + r, "\xed\xa0\x80": r + r + r, "\xc0\xaf": r + r,
		"a\xff\xfeb": "a" + r + r + "b", "\xf4\x90\x80\x80": r + r + r + r, "\xe0\xa0": r,
		"\xc2A": r + "A", "\xf1\x80\x80A": r + "A", "caf\u00e9 " + r: "caf\u00e9 " + r,
	} {
		if got := string(replaceInvalid([]byte(in))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// nested is a call whose arguments hold this many lists, one inside another.
func nested(lists int, closing string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{"x":` +
		strings.Repeat("[", lists) + strings.Repeat(closing, lists) + `}}}`
}

// These once took minutes and gigabytes: a stand-in for NaN was made longer until the line
// did not hold it, and then written once for every NaN.
func TestAShortLineIsReadQuickly(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"y":"0e` + strings.Repeat("7", 400_000) +
		`","x":[` + strings.Repeat("NaN,", 100_000) + `0]}}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	message, _ := parse(line)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; message == nil || took > 2*time.Second || used > 200 {
		t.Errorf("read: %v, in %v and %d MiB", message != nil, took, used)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"y":"0e7777","x":[NaN,NaN]}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":null,"x":[NaN,-Infinity]}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":"\ud800","method":"ping"}`))
	f.Fuzz(func(t *testing.T, line []byte) {
		message, answer := parse(line)
		if message != nil && answer != nil {
			t.Fatalf("%q: read and refused", line)
		}
		if message != nil && message.params != nil && !isObject(message.params) {
			t.Fatalf("%q: params %T", line, message.params)
		}
		if answer != nil {
			if said := domain.Result.Encode(answer); !json.Valid([]byte(said)) || strings.Contains(said, "\n") {
				t.Fatalf("%q: not one line of JSON: %q", line, said)
			}
		}
	})
}

// FuzzServe sends whole conversations, which must end, answer in JSON and never crash.
func FuzzServe(f *testing.F) {
	const envelope = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
		`"io.modelcontextprotocol/clientCapabilities":{}}`
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25",` +
		`"capabilities":{},"clientInfo":{"name":"x","version":"1"}}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"x"}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notifications":` +
		`{"toolsListChanged":true,"resourceSubscriptions":["x"]},` + envelope + "}}\n" +
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`))
	f.Fuzz(func(t *testing.T, sent []byte) {
		// These two reach the service, which has fuzz tests of its own.
		if bytes.Contains(sent, []byte("tools")) || bytes.Contains(sent, []byte(`\u`)) {
			if !bytes.Contains(sent, []byte("toolsListChanged")) || bytes.Contains(sent, []byte("tools/")) {
				return
			}
		}
		var out bytes.Buffer
		if err := (&Server{Service: service.New(service.Config{})}).Serve(bytes.NewReader(sent), &out); err != nil {
			t.Fatal(err)
		}
		for line := range bytes.Lines(out.Bytes()) {
			if !json.Valid(line) {
				t.Fatalf("%q: answered %q", sent, line)
			}
		}
	})
}
