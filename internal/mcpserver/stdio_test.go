package mcpserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestOnlyWellFormedMessagesReachTheSDK(t *testing.T) {
	for _, test := range []struct {
		line    string
		forward bool
		code    int // of the answer, when there is one
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"ping"}`, true, 0},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, true, 0},
		{`not json`, false, 0},
		{`{}`, false, 0},
		{`[]`, false, 0},
		{`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, false, 0},
		{`{"jsonrpc":"2.0","id":1,"method":"ping"} {}`, false, 0},
		{`{"jsonrpc":"2.0","id":1,"result":{}}`, false, 0},
		{`{"jsonrpc":"1.0","id":1,"method":"ping"}`, false, -32600},
		{`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, false, -32600},
		{`{"jsonrpc":"2.0","id":true,"method":"ping"}`, false, -32600},
		{`{"jsonrpc":"2.0","id":1,"method":5}`, false, -32600},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":5}`, false, -32600},
		{`{"jsonrpc":"2.0","id":1,"method":""}`, false, -32601},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, false, -32602},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":5}}`, false, -32602},
		{`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"get_ticket"}}`, false, 0},
		{`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"\ud800"}}`, false, -32700},
		// Each of these ended the session, or was dropped unanswered.
		{`{"jsonrpc":"2.0","id":1,"method":"ping"} ` + "\t", true, 0},
		{`{"jsonrpc":"2.0","id":1,"method":"ping","error":1}`, true, 0},
		{`{"jsonrpc":5,"jsonrpc":"2.0","id":1,"method":"ping"}`, true, 0},
		{`{"jsonrpc":"2.0","id":1,"method":"ping","params":null,"x":1e400}`, true, 0},
		{`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":[NaN,Infinity,-Infinity,"NaN \" Infinity"]}}`, true, 0},
		{`{"jsonrpc":"2.0","id":1,"method":"ping","params":NaN}`, false, -32600},
		{`{"jsonrpc":"2.0","id":NaN,"method":"ping"}`, false, -32600},
		{nested(198), true, 0},
		{strings.Replace(nested(198), "[]", "[1]", 1), false, -32700}, // a value counts too
		{nested(199), false, -32700},
		{nested(20000), false, -32700},
	} {
		forward, answer := screen([]byte(test.line))
		var said struct {
			Error struct{ Code int }
		}
		if answer != nil {
			if err := json.Unmarshal(answer, &said); err != nil {
				t.Fatal(test.line, err)
			}
		}
		if (forward != nil) != test.forward || said.Error.Code != test.code {
			t.Errorf("%.120s: forwarded %.120q, answered %s", test.line, forward, answer)
		}
		var message map[string]json.RawMessage
		if forward != nil && json.Unmarshal(forward, &message) == nil {
			for member := range message {
				if member != "jsonrpc" && member != "id" && member != "method" && member != "params" {
					t.Errorf("%s: passed on %q", test.line, member)
				}
			}
		}
	}
}

func TestAnOverlongLineIsAnsweredAndNotRead(t *testing.T) {
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	in := bufio.NewReader(strings.NewReader(
		`{"jsonrpc":"2.0","id":2,"method":"` + strings.Repeat("x", maxLine) + "\"}\n" + ping + "\r" + ping + "\n"))
	var sdk, out bytes.Buffer
	if err := filter(in, &sdk, &out); err != nil {
		t.Fatal(err)
	}
	if sdk.String() != ping+"\n"+ping+"\n" || !strings.Contains(out.String(), `"id":null`) {
		t.Fatalf("%.80q %q", sdk.String(), out.String())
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
func nested(lists int) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{"x":` +
		strings.Repeat("[", lists) + strings.Repeat("]", lists) + `}}}`
}

func FuzzScreen(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":null}`))
	f.Fuzz(func(t *testing.T, line []byte) {
		if bytes.ContainsAny(line, "\r\n") {
			return
		}
		forward, answer := screen(line)
		for _, message := range [][]byte{forward, answer} {
			if message != nil && (!json.Valid(message) || bytes.ContainsRune(message, '\n')) {
				t.Fatalf("%q: not one line of JSON: %q", line, message)
			}
		}
	})
}
