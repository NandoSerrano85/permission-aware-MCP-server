package mcpserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// JSON-RPC and MCP error codes.
const (
	codeParse              = -32700
	codeInvalidRequest     = -32600
	codeMethodNotFound     = -32601
	codeInvalidParams      = -32602
	codeInternal           = -32603
	codeClosed             = -32000
	codeUnsupportedVersion = -32022
)

// message is a request, or a notification when it has no id.
type message struct {
	id     any // a string or a json.Number holding a whole number; nil for none
	method string
	params any // a domain.Object, or nil for none
}

// Serve answers the messages on in, one to a line, until it ends. Python sets no limit on
// a line's length, and neither does this: the client is the process that started it.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	c := &conversation{server: s, out: out, version: latestHandshake, running: map[string]*pending{}}
	reader := bufio.NewReader(in)
	for {
		read, err := reader.ReadBytes('\n')
		// Python reads text with universal newlines, where a carriage return ends a line.
		for line := range bytes.SplitSeq(bytes.TrimRight(read, "\r\n"), []byte{'\r'}) {
			if len(bytes.TrimSpace(line)) > 0 {
				c.receive(line)
			}
		}
		if err != nil {
			c.finish()
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return errors.Join(err, c.failed)
		}
	}
}

// parse reads one line as the Python server does. It returns the message, or the error to
// answer with, or neither for a line that is dropped: one that is not JSON, or no request.
func parse(line []byte) (*message, domain.Object) {
	line = replaceInvalid(line)
	value, err := domain.Decode(line)
	switch {
	case errors.Is(err, domain.ErrLongInteger):
		return nil, failure(nil, fault(codeParse, "Parse error"))
	case errors.Is(err, domain.ErrTooBig) || (err == nil && domain.LoneSurrogate(line)):
		return nil, unreadable(line)
	case err != nil:
		return nil, nil
	}
	object, ok := value.(domain.Object)
	if !ok {
		return nil, nil
	}
	version, _ := object.Get("jsonrpc")
	id, hasID := object.Get("id")
	given, hasMethod := object.Get("method")
	params, _ := object.Get("params")
	method, isText := given.(string)
	_, isObject := params.(domain.Object)
	if !hasMethod {
		return nil, nil // the server asks the client nothing, so it expects no responses
	}
	usable := usableID(id)
	fits := version == "2.0" && isText && (params == nil || isObject)
	switch {
	case fits && usable:
		return &message{id, method, params}, nil
	// A notification may carry a placeholder for the id it does not have.
	case fits && (!hasID || strings.HasPrefix(method, "notifications/")):
		return &message{nil, method, params}, nil
	case !hasID || (strings.HasPrefix(method, "notifications/") && !usable):
		return nil, nil
	case !usable:
		id = nil
	}
	return nil, failure(id, fault(codeInvalidRequest, "Invalid request"))
}

// unreadable answers a request that is JSON but nested too deeply, or that holds half a
// surrogate pair or too long a number, with its id if that much can be made out.
func unreadable(line []byte) domain.Object {
	members, err := domain.Members(line)
	if errors.Is(err, domain.ErrLongInteger) {
		return failure(nil, fault(codeParse, "Parse error"))
	}
	if err != nil {
		return nil
	}
	rawID, hasID := members["id"]
	rawMethod, hasMethod := members["method"]
	if !hasID || !hasMethod {
		return nil
	}
	id, err := domain.Decode(rawID)
	usable := err == nil && usableID(id)
	var method string
	if json.Unmarshal(rawMethod, &method) == nil && strings.HasPrefix(method, "notifications/") && !usable {
		return nil
	}
	if !usable || domain.LoneSurrogate(rawID) { // half a pair could not be sent back
		id = nil
	}
	return failure(id, fault(codeParse, "Parse error"))
}

// usableID reports a string or a whole number.
func usableID(id any) bool {
	switch v := id.(type) {
	case string:
		return true
	case json.Number:
		return !strings.ContainsAny(string(v), ".eE")
	}
	return false
}

// fault is a JSON-RPC error, with data when any is given.
func fault(code int, text string, data ...any) domain.Object {
	out := domain.Object{{Key: "code", Value: code}, {Key: "message", Value: text}}
	if len(data) > 0 {
		out = append(out, domain.Field{Key: "data", Value: data[0]})
	}
	return out
}

// failure is the response that carries a fault. A nil id is sent as null.
func failure(id any, fault domain.Object) domain.Object {
	return domain.Object{{Key: "jsonrpc", Value: "2.0"}, {Key: "id", Value: id}, {Key: "error", Value: fault}}
}

// replaceInvalid puts one U+FFFD in place of each broken UTF-8 sequence, as Python's
// decoder does. Go's would put one in place of each byte, and the two servers would then
// count, keep and hash different text.
func replaceInvalid(line []byte) []byte {
	if utf8.Valid(line) {
		return line
	}
	out := make([]byte, 0, len(line))
	for len(line) > 0 {
		r, size := utf8.DecodeRune(line)
		if r != utf8.RuneError || size > 1 {
			out = append(out, line[:size]...)
		} else {
			size = brokenLength(line)
			out = utf8.AppendRune(out, utf8.RuneError)
		}
		line = line[size:]
	}
	return out
}

// brokenLength is how many bytes of a broken sequence count as one: the longest start of a
// well-formed one (Unicode table 3-7), and at least one byte.
func brokenLength(b []byte) int {
	lead, low, high, need := b[0], byte(0x80), byte(0xbf), 0
	switch {
	case lead >= 0xc2 && lead <= 0xdf:
		need = 2
	case lead >= 0xe0 && lead <= 0xef:
		need = 3
		if lead == 0xe0 {
			low = 0xa0
		}
		if lead == 0xed {
			high = 0x9f
		}
	case lead >= 0xf0 && lead <= 0xf4:
		need = 4
		if lead == 0xf0 {
			low = 0x90
		}
		if lead == 0xf4 {
			high = 0x8f
		}
	}
	n := 1
	for n < need && n < len(b) && b[n] >= low && b[n] <= high {
		n, low, high = n+1, 0x80, 0xbf
	}
	return n
}
