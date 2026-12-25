package mcpserver

// The SDK ends the session, or stops answering, on several kinds of input the Python server
// takes in its stride. This filter in front of it reads each line as the Python server does,
// drops or answers what that server would, and hands the SDK only messages it has built
// itself from the members a request has.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// The longest line read; a longer one is answered with a parse error and not read. Python
// has no limit. No call a tool takes comes near this one.
const maxLine = 64 << 20

// Stdio is the stdio transport over in and out.
func Stdio(in io.Reader, out io.Writer) mcp.Transport {
	shared := &lockedWriter{out: out}
	reader, writer := io.Pipe()
	go func() { _ = writer.CloseWithError(filter(bufio.NewReader(in), writer, shared)) }()
	return &mcp.IOTransport{Reader: reader, Writer: shared, MaxLineLength: 2 * maxLine}
}

// lockedWriter keeps the SDK's answers and the filter's from interleaving.
type lockedWriter struct {
	mu  sync.Mutex
	out io.Writer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}

// Close leaves the process's output open.
func (w *lockedWriter) Close() error { return nil }

// filter passes well-formed messages from in to the SDK, and answers or drops the rest.
func filter(in *bufio.Reader, sdk, out io.Writer) error {
	for {
		read, long, err := readLine(in)
		lines := [][]byte{read}
		if long {
			lines = nil
			if _, writeErr := out.Write(append(failure(nil, jsonrpc.CodeParseError, "Parse error"), '\n')); writeErr != nil {
				return writeErr
			}
		}
		// Python reads text with universal newlines, where a carriage return ends a line.
		if !long {
			lines = bytes.Split(read, []byte{'\r'})
		}
		for _, line := range lines {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			forward, answer := screen(line)
			if answer != nil {
				if _, writeErr := out.Write(append(answer, '\n')); writeErr != nil {
					return writeErr
				}
			}
			if forward != nil {
				if _, writeErr := sdk.Write(append(forward, '\n')); writeErr != nil {
					return writeErr
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// readLine reads one line; long reports one over maxLine, which is consumed and not kept.
func readLine(in *bufio.Reader) (line []byte, long bool, err error) {
	for {
		part, err := in.ReadSlice('\n')
		if !long {
			line = append(line, part...)
			if len(line) > maxLine {
				line, long = nil, true
			}
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return bytes.TrimRight(line, "\r\n"), long, err
		}
	}
}

// screen decides what becomes of one line: the message to forward, the answer to send, or
// neither.
func screen(line []byte) (forward, answer []byte) {
	line = withoutConstants(replaceInvalid(line))
	value, err := domain.Decode(line)
	deep := errors.Is(err, domain.ErrTooDeep)
	if err != nil && !deep {
		return nil, nil
	}
	// The members as written, the last of any repeated one, to be passed on untouched.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(line, &members); err != nil {
		if deep {
			return nil, failure(nil, jsonrpc.CodeParseError, "Parse error")
		}
		return nil, nil
	}
	rawMethod, hasMethod := members["method"]
	if !hasMethod {
		return nil, nil // the server asks the client nothing, so it expects no responses
	}
	rawID, hasID := members["id"]
	validID := hasID && usableID(rawID)
	refuse := func(code int, text string) (forward, answer []byte) {
		if !validID {
			return nil, failure(nil, code, text)
		}
		return nil, failure(rawID, code, text)
	}
	if deep || domain.LoneSurrogate(line) {
		if !validID {
			return nil, nil
		}
		return refuse(jsonrpc.CodeParseError, "Parse error")
	}
	message, ok := value.(domain.Object)
	if !ok {
		return nil, nil
	}
	version, _ := message.Get("jsonrpc")
	method, _ := message.Get("method")
	name, isText := method.(string)
	params, hasParams := message.Get("params")
	object, isObject := params.(domain.Object)
	if version != "2.0" || !isText || (hasID && !validID) || (hasParams && params != nil && !isObject) {
		return refuse(jsonrpc.CodeInvalidRequest, "Invalid request")
	}
	if name == "" {
		if !hasID {
			return nil, nil
		}
		return refuse(jsonrpc.CodeMethodNotFound, "Method not found")
	}
	if name == "tools/call" {
		if !hasID {
			return nil, nil // a call with no id could not be answered, so it is not made
		}
		if tool, _ := object.Get("name"); !isString(tool) {
			return refuse(jsonrpc.CodeInvalidParams, "Invalid request parameters")
		}
	}
	forward = []byte(`{"jsonrpc":"2.0",`)
	if hasID {
		forward = append(append(append(forward, `"id":`...), rawID...), ',')
	}
	forward = append(append(forward, `"method":`...), bytes.TrimSpace(rawMethod)...)
	// The SDK does not answer a request whose params are null.
	if hasParams && params != nil {
		forward = append(append(forward, `,"params":`...), members["params"]...)
	}
	return append(forward, '}'), nil
}

// failure is an error response. A nil id is sent as null.
func failure(id json.RawMessage, code int, text string) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	encoded := domain.Result.Encode(domain.Object{{Key: "code", Value: code}, {Key: "message", Value: text}})
	return []byte(`{"jsonrpc":"2.0","id":` + string(id) + `,"error":` + encoded + `}`)
}

func isString(value any) bool {
	_, ok := value.(string)
	return ok
}

// usableID reports a string or a whole number.
func usableID(id json.RawMessage) bool {
	if len(id) == 0 {
		return false
	}
	if id[0] == '"' {
		return true
	}
	return (id[0] == '-' || (id[0] >= '0' && id[0] <= '9')) && !strings.ContainsAny(string(id), ".eE")
}

// withoutConstants replaces NaN, Infinity and -Infinity, which Python's parser takes and
// JSON does not have. No tool takes such a value, so each becomes an empty list, which no
// tool takes either.
func withoutConstants(line []byte) []byte {
	if !bytes.Contains(line, []byte("NaN")) && !bytes.Contains(line, []byte("Infinity")) {
		return line
	}
	out := make([]byte, 0, len(line))
	quoted := false
next:
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quoted && c == '\\' && i+1 < len(line):
			i++
			out = append(out, c, line[i])
			continue
		case c == '"':
			quoted = !quoted
		case !quoted:
			for _, word := range []string{"-Infinity", "Infinity", "NaN"} {
				if bytes.HasPrefix(line[i:], []byte(word)) {
					out = append(out, '[', ']')
					i += len(word) - 1
					continue next
				}
			}
		}
		out = append(out, c)
	}
	return out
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
