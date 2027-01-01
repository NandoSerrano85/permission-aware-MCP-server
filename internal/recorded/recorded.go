// Package recorded reads what the Python server answered, for the tests that hold this
// server to it. See README.md.
package recorded

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Text is a text as the recordings spell it: a string; a list of strings and of [text, count]
// for what is repeated; or {"same": n}, the nth of the file's shared texts.
type Text struct{ raw json.RawMessage }

// UnmarshalJSON keeps the spelling: a shared text is known only once the file is read.
func (t *Text) UnmarshalJSON(data []byte) error {
	t.raw = bytes.Clone(data)
	return nil
}

// In spells the text out, with the shared texts of its file.
func (t Text) In(tb testing.TB, shared []Text) string {
	tb.Helper()
	var whole string
	var parts []json.RawMessage
	var same struct{ Same *int }
	switch {
	case len(t.raw) == 0:
		return ""
	case json.Unmarshal(t.raw, &whole) == nil:
		return whole
	case json.Unmarshal(t.raw, &same) == nil && same.Same != nil:
		return shared[*same.Same].In(tb, nil)
	case json.Unmarshal(t.raw, &parts) != nil:
		tb.Fatalf("not a text: %.100s", t.raw)
	}
	var out strings.Builder
	for _, part := range parts {
		var repeated [2]any
		if json.Unmarshal(part, &whole) == nil {
			out.WriteString(whole)
		} else if err := json.Unmarshal(part, &repeated); err == nil {
			out.WriteString(strings.Repeat(repeated[0].(string), int(repeated[1].(float64))))
		} else {
			tb.Fatalf("not a part of a text: %.100s", part)
		}
	}
	return out.String()
}

// Is tells whether the text is spelled as an object with this key, and gives its value.
func (t Text) Is(key string) (string, bool) {
	var of map[string]any
	if json.Unmarshal(t.raw, &of) != nil {
		return "", false
	}
	value, ok := of[key].(string)
	return value, ok
}

// Load reads one of the files of this folder into a value.
func Load(tb testing.TB, name string, into any) {
	tb.Helper()
	_, here, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(here), name))
	if err != nil {
		tb.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		tb.Fatal(err)
	}
}

// What differs from run to run, or follows the version of a library of the Python server's.
var changing = regexp.MustCompile(`chg_[\w-]+|(errors\.pydantic\.dev/)[\d.]+/`)

// Plain is a text without what differs from run to run.
func Plain(text string) string {
	return changing.ReplaceAllStringFunc(text, func(found string) string {
		if strings.HasPrefix(found, "chg_") {
			return "chg"
		}
		return "errors.pydantic.dev/"
	})
}

// SameJSON tells whether two texts hold the same JSON, each number as it is spelled.
func SameJSON(got, want string) bool {
	read := func(text string) (value any, ok bool) {
		decoder := json.NewDecoder(strings.NewReader(text))
		decoder.UseNumber()
		return value, decoder.Decode(&value) == nil && !decoder.More()
	}
	a, ok := read(got)
	b, also := read(want)
	return ok && also && reflect.DeepEqual(a, b)
}
