package domain

// JSON written and read the way the Python server does it. Hashes of the audit log, of
// call arguments and of pending changes are taken over this text, so it has to match
// Python's json module byte for byte.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Field is one member of an Object.
type Field struct {
	Key   string
	Value any
}

// Object is a JSON object that keeps the order of its members.
type Object []Field

// Get returns the value of key, and whether there is one.
func (o Object) Get(key string) (any, bool) {
	for _, field := range o {
		if field.Key == key {
			return field.Value, true
		}
	}
	return nil, false
}

// Set replaces the value of key where it is, or adds it at the end.
func (o Object) Set(key string, value any) Object {
	for i := range o {
		if o[i].Key == key {
			o[i].Value = value
			return o
		}
	}
	return append(o, Field{key, value})
}

// Format says how to write JSON.
type Format struct {
	ASCII    bool // escape every character outside printable ASCII, as Python does by default
	SortKeys bool
	Indent   int // spaces per level; 0 writes compactly, with no spaces at all
}

var (
	// Canonical is json.dumps(sort_keys=True, separators=(",", ":")).
	Canonical = Format{ASCII: true, SortKeys: true}
	// Result is how tool results are written: ensure_ascii=False, compact.
	Result = Format{}
)

// Encode writes value, which is made of Object, []any, []string, string, bool, nil, int,
// int64, float64, json.Number and *string.
func (f Format) Encode(value any) string {
	var out strings.Builder
	f.write(&out, value, 0)
	return out.String()
}

func (f Format) write(out *strings.Builder, value any, depth int) {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case int:
		out.WriteString(strconv.Itoa(v))
	case int64:
		out.WriteString(strconv.FormatInt(v, 10))
	case float64:
		out.WriteString(Float(v))
	case json.Number:
		out.WriteString(number(v))
	case string:
		f.writeString(out, v)
	case *string:
		if v == nil {
			out.WriteString("null")
		} else {
			f.writeString(out, *v)
		}
	case []string:
		items := make([]any, len(v))
		for i, item := range v {
			items[i] = item
		}
		f.write(out, items, depth)
	case []any:
		f.open(out, '[', len(v))
		for i, item := range v {
			f.next(out, i, depth+1)
			f.write(out, item, depth+1)
		}
		f.close(out, ']', len(v), depth)
	case Object:
		if f.SortKeys {
			v = slices.Clone(v)
			// Byte order of UTF-8 is code point order, which is how Python sorts keys.
			slices.SortStableFunc(v, func(a, b Field) int { return strings.Compare(a.Key, b.Key) })
		}
		f.open(out, '{', len(v))
		for i, field := range v {
			f.next(out, i, depth+1)
			f.writeString(out, field.Key)
			out.WriteByte(':')
			if f.Indent > 0 {
				out.WriteByte(' ')
			}
			f.write(out, field.Value, depth+1)
		}
		f.close(out, '}', len(v), depth)
	default:
		panic(fmt.Sprintf("pyjson: cannot write %T", value))
	}
}

func (f Format) open(out *strings.Builder, bracket byte, _ int) { out.WriteByte(bracket) }

func (f Format) next(out *strings.Builder, index, depth int) {
	if index > 0 {
		out.WriteByte(',')
	}
	if f.Indent > 0 {
		out.WriteByte('\n')
		out.WriteString(strings.Repeat(" ", f.Indent*depth))
	}
}

func (f Format) close(out *strings.Builder, bracket byte, length, depth int) {
	if f.Indent > 0 && length > 0 {
		out.WriteByte('\n')
		out.WriteString(strings.Repeat(" ", f.Indent*depth))
	}
	out.WriteByte(bracket)
}

func (f Format) writeString(out *strings.Builder, s string) {
	const hex = "0123456789abcdef"
	escape := func(r rune) {
		out.WriteString(`\u`)
		for shift := 12; shift >= 0; shift -= 4 {
			out.WriteByte(hex[(r>>shift)&0xf])
		}
	}
	out.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		default:
			switch {
			case r < 0x20 || (f.ASCII && r >= 0x7f && r <= 0xffff):
				escape(r)
			case f.ASCII && r > 0xffff:
				r -= 0x10000
				escape(0xd800 + (r >> 10))
				escape(0xdc00 + (r & 0x3ff))
			default:
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
}

// Float writes a float as Python's repr does.
func Float(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "Infinity"
	case math.IsInf(v, -1):
		return "-Infinity"
	case math.IsNaN(v):
		return "NaN"
	}
	// The shortest digits that read back as v, then Python's choice of notation: fixed
	// for exponents -4 to 15, and scientific, with at least two exponent digits, outside.
	scientific := strconv.FormatFloat(v, 'e', -1, 64)
	mantissa, power, _ := strings.Cut(scientific, "e")
	exponent, _ := strconv.Atoi(power)
	if exponent >= -4 && exponent < 16 {
		fixed := strconv.FormatFloat(v, 'f', -1, 64)
		if !strings.Contains(fixed, ".") {
			fixed += ".0"
		}
		return fixed
	}
	sign := "+"
	if exponent < 0 {
		sign, exponent = "-", -exponent
	}
	return fmt.Sprintf("%se%s%02d", mantissa, sign, exponent)
}

// number writes a number as received: an integer keeps every digit, anything with a
// point or an exponent is a float.
func number(n json.Number) string {
	text := string(n)
	if !strings.ContainsAny(text, ".eE") {
		if text == "-0" {
			return "0"
		}
		return text
	}
	v, _ := strconv.ParseFloat(text, 64) // out of range gives an infinity, as in Python
	return Float(v)
}

// Decode reads one JSON value, keeping the order of object members and the text of
// numbers. A repeated member keeps its first place and its last value, as in Python.
func Decode(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := decodeValue(decoder, 0)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("text after the JSON value")
	}
	return value, nil
}

// The deepest nesting the Python server reads: a value of any kind inside more than this
// many lists and objects is a parse error there.
const maxDepth = 200

// ErrTooDeep reports JSON nested past what the Python server reads.
var ErrTooDeep = errors.New("JSON nested too deeply")

func decodeValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		object := Object{}
		at := map[string]int{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			value, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			name := key.(string)
			if i, seen := at[name]; seen {
				object[i].Value = value
				continue
			}
			at[name] = len(object)
			object = append(object, Field{name, value})
		}
		_, err = decoder.Token()
		return object, err
	case '[':
		list := []any{}
		for decoder.More() {
			value, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		_, err = decoder.Token()
		return list, err
	}
	return nil, errors.New("unexpected JSON delimiter")
}

// LoneSurrogate reports whether raw JSON escapes half of a surrogate pair on its own.
// The Python server cannot read such a message; Go's decoder would quietly replace the
// character, so it has to be looked for before decoding.
func LoneSurrogate(raw []byte) bool {
	code := func(at int) (rune, bool) {
		if at+6 > len(raw) || raw[at] != '\\' || raw[at+1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(string(raw[at+2:at+6]), 16, 32)
		return rune(v), err == nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		r, ok := code(i)
		switch {
		case !ok:
			i++ // some other escape: skip the character it escapes
		case r >= 0xdc00 && r <= 0xdfff:
			return true
		case r >= 0xd800 && r <= 0xdbff:
			low, ok := code(i + 6)
			if !ok || low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 11
		default:
			i += 5
		}
	}
	return false
}
