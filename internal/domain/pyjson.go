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
	"math/rand/v2"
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
	Indent   int  // spaces per level; 0 writes on one line
	Spaced   bool // on one line, a space after each comma and colon, as Python does by default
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
			if f.Indent > 0 || f.Spaced {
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
		if f.Spaced {
			out.WriteByte(' ')
		}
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

// NumberText is a number as Python's str() writes it once read from JSON: an integer in
// full, anything with a point or an exponent as a float, and inf, -inf and nan for what is
// not a number of JSON's.
func NumberText(n json.Number) string {
	switch text := number(n); text {
	case "Infinity":
		return "inf"
	case "-Infinity":
		return "-inf"
	case "NaN":
		return "nan"
	default:
		return text
	}
}

// Decode reads one JSON value, keeping the order of object members and the text of
// numbers. A repeated member keeps its first place and its last value, as in Python.
//
// It also reads NaN, Infinity and -Infinity, which are not JSON but which Python accepts:
// NaN as a float64, the only one returned, and the infinities as numbers out of range.
func Decode(data []byte) (any, error) { return decode(data, reading{}) }

// DecodeWithin is Decode for data that is trusted less than its length: it gives up with
// ErrTooMany at more than most values. A value costs memory far beyond the bytes it is
// written in, so that a list of a million zeros is two megabytes to receive and a
// hundred to hold. A member of an object is one value and so is each item of a list.
func DecodeWithin(data []byte, most int) (any, error) { return decode(data, reading{left: &most}) }

// decodeOnce is Decode for a file that people read as well: it refuses an object that names
// a member twice, of which a person may see the one and a program the other.
func decodeOnce(data []byte) (any, error) { return decode(data, reading{once: true}) }

// reading is how strictly JSON is read.
type reading struct {
	left *int // how many more values may be read, or nil for any number
	once bool // whether a name may be given only once
}

func decode(data []byte, how reading) (any, error) {
	data, nan := constants(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := decodeValue(decoder, 0, nan, how)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("text after the JSON value")
	}
	return value, nil
}

// What the Python server reads: a value of any kind inside more than maxDepth lists and
// objects is a parse error there, and so is a number with more than MaxDigits digits
// before any point or exponent.
const (
	maxDepth  = 200
	MaxDigits = 4300
)

// ErrTooBig reports JSON nested deeper, or with a longer number, than the Python server
// reads. ErrLongInteger reports a long whole number, at which Python's own json module
// gives up as well, so that not even a request's id can be made out.
var (
	ErrTooBig      = errors.New("JSON nested too deeply, or a number too long")
	ErrLongInteger = errors.New("JSON with a whole number that is too long")
	// ErrTooMany reports more values than DecodeWithin was told to read.
	ErrTooMany    = errors.New("JSON with too many values")
	errNamedTwice = errors.New("names a field twice")
)

func checkLength(number []byte) error {
	digits := bytes.TrimPrefix(number, []byte("-"))
	switch end := bytes.IndexAny(digits, ".eE"); {
	case end < 0 && len(digits) > MaxDigits:
		return ErrLongInteger
	case end > MaxDigits:
		return ErrTooBig
	}
	return nil
}

func decodeValue(decoder *json.Decoder, depth int, nan json.Number, how reading) (any, error) {
	if depth > maxDepth {
		return nil, ErrTooBig
	}
	if how.left != nil {
		if *how.left <= 0 {
			return nil, ErrTooMany
		}
		*how.left--
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		if nan != "" && token == nan {
			return math.NaN(), nil
		}
		if number, ok := token.(json.Number); ok {
			return number, checkLength([]byte(number))
		}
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
			value, err := decodeValue(decoder, depth+1, nan, how)
			if err != nil {
				return nil, err
			}
			name := key.(string)
			if i, seen := at[name]; seen {
				if how.once {
					return nil, errNamedTwice
				}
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
			value, err := decodeValue(decoder, depth+1, nan, how)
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

// constants puts numbers that Go's decoder reads in place of NaN and the infinities. It
// returns the number that stands for NaN, which is one the data does not contain, or ""
// if there is none. That number is drawn at random and has a fixed length: one that grew
// until the data did not hold it let a short line take minutes and gigabytes. The spaces keep it from joining what is beside it: 1NaN stays an error.
func constants(data []byte) ([]byte, json.Number) {
	if !bytes.Contains(data, []byte("NaN")) && !bytes.Contains(data, []byte("Infinity")) {
		return data, ""
	}
	nan := standIn()
	for bytes.Contains(data, []byte(nan)) {
		nan = standIn()
	}
	out := make([]byte, 0, len(data)+16)
	inString := false
	for len(data) > 0 {
		size := 1
		switch rest := data; {
		case inString && data[0] == '\\' && len(data) > 1:
			size = 2
		case data[0] == '"':
			inString = !inString
		case inString:
		case bytes.HasPrefix(rest, []byte("NaN")):
			out, data = append(out, " "+nan+" "...), data[3:]
			continue
		case bytes.HasPrefix(rest, []byte("Infinity")):
			out, data = append(out, " 1e999 "...), data[8:]
			continue
		case bytes.HasPrefix(rest, []byte("-Infinity")):
			out, data = append(out, " -1e999 "...), data[9:]
			continue
		}
		out, data = append(out, data[:size]...), data[size:]
	}
	return out, json.Number(nan)
}

func standIn() string { return fmt.Sprintf("0e%019d", rand.Uint64N(1e19)) }

// Members returns the raw value of each member of a JSON object, however deeply the values
// are nested, or an error if the data is not one well-formed object, or if it holds a whole
// number that is too long. Go's own decoder gives up at 10,000 levels, before it can say
// whether what follows is well formed.
func Members(data []byte) (map[string][]byte, error) {
	data, _ = constants(data)
	malformed := errors.New("not a JSON object")
	const space = " \t\r\n"
	// What may come next: a value, a name, a colon, or what follows a value.
	const value, name, colon, after = 0, 1, 2, 3
	next, opened := value, false // opened: a bracket was just opened, and may close at once
	var open []byte              // the brackets not yet closed
	members := map[string][]byte{}
	member, start := "", 0
	for at := 0; ; {
		at += len(data[at:]) - len(bytes.TrimLeft(data[at:], space))
		if at == len(data) {
			return nil, malformed
		}
		c, first, ended := data[at], opened, false
		opened = false
		if len(open) == 1 && next == value {
			start = at
		}
		switch {
		case (c == '{' || c == '[') && next == value:
			if len(open) == 0 && c == '[' {
				return nil, malformed
			}
			open, opened = append(open, c), true
			if c == '{' {
				next = name
			}
			at++
		case (c == '}' || c == ']') && len(open) > 0 && open[len(open)-1] == c-2 && (next == after || first):
			open, ended = open[:len(open)-1], true
			at++
		case c == ',' && next == after:
			next = value
			if open[len(open)-1] == '{' {
				next = name
			}
			at++
		case c == ':' && next == colon:
			next = value
			at++
		case next == value || (next == name && c == '"'):
			size := tokenLength(data[at:])
			token := data[at : at+size]
			if len(open) == 0 || !json.Valid(token) {
				return nil, malformed
			}
			if token[0] != '"' && errors.Is(checkLength(token), ErrLongInteger) {
				return nil, ErrLongInteger
			}
			at += size
			if ended = next == value; !ended {
				next = colon
				if len(open) == 1 {
					_ = json.Unmarshal(token, &member) // a valid string, as just checked
				}
			}
		default:
			return nil, malformed
		}
		if !ended {
			continue
		}
		next = after
		switch len(open) {
		case 0:
			if len(bytes.TrimLeft(data[at:], space)) > 0 {
				return nil, malformed
			}
			return members, nil
		case 1:
			members[member] = data[start:at]
		}
	}
}

// tokenLength is the length of the string, number or word that data starts with.
func tokenLength(data []byte) int {
	if data[0] != '"' {
		if end := bytes.IndexAny(data, " \t\r\n,:[]{}\""); end > 0 {
			return end
		}
		return len(data)
	}
	for at := 1; at < len(data); at++ {
		switch data[at] {
		case '\\':
			at++
		case '"':
			return at + 1
		}
	}
	return len(data)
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
