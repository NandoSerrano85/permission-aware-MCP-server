package mcpserver

// What a tool accepts, matching what the Python server's library accepts: the same text
// for a number, and the same refusals. Accepted calls are hashed as converted here, and
// refused ones as received, so a difference would show in the audit log.

import (
	"encoding/json"
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

type kind int

const (
	text kind = iota
	optionalText
	wholeNumber
	mode
)

type parameter struct {
	name     string
	kind     kind
	required bool
	fallback json.Number // a whole number's default
}

var parameters = map[string][]parameter{
	domain.SearchTickets: {
		{name: "text", kind: text, required: true},
		{name: "limit", kind: wholeNumber, fallback: "10"},
		{name: "cursor", kind: optionalText},
	},
	domain.GetTicket: {{name: "number", kind: text, required: true}},
	domain.SearchKnowledge: {
		{name: "text", kind: text, required: true},
		{name: "limit", kind: wholeNumber, fallback: "5"},
	},
	domain.WriteTool: {
		{name: "mode", kind: mode, required: true},
		{name: "number", kind: optionalText},
		{name: "work_note", kind: optionalText},
		{name: "state", kind: optionalText},
		{name: "change_id", kind: optionalText},
		{name: "approval_token", kind: optionalText},
	},
}

// values are the converted arguments, by name.
type values struct {
	texts   map[string]*string
	numbers map[string]json.Number
}

func (v values) text(name string) string {
	if s := v.texts[name]; s != nil {
		return *s
	}
	return ""
}

// convert checks a call's arguments against the tool's parameters. It returns the names
// of those that do not fit, sorted. Arguments a tool does not have are ignored.
func convert(params []parameter, arguments domain.Object) (values, []string) {
	out := values{map[string]*string{}, map[string]json.Number{}}
	var bad []string
	for _, p := range params {
		value, present := arguments.Get(p.name)
		if !present {
			switch {
			case p.required:
				bad = append(bad, p.name)
			case p.kind == wholeNumber:
				out.numbers[p.name] = p.fallback
			}
			continue
		}
		ok := true
		switch p.kind {
		case text, optionalText, mode:
			s, isText := value.(string)
			switch {
			case isText && (p.kind != mode || s == "dry_run" || s == "commit"):
				out.texts[p.name] = &s
			case value == nil && p.kind == optionalText:
			default:
				ok = false
			}
		case wholeNumber:
			out.numbers[p.name], ok = whole(value)
		}
		if !ok {
			bad = append(bad, p.name)
		}
	}
	slices.Sort(bad)
	return out, bad
}

// The text of a whole number: a sign, digits with single underscores between them, and
// optionally a point followed only by zeros.
var numberText = regexp.MustCompile(`^([+-]?)([0-9](?:_?[0-9])*)(?:\.0+)?$`)

// The most digits Python will turn into a number.
const maxDigits = 4300

// whole converts a value to a whole number as the Python server's library does.
func whole(value any) (json.Number, bool) {
	switch v := value.(type) {
	case bool:
		if v {
			return "1", true
		}
		return "0", true
	case json.Number:
		if !strings.ContainsAny(string(v), ".eE") {
			return integer(string(v))
		}
		f, err := strconv.ParseFloat(string(v), 64)
		// A float is taken only if it is whole and fits in 64 bits.
		if err != nil || f != math.Trunc(f) || f < math.MinInt64 || f >= math.MaxInt64 {
			return "", false
		}
		return json.Number(strconv.FormatInt(int64(f), 10)), true
	case string:
		parts := numberText.FindStringSubmatch(strings.TrimFunc(v, unicode.IsSpace))
		if parts == nil {
			return "", false
		}
		return integer(strings.TrimPrefix(parts[1], "+") + strings.ReplaceAll(parts[2], "_", ""))
	}
	return "", false
}

// integer is the canonical text of a whole number of any size.
func integer(digits string) (json.Number, bool) {
	sign := ""
	if strings.HasPrefix(digits, "-") {
		sign, digits = "-", digits[1:]
	}
	digits = strings.TrimLeft(digits, "0")
	if len(digits) > maxDigits {
		return "", false
	}
	n, ok := new(big.Int).SetString(sign+"0"+digits, 10)
	if !ok {
		return "", false
	}
	return json.Number(n.String()), true
}
