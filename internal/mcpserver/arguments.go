package mcpserver

// What a tool accepts, matching what the Python server's library accepts: the same text
// for a number, and the same refusals. Accepted calls are hashed as converted here, and
// refused ones as received, so a difference would show in the audit log.

import (
	"encoding/json"
	"math"
	"math/big"
	"regexp"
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

// problem is an argument that does not fit, and the Python library's name for why.
type problem struct{ field, kind string }

// What the Python server's validation library, pydantic, says of each kind of problem.
var problemText = map[string]string{
	"missing":          "Field required",
	"string_type":      "Input should be a valid string",
	"literal_error":    "Input should be 'dry_run' or 'commit'",
	"int_type":         "Input should be a valid integer",
	"int_parsing":      "Input should be a valid integer, unable to parse string as an integer",
	"int_parsing_size": "Unable to parse input string as an integer, exceeded maximum size",
	"int_from_float":   "Input should be a valid integer, got a number with a fractional part",
	"finite_number":    "Input should be a finite number",
}

// The version of pydantic the text above and its links follow.
const pydanticVersion = "2.14"

// explain words the problems as the Python server does. It never says what the values were.
func explain(tool string, problems []problem) string {
	plural := "s"
	if len(problems) == 1 {
		plural = ""
	}
	out := strconv.Itoa(len(problems)) + " validation error" + plural + " for " + tool + "Arguments"
	for _, p := range problems {
		out += "\n" + p.field + "\n  " + problemText[p.kind] + " [type=" + p.kind + "]\n" +
			"    For further information visit https://errors.pydantic.dev/" + pydanticVersion + "/v/" + p.kind
	}
	return out
}

// convert checks a call's arguments against the tool's parameters. It returns those that
// do not fit, in the tool's order. Arguments a tool does not have are ignored.
func convert(params []parameter, arguments domain.Object) (values, []problem) {
	out := values{map[string]*string{}, map[string]json.Number{}}
	var problems []problem
	for _, p := range params {
		value, present := arguments.Get(p.name)
		if !present {
			switch {
			case p.required:
				problems = append(problems, problem{p.name, "missing"})
			case p.kind == wholeNumber:
				out.numbers[p.name] = p.fallback
			}
			continue
		}
		wrong := ""
		switch p.kind {
		case text, optionalText, mode:
			s, isText := value.(string)
			switch {
			case isText && (p.kind != mode || s == "dry_run" || s == "commit"):
				out.texts[p.name] = &s
			case value == nil && p.kind == optionalText:
			case p.kind == mode:
				wrong = "literal_error"
			default:
				wrong = "string_type"
			}
		case wholeNumber:
			out.numbers[p.name], wrong = whole(value)
		}
		if wrong != "" {
			problems = append(problems, problem{p.name, wrong})
		}
	}
	return out, problems
}

// The text of a whole number: a sign, digits with single underscores between them, and
// optionally a point followed only by zeros.
var numberText = regexp.MustCompile(`^([+-]?)([0-9](?:_?[0-9])*)(?:\.0+)?$`)

// The most digits Python will turn into a number.

// whole converts a value to a whole number as the Python server's library does, or says
// what is wrong with it.
func whole(value any) (n json.Number, problem string) {
	switch v := value.(type) {
	case bool:
		if v {
			return "1", ""
		}
		return "0", ""
	case float64: // NaN, the one number Decode returns this way
		return "", "finite_number"
	case json.Number:
		if !strings.ContainsAny(string(v), ".eE") {
			return integer(string(v))
		}
		f, err := strconv.ParseFloat(string(v), 64)
		switch {
		case err != nil:
			return "", "finite_number"
		case f != math.Trunc(f):
			return "", "int_from_float"
		case f < math.MinInt64 || f >= math.MaxInt64: // a float must fit in 64 bits
			return "", "int_parsing_size"
		}
		return json.Number(strconv.FormatInt(int64(f), 10)), ""
	case string:
		parts := numberText.FindStringSubmatch(strings.TrimFunc(v, unicode.IsSpace))
		if parts == nil {
			return "", "int_parsing"
		}
		return integer(strings.TrimPrefix(parts[1], "+") + strings.ReplaceAll(parts[2], "_", ""))
	}
	return "", "int_type"
}

// integer is the canonical text of a whole number of any size.
func integer(digits string) (n json.Number, problem string) {
	sign := ""
	if strings.HasPrefix(digits, "-") {
		sign, digits = "-", digits[1:]
	}
	digits = strings.TrimLeft(digits, "0")
	if len(digits) > domain.MaxDigits {
		return "", "int_parsing_size"
	}
	parsed, ok := new(big.Int).SetString(sign+"0"+digits, 10)
	if !ok {
		return "", "int_parsing"
	}
	return json.Number(parsed.String()), ""
}
