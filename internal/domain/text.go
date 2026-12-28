package domain

// What Python's str methods do, where Go's differ. Which characters a rule accepts is
// part of the control it enforces, so these follow Python and not Go's defaults.

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// IsSpace is Python's str.isspace for one character. It counts the four information
// separators, U+001C to U+001F, which Go's unicode.IsSpace does not.
func IsSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

// Strip is str.strip().
func Strip(s string) string { return strings.TrimFunc(s, IsSpace) }

// Words is str.split() with no argument.
func Words(s string) []string { return strings.FieldsFunc(s, IsSpace) }

// newer is every character that Go's Unicode tables, version 17, have and that version 16
// does not. evals/vectors.json is written with version 16, that of Python 3.14, and rules
// that change with the toolchain are no rules: to both servers these characters do not
// exist yet.
//
// Drop this, and isNewer with it, once the vectors are written with version 17: Python 3.15
// has it. TestUnicodeVectors fails when either side's tables move, and says how to work the
// table out again if Go has moved on by then.
var newer = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x088f, 0x088f, 1}, {0x0c5c, 0x0c5c, 1}, {0x0cdc, 0x0cdc, 1}, {0x1acf, 0x1add, 1},
		{0x1ae0, 0x1aeb, 1}, {0x20c1, 0x20c1, 1}, {0x2b96, 0x2b96, 1}, {0xa7ce, 0xa7cf, 1},
		{0xa7d2, 0xa7d2, 1}, {0xa7d4, 0xa7d4, 1}, {0xa7f1, 0xa7f1, 1}, {0xfbc3, 0xfbd2, 1},
		{0xfd90, 0xfd91, 1}, {0xfdc8, 0xfdce, 1},
	},
	R32: []unicode.Range32{
		{0x10940, 0x10959, 1}, {0x10ec5, 0x10ec7, 1}, {0x10ed0, 0x10ed8, 1},
		{0x10efa, 0x10efb, 1}, {0x11b60, 0x11b67, 1}, {0x11db0, 0x11ddb, 1},
		{0x11de0, 0x11de9, 1}, {0x16ea0, 0x16eb8, 1}, {0x16ebb, 0x16ed3, 1},
		{0x16ff2, 0x16ff6, 1}, {0x187f8, 0x187ff, 1}, {0x18d09, 0x18d1e, 1},
		{0x18d80, 0x18df2, 1}, {0x1ccfa, 0x1ccfc, 1}, {0x1ceba, 0x1ced0, 1},
		{0x1cee0, 0x1cef0, 1}, {0x1e6c0, 0x1e6de, 1}, {0x1e6e0, 0x1e6f5, 1},
		{0x1e6fe, 0x1e6ff, 1}, {0x1f6d8, 0x1f6d8, 1}, {0x1f777, 0x1f77a, 1},
		{0x1f8d0, 0x1f8d8, 1}, {0x1fa54, 0x1fa57, 1}, {0x1fa8a, 0x1fa8a, 1},
		{0x1fa8e, 0x1fa8e, 1}, {0x1fac8, 0x1fac8, 1}, {0x1facd, 0x1facd, 1},
		{0x1faea, 0x1faea, 1}, {0x1faef, 0x1faef, 1}, {0x1fbfa, 0x1fbfa, 1},
		{0x2b73a, 0x2b73f, 1}, {0x2cea2, 0x2cead, 1}, {0x323b0, 0x33479, 1},
	},
}

func isNewer(r rune) bool { return unicode.Is(newer, r) }

// IsPrintable is str.isprintable for one character: letters, marks, numbers,
// punctuation, symbols and the ASCII space.
func IsPrintable(r rune) bool { return unicode.IsPrint(r) && !isNewer(r) }

// Printable is str.isprintable.
func Printable(s string) bool {
	for _, r := range s {
		if !IsPrintable(r) {
			return false
		}
	}
	return true
}

// Lower is str.lower(), Upper is str.upper() and Fold is str.casefold(): the full
// mappings, where one character may become several.
func Lower(s string) string { return mapped(cases.Lower(language.Und), s, isNewer) }

// Upper is str.upper().
func Upper(s string) string { return mapped(cases.Upper(language.Und), s, isNewer) }

// Fold is str.casefold(). Cherokee folds to its capitals, U+13A0 to U+13F5, unlike every
// other script. The library folds small letters to capitals and capitals to small letters,
// so that the two would never be equal; here a capital stays as it is.
//
// That is a fault in golang.org/x/text, seen in v0.44.0 and v0.45.0 and reported as
// https://go.dev/issue/83513. Drop the exception once a release fixes it:
// TestTheLibraryStillFoldsCherokeeWrongly fails then.
func Fold(s string) string {
	return mapped(cases.Fold(), s, func(r rune) bool { return r >= 0x13a0 && r <= 0x13f5 })
}

// mapped changes the case of s, but leaves alone the characters to keep, and any that is
// newer than Python's tables or whose other case is.
func mapped(caser cases.Caser, s string, keep func(rune) bool) string {
	keeps := func(r rune) bool { return keep(r) || isNewer(r) }
	whole := caser.String(s)
	if !strings.ContainsFunc(s, keeps) && !strings.ContainsFunc(whole, isNewer) {
		return whole
	}
	var out strings.Builder
	from := 0
	for at, r := range s {
		if keeps(r) || strings.ContainsFunc(caser.String(string(r)), isNewer) {
			out.WriteString(caser.String(s[from:at]))
			out.WriteRune(r)
			from = at + utf8.RuneLen(r)
		}
	}
	return out.String() + caser.String(s[from:])
}

// IsWord reports whether a character is a letter or a digit of any script: what Python's
// str.isalnum says, and what its regular expressions read as \w, less the underscore.
func IsWord(r rune) bool { return (unicode.IsLetter(r) || unicode.IsNumber(r)) && !isNewer(r) }

// SearchWords is the letters and digits of a search term, as lower-case words. Each
// ticketing system's query language has its own operators, and none of them is a letter or
// a digit. Lower case keeps a word such as OR from being read as one.
func SearchWords(text string) string {
	return strings.Join(strings.FieldsFunc(Lower(text), func(r rune) bool { return !IsWord(r) }), " ")
}

// Length is len() of a Python string: code points, not bytes.
func Length(s string) int { return utf8.RuneCountInString(s) }

// Truncate keeps at most n code points.
func Truncate(s string, n int) string {
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}

// Visible makes every non-printing character visible, for text a human reads on a
// terminal. Newlines and tabs are escaped too: the result is always a single line.
func Visible(s string) string {
	var out strings.Builder
	for _, r := range s {
		switch {
		case IsPrintable(r):
			out.WriteRune(r)
		case r == '\t':
			out.WriteString(`\t`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r < 0x100:
			fmt.Fprintf(&out, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&out, `\u%04x`, r)
		default:
			fmt.Fprintf(&out, `\U%08x`, r)
		}
	}
	return out.String()
}

// Repr is Python's repr of a string, for messages that must read the same.
func Repr(s string) string {
	quote := byte('\'')
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var out strings.Builder
	out.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == rune(quote) || r == '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		default:
			out.WriteString(Visible(string(r)))
		}
	}
	out.WriteByte(quote)
	return out.String()
}

// ReprList is Python's repr of a list of strings.
func ReprList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = Repr(item)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}
