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

// IsPrintable is str.isprintable for one character: letters, marks, numbers,
// punctuation, symbols and the ASCII space.
func IsPrintable(r rune) bool { return unicode.IsPrint(r) }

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
func Lower(s string) string { return cases.Lower(language.Und).String(s) }

// Upper is str.upper().
func Upper(s string) string { return cases.Upper(language.Und).String(s) }

// Fold is str.casefold().
func Fold(s string) string { return cases.Fold().String(s) }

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
