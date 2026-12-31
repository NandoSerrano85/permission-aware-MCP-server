package domain

// The Go form of tests/test_properties.py: what must be true of whatever a validator
// accepts, for any input. "go test" runs the seeds; "go test -fuzz" searches.

import (
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Text that leans on the characters most likely to break a validator.
var nasty = []string{
	"", "plain", "a^b", "a\nb", "a\rb", "a\tb", "x=y@%&|!<>\"'`\\;,*?~#", "\u202eevil",
	"zero\u200bwidth", "\ufeffbom", "soft\u00adhyphen", "nul\x00", "esc\x1b[2J", "next\u0085line",
	"tag\U000e0041", "vs\ufe0f\U000e0100", "line\u2028sep", " inc0010001 ", "INC0010001",
	"\ufb0100001", "\u00df00001", "INC\u0661\u0662\u0663\u0664\u0665", "\U0001f600",
	strings.Repeat("a", 141),
}

func seed(f *testing.F) {
	for _, text := range nasty {
		f.Add(text)
	}
}

func FuzzSearchTermCannotAddAQueryCondition(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, text string) {
		term, err := SearchTerm(text)
		if err != nil {
			return
		}
		if strings.Contains(term, "^") {
			t.Fatalf("%q holds ^", term)
		}
		for _, r := range term {
			if unicode.Is(unicode.Cc, r) && r != '\t' {
				t.Fatalf("%q holds the control U+%04X", term, r)
			}
		}
		if n := utf8.RuneCountInString(term); n < 1 || n > MaxSearchChars {
			t.Fatalf("%q is %d long", term, n)
		}
	})
}

func FuzzTicketNumberHasItsShape(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, text string) {
		number, err := TicketNumber(text)
		if err != nil {
			return
		}
		for i, r := range number {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) || (i < 2 && (r < 'A' || r > 'Z')) {
				t.Fatalf("%q from %q", number, text)
			}
		}
	})
}

func FuzzWorkNoteHidesNothing(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, text string) {
		note, err := WorkNote(text)
		if err != nil {
			return
		}
		for _, r := range note {
			if unicode.In(r, unicode.Cc, unicode.Cf) && !strings.ContainsRune("\n\t\u200c\u200d", r) {
				t.Fatalf("%q holds U+%04X", note, r)
			}
		}
		if utf8.RuneCountInString(note) > MaxNoteChars {
			t.Fatal("too long")
		}
	})
}

func FuzzStateIsPrintableAndShort(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, text string) {
		state, err := StateName(text)
		if err == nil && (!Printable(state) || utf8.RuneCountInString(state) > MaxStateChars) {
			t.Fatalf("%q", state)
		}
	})
}

func FuzzTextReturnedToTheModelHidesNothing(f *testing.F) {
	seed(f)
	f.Add(strings.Repeat("\U0001f600", MaxTextOut+5))
	f.Fuzz(func(t *testing.T, text string) {
		cleaned := CleanText(text)
		if !utf8.ValidString(cleaned) {
			t.Fatalf("%q is not UTF-8", cleaned)
		}
		for _, r := range cleaned {
			if unicode.In(r, unicode.Cc, unicode.Cf) && r != '\n' && r != '\t' {
				t.Fatalf("%q holds U+%04X", cleaned, r)
			}
			if r >= 0xfe00 && r <= 0xfe0f {
				t.Fatalf("%q holds a variation selector", cleaned)
			}
		}
		if utf8.RuneCountInString(cleaned) > MaxTextOut+len(" [truncated]") {
			t.Fatal("too long")
		}
		if visible := Visible(cleaned); !Printable(visible) {
			t.Fatalf("Visible left %q", visible)
		}
	})
}

// Canonical JSON must read back as the value it was written from.
func FuzzCanonicalJSONReadsBack(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, text string) {
		if !utf8.ValidString(text) {
			return
		}
		written := Canonical.Encode(Object{{"text", text}})
		value, err := Decode([]byte(written))
		if err != nil {
			t.Fatalf("%q: %v", written, err)
		}
		if got, _ := value.(Object).Get("text"); got != text {
			t.Fatalf("%q read back as %q", text, got)
		}
		if LoneSurrogate([]byte(written)) {
			t.Fatalf("%q read as a lone surrogate", written)
		}
	})
}

func FuzzAnExportIsReadBackAsItIsWritten(f *testing.F) {
	seed(f)
	line := ExportLine(AuditEntry{Seq: 1, At: 1.5, Session: "s", User: "u", Tool: "t", Detail: "said \"x\""})
	f.Add(line + "\r" + line)
	f.Add(strings.Replace(line, "1.5", "1e999", 1))
	f.Fuzz(func(t *testing.T, text string) {
		entries, err := ReadExport(strings.NewReader(text))
		if err != nil {
			return
		}
		var again strings.Builder
		for _, e := range entries {
			again.WriteString(ExportLine(e) + "\n")
		}
		same, err := ReadExport(strings.NewReader(again.String()))
		if err != nil || !slices.Equal(same, entries) {
			t.Fatalf("%q is read as %+v and then as %+v, %v", text, entries, same, err)
		}
	})
}
