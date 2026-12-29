package remote_test

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
)

// What the approval page reads of a request before it knows who sent it, or as its
// operator typed it into an address: a bearer header, a query and a number.
func FuzzWhatThePageReadsOfARequest(f *testing.F) {
	for _, seed := range []string{"", "tz=5&range=7d", "tz=%D9%A3", "%", "%4", "%zz%41", "a=1;b=2&&=", "Bearer x",
		"bearer  x\xa0", "BEARER", "+1_0", "-", "1__0", "\xa0 5 ", "tz=%FF%fe+", strings.Repeat("9", 4301)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for name, value := range remote.QueryOf(text) {
			if !utf8.ValidString(name) || !utf8.ValidString(value) {
				t.Fatalf("%q is read as %q = %q, which is not text", text, name, value)
			}
		}

		number, isNumber := remote.WholeNumber(text)
		if number > 1<<30 || number < -(1<<30) || (!isNumber && number != 0) {
			t.Fatalf("%q is read as %d, %v", text, number, isNumber)
		}
		// What Go reads as a number in the digits 0 to 9, the page reads as the same one.
		if plain, err := strconv.Atoi(text); err == nil && plain <= 1<<30 && plain >= -(1<<30) && (!isNumber || number != plain) {
			t.Fatalf("%q is %d, and is read as %d, %v", text, plain, number, isNumber)
		}

		bearer := remote.BearerOf(text)
		if !strings.Contains(text, bearer) || strings.HasPrefix(bearer, " ") || strings.HasSuffix(bearer, " ") {
			t.Fatalf("%q carries %q", text, bearer)
		}
		if bearer != "" && !strings.EqualFold(text[:7], "bearer ") {
			t.Fatalf("%q is taken for a bearer token", text)
		}
	})
}
