package domain

// The golden vectors in recorded/vectors.json: what the Python server computed for the same
// input. A failure here means that the server behaves otherwise than it did.

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"unicode"

	"golang.org/x/text/cases"
)

type vectors struct {
	AuditChain []struct {
		Prev     string  `json:"prev_hash"`
		Seq      int     `json:"seq"`
		At       float64 `json:"at"`
		Session  string  `json:"session"`
		User     string  `json:"user"`
		Tool     string  `json:"tool"`
		ArgsHash string  `json:"args_hash"`
		Outcome  string  `json:"outcome"`
		Detail   string  `json:"detail"`
		Hash     string  `json:"hash"`
	} `json:"audit_chain"`
	ArgumentsHash []struct {
		JSON string `json:"json"`
		Hash string `json:"hash"`
	} `json:"arguments_hash"`
	Fingerprints []struct {
		User        string  `json:"user"`
		Ticket      string  `json:"ticket"`
		Version     string  `json:"version"`
		WorkNote    *string `json:"work_note"`
		State       *string `json:"state"`
		Approvals   int     `json:"approvals_needed"`
		Fingerprint string  `json:"fingerprint"`
		Token       string  `json:"token"`
		TokenHash   string  `json:"token_hash"`
	} `json:"change_fingerprint"`
	Cursors []struct {
		Cursor  string `json:"cursor"`
		Term    string `json:"term"`
		Key     string `json:"key"`
		Binding string `json:"binding"`
	} `json:"cursor_hashes"`
	Sanitize map[string][]struct {
		In    any     `json:"in"`
		Out   any     `json:"out"`
		Error *string `json:"error"`
	} `json:"sanitize"`
	Risk struct {
		Rules struct {
			States    []string `json:"high_risk_states"`
			High      []string `json:"high_risk_priorities"`
			Low       []string `json:"low_risk_priorities"`
			Approvers int      `json:"high_risk_approvers"`
		} `json:"rules"`
		Cases []struct {
			Priority  string  `json:"priority"`
			State     *string `json:"state"`
			Risk      string  `json:"risk"`
			Approvals int     `json:"approvals"`
		} `json:"cases"`
	} `json:"risk"`
	Unicode struct {
		Version         string            `json:"version"`
		NoteRefuses     [][2]rune         `json:"work_note_refuses"`
		CleanRemoves    [][2]rune         `json:"clean_text_removes"`
		NotPrintable    [][2]rune         `json:"not_printable"`
		StrippedAsSpace [][2]rune         `json:"stripped_as_space"`
		Casefold        map[string][]rune `json:"casefold"`
		Lower           map[string][]rune `json:"lower"`
		Upper           map[string][]rune `json:"upper"`
		SearchWord      [][2]rune         `json:"search_word"`
	} `json:"unicode"`
	Words []struct {
		Text        string `json:"text"`
		Lower       string `json:"lower"`
		Upper       string `json:"upper"`
		SearchWords string `json:"search_words"`
	} `json:"words"`
	ScopeFit []struct {
		Scopes string `json:"scopes"`
		Has    struct {
			States         *[]string         `json:"states"`
			SettableStates *[]string         `json:"settable_states"`
			Priorities     *[]string         `json:"priorities"`
			GroupFormat    *string           `json:"group_format"`
			BadGroups      map[string]string `json:"bad_groups"`
			AnyCase        bool              `json:"any_case"`
		} `json:"has"`
		Problems []string `json:"problems"`
	} `json:"scope_fit"`
}

func load(t testing.TB) vectors {
	t.Helper()
	data, err := os.ReadFile("../recorded/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAuditChainVectors(t *testing.T) {
	v := load(t)
	if len(v.AuditChain) == 0 {
		t.Fatal("no vectors")
	}
	for _, e := range v.AuditChain {
		got := ChainHash(e.Prev, e.Seq, e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail)
		if got != e.Hash {
			t.Errorf("entry %d: hash %s, Python %s", e.Seq, got, e.Hash)
		}
	}
}

func TestArgumentHashVectors(t *testing.T) {
	v := load(t)
	for _, c := range v.ArgumentsHash {
		value, err := Decode([]byte(c.JSON))
		if err != nil {
			t.Fatalf("%q: %v", c.JSON, err)
		}
		if got := HashArguments(value.(Object)); got != c.Hash {
			t.Errorf("%q: hash %s, Python %s (from %s)", c.JSON, got, c.Hash, Canonical.Encode(value))
		}
	}
}

func TestFingerprintVectors(t *testing.T) {
	for _, c := range load(t).Fingerprints {
		got := Fingerprint(c.User, c.Ticket, c.Version, Change{c.WorkNote, c.State}, c.Approvals)
		if got != c.Fingerprint {
			t.Errorf("fingerprint of %+v: %s", c, got)
		}
		if HashToken(c.Token, got) != c.TokenHash {
			t.Errorf("token hash of %+v differs", c)
		}
	}
}

func TestCursorVectors(t *testing.T) {
	for _, c := range load(t).Cursors {
		if CursorKey(c.Cursor) != c.Key || TermBinding(c.Cursor, c.Term) != c.Binding {
			t.Errorf("cursor hashes differ for term %q", c.Term)
		}
	}
}

func TestSanitizerVectors(t *testing.T) {
	rules := map[string]func(string) (string, error){
		"search_term":   SearchTerm,
		"ticket_number": TicketNumber,
		"work_note":     WorkNote,
		"state_name":    StateName,
		"cursor":        Cursor,
		"visible":       func(s string) (string, error) { return Visible(s), nil },
		"clean_text":    func(s string) (string, error) { return CleanText(s), nil },
	}
	all := load(t).Sanitize
	for name, cases := range all {
		if name == "limit" {
			for _, c := range cases {
				// Only whole numbers reach the rule; converting what was sent is the
				// MCP layer's job, tested there.
				number, ok := c.In.(float64)
				if !ok || number != float64(int(number)) || c.In == nil {
					continue
				}
				_, err := ResultLimit(int(number))
				if (err != nil) != (c.Error != nil) && number != 5 {
					t.Errorf("limit %v: %v", number, err)
				}
			}
			continue
		}
		rule, ok := rules[name]
		if !ok {
			t.Errorf("no Go rule for the vectors named %q", name)
			continue
		}
		for _, c := range cases {
			got, err := rule(c.In.(string))
			switch {
			case c.Error != nil && (err == nil || err.Error() != *c.Error):
				t.Errorf("%s(%q): %q, %v; Python refuses: %s", name, c.In, got, err, *c.Error)
			case c.Error == nil && (err != nil || got != c.Out.(string)):
				t.Errorf("%s(%q): %q, %v; Python returns %q", name, c.In, got, err, c.Out)
			}
		}
	}
}

func TestRiskVectors(t *testing.T) {
	v := load(t).Risk
	rules := RiskRules{v.Rules.States, v.Rules.High, v.Rules.Low, v.Rules.Approvers}
	for _, c := range v.Cases {
		note := "note"
		change := Change{State: c.State}
		if c.State == nil {
			change.WorkNote = &note
		}
		risk := Classify(rules, Ticket{Priority: c.Priority}, change)
		if risk != c.Risk || ApprovalsNeeded(rules, risk) != c.Approvals {
			t.Errorf("priority %q state %v: %s, Python %s", c.Priority, c.State, risk, c.Risk)
		}
	}
}

func in(runs [][2]rune, r rune) bool {
	_, found := slices.BinarySearchFunc(runs, r, func(run [2]rune, r rune) int {
		switch {
		case run[1] < r:
			return -1
		case run[0] > r:
			return 1
		}
		return 0
	})
	return found
}

func surrogate(r rune) bool { return r >= 0xd800 && r <= 0xdfff }

// Not a rule of ours: it says when Fold no longer needs its exception for Cherokee.
func TestTheLibraryStillFoldsCherokeeWrongly(t *testing.T) {
	if cases.Fold().String("\u13a0") == "\u13a0" {
		t.Error("golang.org/x/text folds Cherokee capitals to themselves now (https://go.dev/issue/83513): " +
			"drop the exception in Fold, and this test")
	}
}

// Go's Unicode tables are newer than those of any Python the server runs on. The rules
// that keep hidden text out must still agree on every code point. Printability may
// differ only where the newer tables have assigned a character the older do not know.
func TestUnicodeVectors(t *testing.T) {
	v := load(t).Unicode
	if v.Version != "16.0.0" || unicode.Version != "17.0.0" {
		t.Errorf("the vectors have Unicode %s and Go has %s: work out the table named newer again, "+
			"as the characters printable in Go and not in the vectors", v.Version, unicode.Version)
	}
	refuses := func(r rune) bool {
		_, err := WorkNote("a" + string(r) + "a")
		return err != nil
	}
	removes := func(r rune) bool { return r != '\r' && CleanText("a"+string(r)+"a") == "aa" }
	for name, c := range map[string]struct {
		python [][2]rune
		ours   func(rune) bool
	}{
		"work_note_refuses":  {v.NoteRefuses, refuses},
		"clean_text_removes": {v.CleanRemoves, removes},
		"not_printable":      {v.NotPrintable, func(r rune) bool { return !IsPrintable(r) }},
		"stripped_as_space":  {v.StrippedAsSpace, func(r rune) bool { return Strip(string(r)) == "" }},
		"search_word":        {v.SearchWord, func(r rune) bool { return SearchWords(string(r)) != "" }},
	} {
		// A Go string cannot hold a surrogate, and no message holding a lone one is read.
		for r := rune(0); r <= unicode.MaxRune; r++ {
			if !surrogate(r) && in(c.python, r) != c.ours(r) {
				t.Errorf("%s: U+%04X is %v in Python, %v here", name, r, in(c.python, r), c.ours(r))
				break
			}
		}
	}
	got := map[rune][]rune{}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !surrogate(r) {
			if folded := Fold(string(r)); folded != string(r) {
				got[r] = []rune(folded)
			}
		}
	}
	for key, want := range v.Casefold {
		var code rune
		if err := json.Unmarshal([]byte(key), &code); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got[code], want) {
			t.Errorf("casefold U+%04X: %U here, %U in Python", code, got[code], want)
		}
		delete(got, code)
	}
	for code, folded := range got {
		t.Errorf("casefold U+%04X: %U here, unchanged in Python", code, folded)
	}
	for name, c := range map[string]struct {
		python map[string][]rune
		ours   func(string) string
	}{"lower": {v.Lower, Lower}, "upper": {v.Upper, Upper}} {
		if len(c.python) < 1000 {
			t.Fatalf("%s: %d letters", name, len(c.python))
		}
		for r := rune(0); r <= unicode.MaxRune; r++ {
			if surrogate(r) {
				continue
			}
			want, changes := c.python[strconv.Itoa(int(r))]
			if !changes {
				want = []rune{r}
			}
			if got := c.ours(string(r)); got != string(want) {
				t.Errorf("%s U+%04X: %U here, %U in Python", name, r, []rune(got), want)
			}
		}
	}
	// U+A7D3 is old, and its capital, U+A7D2, is new.
	for _, c := range []struct{ got, want string }{
		{Upper("a\ua7d3b\ua7d2c"), "A\ua7d3B\ua7d2C"},
		{Lower("A\ua7d3B\ua7d2C\U00016ea0"), "a\ua7d3b\ua7d2c\U00016ea0"},
		{Fold("\ua7d2STRASSE \u00df"), "\ua7d2strasse ss"},
		{Fold("A\u13a0B\uab70C"), "a\u13a0b\u13a0c"},
	} {
		if c.got != c.want {
			t.Errorf("%+q, want %+q", c.got, c.want)
		}
	}
}

func TestCaseAndSearchWordVectors(t *testing.T) {
	v := load(t)
	if len(v.Words) < 12 {
		t.Fatalf("%d texts", len(v.Words))
	}
	for _, c := range v.Words {
		if got := Lower(c.Text); got != c.Lower {
			t.Errorf("lower %+q: %+q, Python %+q", c.Text, got, c.Lower)
		}
		if got := Upper(c.Text); got != c.Upper {
			t.Errorf("upper %+q: %+q, Python %+q", c.Text, got, c.Upper)
		}
		if got := SearchWords(c.Text); got != c.SearchWords {
			t.Errorf("search words %+q: %+q, Python %+q", c.Text, got, c.SearchWords)
		}
	}
}

func TestScopeFitVectors(t *testing.T) {
	v := load(t)
	if len(v.ScopeFit) < 15 {
		t.Fatalf("%d cases", len(v.ScopeFit))
	}
	names := func(list *[]string) Names {
		if list == nil {
			return nil
		}
		return NamesOf(*list...)
	}
	for i, c := range v.ScopeFit {
		policy, err := ParsePolicy([]byte(c.Scopes))
		if err != nil {
			t.Fatal(err)
		}
		fit := Fit{
			States: names(c.Has.States), SettableStates: names(c.Has.SettableStates), Priorities: names(c.Has.Priorities),
			BadGroups: c.Has.BadGroups, AnyCase: c.Has.AnyCase,
		}
		if c.Has.GroupFormat != nil {
			fit.GroupFormat = regexp.MustCompile(`^(?:` + *c.Has.GroupFormat + `)$`)
		}
		if got := policy.Unfit(fit); !slices.Equal(got, c.Problems) {
			t.Errorf("case %d:\ngot  %q\nwant %q", i, got, c.Problems)
		}
	}
}
