package domain

import (
	"strings"
	"testing"
)

// The caller is told little, and the audit log exactly what was wrong.
func TestWhyACommitOrACursorIsRefused(t *testing.T) {
	hash, until, used := HashToken("right", "f"), 200.0, 50.0
	whole := PendingChange{ChangeID: "chg_1", User: "alice", Fingerprint: "f", ExpiresAt: 300, TokenHash: &hash, TokenExpiresAt: &until}
	changed := func(change func(*PendingChange)) *PendingChange {
		p := whole
		change(&p)
		return &p
	}
	for _, c := range []struct {
		pending         *PendingChange
		user, token     string
		now             float64
		message, detail string
	}{
		{nil, "alice", "right", 100, "unknown change id", "no pending change with this id"},
		{&whole, "bob", "right", 100, "unknown change id", "change belongs to 'alice', not 'bob'"},
		{&whole, "alice", "right", 300, "this change has expired; request a new preview", "pending change expired"},
		{changed(func(p *PendingChange) { p.UsedAt = &used }), "alice", "right", 100, TokenRefused, "change was already committed (token replay)"},
		{changed(func(p *PendingChange) { p.TokenHash = nil }), "alice", "right", 100, TokenRefused, "no operator has approved this change"},
		{changed(func(p *PendingChange) { p.TokenExpiresAt = nil }), "alice", "right", 100, TokenRefused, "no operator has approved this change"},
		{&whole, "alice", "right", 200, TokenRefused, "approval token expired"},
		{&whole, "alice", "wrong", 199, TokenRefused, "approval token does not match"},
		{&whole, "alice", "", 199, TokenRefused, "approval token does not match"},
		{changed(func(p *PendingChange) { p.Fingerprint = "g" }), "alice", "right", 199, TokenRefused, "approval token does not match"},
	} {
		if got := CommitRefusal(c.pending, c.user, c.token, c.now); got == nil || got.Message != c.message || got.Detail != c.detail {
			t.Errorf("%+v, want %q, %q", got, c.message, c.detail)
		}
	}
	if got := CommitRefusal(&whole, "alice", "right", 199); got != nil {
		t.Error(got)
	}

	record := SearchCursor{User: "alice", Binding: TermBinding("cur_1", "printer"), ExpiresAt: 300}
	const unknown, other = "unknown cursor; search again without one", "this cursor belongs to a different search; repeat the search with the same text"
	for _, c := range []struct {
		record             *SearchCursor
		handle, user, term string
		now                float64
		message, detail    string
	}{
		{nil, "cur_1", "alice", "printer", 100, unknown, "no cursor with this id (never issued, altered, or purged)"},
		{&record, "cur_1", "bob", "printer", 100, unknown, "cursor belongs to 'alice', not 'bob'"},
		{&record, "cur_1", "alice", "vpn", 100, other, "cursor was issued for a different search term"},
		{&record, "cur_2", "alice", "printer", 100, other, "cursor was issued for a different search term"},
		{&record, "cur_1", "alice", "printer", 300, "this cursor has expired; search again without one", "cursor expired"},
	} {
		if got := CursorRefusal(c.record, c.handle, c.user, c.term, c.now); got == nil || got.Message != c.message || got.Detail != c.detail {
			t.Errorf("%+v, want %q, %q", got, c.message, c.detail)
		}
	}
	if got := CursorRefusal(&record, "cur_1", "alice", "printer", 299); got != nil {
		t.Error(got)
	}
}

// A cursor says nothing and cannot be guessed: 18 random bytes, every part of them random.
func TestACursorIsRandomAndOpaque(t *testing.T) {
	const many = 500
	seen, at := map[string]bool{}, [24]map[byte]bool{}
	for range many {
		cursor := NewCursor()
		text, ok := strings.CutPrefix(cursor, "cur_")
		if !ok || len(text) != len(at) || seen[cursor] {
			t.Fatal(cursor)
		}
		seen[cursor] = true
		for i := range at {
			if at[i] == nil {
				at[i] = map[byte]bool{}
			}
			at[i][text[i]] = true
		}
	}
	for i, characters := range at {
		// Of 64 that it could be. All but one in many millions of runs see more than 50.
		if len(characters) < 40 {
			t.Errorf("only %d different characters in place %d", len(characters), i)
		}
	}
}

// An operator is flagged at exactly these shares, and flagged ones come first.
func TestWhenAnOperatorIsFlagged(t *testing.T) {
	const now, window = 1_000_000.0, 600.0
	// of counts approvals: quick ones, slow ones, and changes that were shown and left.
	of := func(operator string, quick, slow, left int) (reviews []Review) {
		shown := now - 5_000
		add := func(n int, took float64) {
			for range n {
				r := Review{Operator: operator, Words: 80, ShownAt: &shown} // 10 seconds to skim
				if took > 0 {
					decided := shown + took
					r.DecidedAt = &decided
				}
				reviews = append(reviews, r)
			}
		}
		add(quick, 1)
		add(slow, 60)
		add(left, 0)
		return reviews
	}
	for _, c := range []struct {
		quick, slow, left int
		flagged           bool
	}{
		{19, 0, 1, true},                   // 19 of 20 approved
		{94, 0, 6, false},                  // 94 of 100
		{10, 10, 0, true},                  // half of them quick
		{9, 11, 0, false},                  // less
		{49, 51, 0, false},                 // just less
		{10, 0, 0, true}, {9, 0, 0, false}, // ten timed ones at least
	} {
		got := Health(of("bob", c.quick, c.slow, c.left), now, window)
		if len(got) != 1 || got[0].Flagged != c.flagged {
			t.Errorf("%+v: %+v", c, got)
		}
	}
	all := append(append(of("adam", 1, 9, 0), of("zoe", 10, 0, 0)...), append(of("yan", 10, 0, 0), of("bea", 0, 3, 0)...)...)
	var order []string
	for _, h := range Health(all, now, window) {
		order = append(order, h.Operator)
	}
	if got := strings.Join(order, " "); got != "yan zoe adam bea" {
		t.Error(got)
	}
}
