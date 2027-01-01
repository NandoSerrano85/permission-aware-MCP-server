package domain

// What is hashed: the audit chain, call arguments, what an approval is bound to and
// search cursors. Each must go on giving the digest that it gave in the Python server, or
// existing logs would no longer verify.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// Genesis is the previous hash of the first audit entry.
var Genesis = strings.Repeat("0", 64)

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// Random is n random bytes as URL-safe text, as Python's secrets.token_urlsafe.
func Random(n int) string {
	buffer := make([]byte, n)
	_, _ = rand.Read(buffer) // never fails: the runtime aborts if there is no randomness
	return base64.RawURLEncoding.EncodeToString(buffer)
}

// HashArguments is the SHA-256 of the canonical JSON form of a tool call's arguments.
func HashArguments(arguments Object) string { return digest(Canonical.Encode(arguments)) }

// ChainHash is the hash of one entry, including the hash of the entry before it.
func ChainHash(prev string, seq int, at float64, session, user, tool, argsHash, outcome, detail string) string {
	return digest(Format{ASCII: true}.Encode(
		[]any{prev, seq, at, session, user, tool, argsHash, outcome, detail},
	))
}

// FirstBrokenLink returns the seq of the first entry that fails verification, if any: one
// whose hash does not match its contents, that does not point at the entry before it, or
// that follows a missing number.
func FirstBrokenLink(entries []AuditEntry) (int, bool) {
	prev, expected := Genesis, 1
	for _, e := range entries {
		recomputed := ChainHash(prev, e.Seq, e.At, e.Session, e.User, e.Tool, e.ArgsHash, e.Outcome, e.Detail)
		if e.Seq != expected || e.PrevHash != prev || e.EntryHash != recomputed {
			return e.Seq, true
		}
		prev = e.EntryHash
		expected++
	}
	return 0, false
}

// FirstProblem is FirstBrokenLink, and also checks that the log ends where the recorded
// head says, which is what shows that the newest entries were not removed.
func FirstProblem(entries []AuditEntry, head *AuditHead) (int, bool) {
	if seq, broken := FirstBrokenLink(entries); broken {
		return seq, true
	}
	last := AuditHead{0, Genesis}
	if n := len(entries); n > 0 {
		last = AuditHead{entries[n-1].Seq, entries[n-1].EntryHash}
	}
	if head != nil && *head == last {
		return 0, false
	}
	return last.Seq + 1, true
}

// Fingerprint is the hash of exactly what was previewed. How many operators must approve
// is part of it, so lowering that number in the store leaves a change no one can approve;
// it is left out when it is one.
func Fingerprint(user, ticketNumber, ticketVersion string, change Change, approvalsNeeded int) string {
	fields := Object{
		{"user", user},
		{"ticket", ticketNumber},
		{"version", ticketVersion},
		{"work_note", change.WorkNote},
		{"state", change.State},
	}
	if approvalsNeeded != 1 {
		fields = append(fields, Field{"approvals_needed", approvalsNeeded})
	}
	return digest(Canonical.Encode(fields))
}

// Attribution is the line every write adds to the ticket, naming who asked and who
// approved. Without it the ticket's history names only the account that writes.
func Attribution(pending PendingChange, approver string) string {
	return fmt.Sprintf("[ticket-mcp] Requested by %s through an AI agent; approved by %s. Change %s.",
		Visible(pending.User), Visible(approver), pending.ChangeID)
}

// AsWritten is the change as it reaches the ticket: the note, if any, then the
// attribution line. A change that only sets a state still adds a note.
func AsWritten(change Change, line string) Change {
	note := line
	if change.WorkNote != nil {
		note = *change.WorkNote + "\n\n" + line
	}
	return Change{WorkNote: &note, State: change.State}
}

// HashToken is the stored form of a token, bound to the change it approves: a pending
// change altered after approval no longer matches the token the operator was given.
func HashToken(token, fingerprint string) string { return digest(fingerprint + ":" + token) }

// IsRepeat reports whether a commit repeats one already made: the same user and the right
// token, for a change that was claimed. A repeat writes nothing.
func IsRepeat(pending *PendingChange, user, token string) bool {
	return pending != nil &&
		pending.User == user &&
		pending.UsedAt != nil &&
		pending.TokenHash != nil &&
		same(*pending.TokenHash, HashToken(token, pending.Fingerprint))
}

// TokenRefused is one message for every token failure, so a caller cannot learn which
// check failed.
const TokenRefused = "approval token is missing, wrong, expired or already used"

// Refusal is why something may not proceed: what the caller is told, and the more precise
// detail for the audit log.
type Refusal struct {
	Message string
	Detail  string
}

// CommitRefusal decides whether a commit may proceed: nil when it may.
func CommitRefusal(pending *PendingChange, user, token string, now float64) *Refusal {
	switch {
	case pending == nil:
		return &Refusal{"unknown change id", "no pending change with this id"}
	case pending.User != user:
		return &Refusal{"unknown change id", fmt.Sprintf("change belongs to '%s', not '%s'", pending.User, user)}
	case now >= pending.ExpiresAt:
		return &Refusal{"this change has expired; request a new preview", "pending change expired"}
	case pending.UsedAt != nil:
		return &Refusal{TokenRefused, "change was already committed (token replay)"}
	case pending.TokenHash == nil || pending.TokenExpiresAt == nil:
		return &Refusal{TokenRefused, "no operator has approved this change"}
	case now >= *pending.TokenExpiresAt:
		return &Refusal{TokenRefused, "approval token expired"}
	case !same(*pending.TokenHash, HashToken(token, pending.Fingerprint)):
		return &Refusal{TokenRefused, "approval token does not match"}
	}
	return nil
}

// NewCursor is a fresh cursor for the model to hold.
func NewCursor() string { return "cur_" + Random(18) }

// CursorKey is the stored form of a cursor. The cursor itself is never stored.
func CursorKey(handle string) string { return digest("cursor:" + handle) }

// TermBinding ties a cursor to the search term it continues.
func TermBinding(handle, term string) string { return digest("term:" + handle + "\x00" + term) }

// CursorRefusal decides whether a cursor may be used. Another user's cursor gets the same
// answer as one never issued; the audit detail says which it was.
func CursorRefusal(record *SearchCursor, handle, user, term string, now float64) *Refusal {
	const (
		unknown     = "unknown cursor; search again without one"
		otherSearch = "this cursor belongs to a different search; repeat the search with the same text"
		expired     = "this cursor has expired; search again without one"
	)
	switch {
	case record == nil:
		return &Refusal{unknown, "no cursor with this id (never issued, altered, or purged)"}
	case record.User != user:
		return &Refusal{unknown, fmt.Sprintf("cursor belongs to '%s', not '%s'", record.User, user)}
	case !same(record.Binding, TermBinding(handle, term)):
		return &Refusal{otherSearch, "cursor was issued for a different search term"}
	case now >= record.ExpiresAt:
		return &Refusal{expired, "cursor expired"}
	}
	return nil
}
