// Package ports says what the service needs from a ticketing system and a state store.
package ports

import (
	"context"
	"fmt"
	"math"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// BackendError means the ticketing system could not answer. The message must never hold a
// credential.
type BackendError string

func (e BackendError) Error() string { return string(e) }

// ChangeRefused is a BackendError that answers what was asked: the ticket cannot take this
// change as it stands.
type ChangeRefused string

func (e ChangeRefused) Error() string { return string(e) }

// As makes it the BackendError that it is to everyone who does not ask which.
func (e ChangeRefused) As(target any) bool {
	failed, asked := target.(*BackendError)
	if asked {
		*failed = BackendError(e)
	}
	return asked
}

// RateLimitedError means the ticketing system refused a request for coming too fast. It
// asked the caller to wait RetryAfter seconds, and nothing the request asked for was done.
type RateLimitedError struct{ RetryAfter float64 }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("ticketing system is rate limiting requests (asked to wait %.0f s)", math.Ceil(e.RetryAfter))
}

// HalfWrittenError means part of a change was written, then the system turned the rest
// away for coming too fast. The message says which part.
type HalfWrittenError struct {
	Message    string
	RetryAfter float64
}

func (e *HalfWrittenError) Error() string { return e.Message }

// TicketBackend is a ticketing system. Its methods return the errors above on failure. The
// context given to those that make requests says which trace they belong to; a request that
// has begun is not cut short when it ends.
type TicketBackend interface {
	// TicketNumber is a ticket number as this system writes it. It goes into a request's
	// path or query, so anything else is a domain.InvalidInput.
	TicketNumber(text string) (string, error)
	// CheckNote refuses a note this system cannot store as it reads.
	CheckNote(note string) error
	// CheckChange refuses a change this ticket cannot take as it stands, before anyone is
	// asked to approve it. It writes nothing.
	CheckChange(ctx context.Context, ticket domain.Ticket, change domain.Change) error
	// SearchTickets returns at most limit matches, all from groups, skipping the first
	// offset. The group filter must apply before the limit and the offset, and the order
	// must be the same from one call to the next.
	SearchTickets(ctx context.Context, text string, limit int, groups []string, offset int) ([]domain.Ticket, error)
	// GetTicket returns nil for a ticket that does not exist.
	GetTicket(ctx context.Context, number string) (*domain.Ticket, error)
	SearchKnowledge(ctx context.Context, text string, limit int) ([]domain.Article, error)
	UpdateTicket(ctx context.Context, ticket domain.Ticket, change domain.Change) (domain.Ticket, error)
	// ReadBack reads the ticket afresh and says whether a work note holds marker; nil if
	// the ticket no longer exists. It must not trust what the write itself returned.
	ReadBack(ctx context.Context, ticket domain.Ticket, marker string) (*domain.AfterWrite, error)
}

// RateKey is one rate limit counted on a call.
type RateKey struct {
	Key   string
	Limit int
}

// OutcomeCount is how many audited calls of one tool ended one way in one stretch of time.
type OutcomeCount struct {
	Start         float64
	Tool, Outcome string
	Calls         int
}

// ApprovalNotifier tells operators that a change awaits their approval: in Slack. It
// returns at once and fails quietly: a preview never waits for it and never fails by it.
type ApprovalNotifier interface {
	AwaitingApproval(ctx context.Context, pending domain.PendingChange)
}

// PushApprover asks operators on their own devices, through the identity provider. A change
// that a push approved is released: it is committed by its id, with no token to pass on.
type PushApprover interface {
	// Send asks as many operators as the change needs, as far as limits allow, and returns
	// how many were asked. It fails quietly: a preview never fails by it.
	Send(pending domain.PendingChange) int
	// ReleaseToken is the token a released change is stored with. It is sent to nobody.
	ReleaseToken(changeID string) string
	// Released reports whether a push completed this change's approval.
	Released(pending domain.PendingChange) bool
}

// StateStore holds pending changes and the audit log, shared by the server and the
// operator's commands.
type StateStore interface {
	// Mode is the operating mode an operator set, or "normal".
	Mode() (string, error)

	AddPending(pending domain.PendingChange) error
	// Pending returns nil for an unknown id.
	Pending(changeID string) (*domain.PendingChange, error)
	PurgePending(expiredBefore float64) error

	AddCursor(cursor domain.SearchCursor) error
	Cursor(key string) (*domain.SearchCursor, error)
	PurgeCursors(expiredBefore float64) error

	// Approve attaches an approval to the change that has this fingerprint; false if the
	// change is unknown, used or approved, or is stored with another fingerprint. The check
	// and the write are one step in the store.
	Approve(changeID, fingerprint, tokenHash string, tokenExpiresAt float64, approvedBy string) (bool, error)
	// GiveBack undoes an Approve that came to nothing, so that the change waits again; false
	// unless that very approval still holds it, unused and without an outcome.
	GiveBack(changeID, tokenHash string) (bool, error)
	// MarkUsed claims the change for one commit; false if it was already used.
	MarkUsed(changeID string, at float64) (bool, error)
	// CloseWith claims the change as MarkUsed does and keeps its outcome, in one step, so that
	// nothing finds it claimed and cannot tell why.
	CloseWith(changeID, outcome string, at float64) (bool, error)
	// RecordOutcome keeps what a claimed change's commit returned, once.
	RecordOutcome(changeID, outcome string) (bool, error)
	// AddApproval records one operator's approval of the change that has this fingerprint,
	// and returns whether it was new and every approver so far, oldest first. Nothing is
	// recorded for a change that is not stored with that fingerprint: the check and the
	// write are one step in the store.
	AddApproval(changeID, fingerprint, approver string, at float64) (bool, []string, error)
	Approvals(changeID string) ([]string, error)

	// NoteShown records that an operator was shown a change. Only the first time counts.
	NoteShown(changeID, operator, channel, risk string, words int, at float64) error
	// NoteDecided records that an operator approved it; it never moves a decision.
	NoteDecided(changeID, operator, channel, risk string, words int, at float64) error
	// Reviews are those begun at or after since, oldest first; one operator's if not "".
	Reviews(since float64, operator string) ([]domain.Review, error)
	PurgeReviews(before float64) error

	Setting(key string) (value string, found bool, err error)
	// SetSetting returns the value it replaced, or "". It logs nothing: what an operator
	// switches goes through Switch.
	SetSetting(key, value string) (before string, err error)
	// Switch sets a setting and appends the audit entry that logged makes of the value it
	// replaced, in one step: neither stands without the other.
	Switch(key, value string, logged func(before string) domain.AuditEntry) (before string, err error)

	// CountCalls counts one call under each key in turn, in the window starting at
	// windowStart, and returns each count. It stops at the first key over its limit.
	CountCalls(keys []RateKey, windowStart, forgetBefore float64) ([]int, error)
	// Hold keeps key held until the later of until and any time it is already held to.
	Hold(key string, until float64) error
	HeldUntil(key string) (until float64, held bool, err error)

	// OpenChanges are those neither committed nor expired, oldest first.
	OpenChanges(now float64) ([]domain.PendingChange, error)
	// AuditCounts counts audit entries from since on, by stretches of bucketSeconds, tool
	// and outcome, in that order.
	AuditCounts(since float64, bucketSeconds int) ([]OutcomeCount, error)
	// CallCounts is what CountCalls has counted under each key in one window.
	CallCounts(windowStart float64) (map[string]int, error)

	AppendAudit(at float64, session, user, tool, argsHash, outcome, detail string) (domain.AuditEntry, error)
	// AuditEntries returns every entry, or one session's if session is not "".
	AuditEntries(session string) ([]domain.AuditEntry, error)
	// AuditSnapshot reads every entry and the recorded head at one instant.
	AuditSnapshot() ([]domain.AuditEntry, *domain.AuditHead, error)
}
