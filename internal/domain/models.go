// Package domain holds the rules of the server: what is accepted, who may do what, what
// an approval is bound to and how the audit log is chained. It does no I/O.
package domain

import "slices"

// The tools, and the one that writes.
const (
	SearchTickets   = "search_tickets"
	GetTicket       = "get_ticket"
	SearchKnowledge = "search_knowledge"
	WriteTool       = "update_ticket"
)

// Tools lists every tool.
var Tools = []string{SearchTickets, GetTicket, SearchKnowledge, WriteTool}

// Modes is how much the server may do, set by an operator while it runs. Anything else
// read from the state is treated as "paused": an unknown value fails closed.
var Modes = []string{"normal", "read-only", "paused"}

// KnownMode reports whether mode is one of Modes.
func KnownMode(mode string) bool { return slices.Contains(Modes, mode) }

// Ticket is one ticket. Version changes whenever the ticket changes in the backend.
type Ticket struct {
	Number           string `json:"number"`
	SysID            string `json:"sys_id"`
	ShortDescription string `json:"short_description"`
	Description      string `json:"description"`
	State            string `json:"state"`
	AssignmentGroup  string `json:"assignment_group"`
	Priority         string `json:"priority"`
	Version          string `json:"version"`
}

// Article is one knowledge-base article.
type Article struct {
	Number string `json:"number"`
	Title  string `json:"title"`
	Text   string `json:"text"`
}

// Change is a requested write: a work note, a new state, or both. Nil means not asked.
type Change struct {
	WorkNote *string
	State    *string
}

// PendingChange is a previewed change waiting for an operator's approval. Fingerprint
// binds the approval to this exact user, ticket, ticket version and change. TokenHash is
// nil until an operator approves; the token itself is never stored.
type PendingChange struct {
	ChangeID       string
	User           string
	TicketNumber   string
	TicketSysID    string
	TicketVersion  string
	Change         Change
	Fingerprint    string
	CreatedAt      float64
	ExpiresAt      float64
	TokenHash      *string
	TokenExpiresAt *float64
	ApprovedBy     *string
	UsedAt         *float64
	// What the commit returned, as JSON, so that repeating it returns the same answer.
	Outcome         *string
	Risk            string
	ApprovalsNeeded int
}

// AfterWrite is a ticket as re-read after a write. Exposed means the note was found
// where the customer can read it.
type AfterWrite struct {
	Ticket    Ticket
	NoteFound bool
	Exposed   bool
}

// SearchCursor is where the next page of one user's search starts. Key is a hash of the
// cursor the model holds, and Binding a hash of the cursor with the search term.
type SearchCursor struct {
	Key       string
	User      string
	Binding   string
	Position  int
	CreatedAt float64
	ExpiresAt float64
}

// Review is one operator's look at one change, kept to measure how carefully changes are
// read. Nothing here holds the change's text.
type Review struct {
	ChangeID  string
	Operator  string
	Channel   string
	Risk      string
	Words     int
	SeenAt    float64
	ShownAt   *float64
	DecidedAt *float64
}

// AuditHead is the newest entry's number and hash, kept apart from the entries.
type AuditHead struct {
	Seq       int
	EntryHash string
}

// AuditEntry is one line of the audit log. EntryHash chains it to the line before.
type AuditEntry struct {
	Seq       int
	At        float64
	Session   string
	User      string
	Tool      string
	ArgsHash  string
	Outcome   string
	Detail    string
	PrevHash  string
	EntryHash string
}
