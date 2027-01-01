// Package service is the four operations, with every control applied in one place.
//
// Order of checks on every call: rate limits, tool scope, input validation, the backend
// call, record-level scope, then the audit entry. Nothing reaches the backend before the
// first three pass, and every outcome (allowed, denied, refused, error) is audited.
//
// The service knows nothing about MCP.
package service

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// Forget deletes the ticket changes whose time to be committed is long past. It is done at
// each preview, and when a server starts.
func Forget(state ports.StateStore, now float64) error {
	return state.PurgePending(now - pendingRetention)
}

const (
	// A pending change holds the text of its work note. It is kept this long after it
	// expires, so a late commit is told "expired" and not "unknown", and then deleted.
	pendingRetention = 3600
	// Shown in a preview where the approver's name will go; nobody has approved yet.
	approverPlaceholder = "<the operator who approves>"
	// Expired search cursors are kept as long, for the same reason.
	cursorRetention = 3600
	// How many times one page may go back to a backend that returned tickets outside the
	// user's groups, to fill the page.
	fillRounds = 5
	// Calls are counted in fixed windows of this many seconds, shared by every process.
	rateWindow = 60
	// A Retry-After is honoured up to this long.
	maxHold = 600

	// NotFound is the same words for "does not exist" and "outside your scope", so a
	// caller cannot probe for tickets it may not see. The audit log records which.
	NotFound = "ticket not found, or outside your scope"
	// A commit of a change whose first commit has no outcome yet: running, or stopped.
	inFlight = "this change is already being committed, or its commit stopped before it finished. " +
		"Check the ticket before proposing the change again"
)

// Denied means the call was refused. The message is safe to show to the model.
type Denied string

func (d Denied) Error() string { return string(d) }

// Config is what a Service is made of.
type Config struct {
	Backend ports.TicketBackend
	// Tracker is set when the server fronts the Zentik tracker and not a ticketing system.
	Tracker ports.Tracker
	Policy  *domain.ScopePolicy
	State   ports.StateStore
	User    string
	Clock   Clock
	Session string // random when empty
	// EnabledTools and ReadOnly are set when the server starts. They can narrow the scope
	// file, never widen it. A nil EnabledTools enables every tool.
	EnabledTools []string
	ReadOnly     bool
	// Account names the ticketing-system account this user's calls are made with. When
	// the system says to slow down, every user of that account waits.
	Account string
	// TokenCheck is why the access token of the request at hand may not call a tool, or "".
	// Nil where there is no token, over stdio.
	TokenCheck func(tool string) string
	// Notifier tells operators that a change awaits them (Slack); nil to leave it to the user.
	Notifier ports.ApprovalNotifier
	// Push asks operators on their own devices; nil where push approvals are not set up.
	Push ports.PushApprover
}

// Service is scoped reads and approved writes for one user in one server session.
type Service struct {
	Config
	ctx context.Context // the trace that what it does belongs to, and nothing more
}

// In is the same service, for one call in the trace of ctx. It is a copy: the calls of one
// user run side by side. A call that has begun is carried through and audited whatever
// becomes of ctx, so it does not end with it.
func (s *Service) In(ctx context.Context) *Service {
	return &Service{s.Config, context.WithoutCancel(ctx)}
}

// New makes a Service.
func New(config Config) *Service {
	if config.Session == "" {
		buffer := make([]byte, 6)
		_, _ = rand.Read(buffer)
		config.Session = hex.EncodeToString(buffer)
	}
	if config.Account == "" {
		config.Account = "shared"
	}
	return &Service{config, context.Background()}
}

// --- shared plumbing --------------------------------------------------------------

func (s *Service) audit(tool string, arguments domain.Object, outcome, detail string) error {
	entry, err := s.State.AppendAudit(s.Clock(), s.Session, s.User, tool,
		domain.HashArguments(arguments), outcome, detail)
	if err != nil {
		return err
	}
	// Which entry to read, and not what it says of whom.
	result := telemetry.Text("ticketmcp.outcome", outcome)
	telemetry.Annotate(s.ctx, telemetry.Text("ticketmcp.session", s.Session), result)
	telemetry.Event(s.ctx, "ticketmcp.audit", telemetry.Number("ticketmcp.audit.seq", entry.Seq), result)
	return nil
}

// deny audits a refusal and returns it. If the audit log cannot be written, that error is
// returned instead.
func (s *Service) deny(tool string, arguments domain.Object, message, detail, outcome string) error {
	if err := s.audit(tool, arguments, outcome, detail); err != nil {
		return err
	}
	return Denied(message)
}

// switchedOff says why the operator or the deployment has turned this tool off, or "".
func (s *Service) switchedOff(tool string) (string, error) {
	mode, err := s.State.Mode()
	if err != nil {
		return "", err
	}
	switch {
	case !domain.KnownMode(mode) || mode == "paused":
		return "the server is paused by an operator", nil
	case domain.Writes(tool) && (mode == "read-only" || s.ReadOnly):
		return "the server is read-only", nil
	case s.EnabledTools != nil && !slices.Contains(s.EnabledTools, tool):
		return fmt.Sprintf("tool '%s' is turned off on this server", tool), nil
	}
	return "", nil
}

// reasonNotToCall is why this user may not call tool at all, or "".
func (s *Service) reasonNotToCall(tool string) (string, error) {
	reason, err := s.switchedOff(tool)
	if err != nil || reason != "" {
		return reason, err
	}
	return s.Policy.CheckTool(s.User, tool), nil
}

// enter applies rate limits, then the operator's switches, then tool scope.
func (s *Service) enter(tool string, arguments domain.Object) error {
	if err := s.checkRate(tool, arguments); err != nil {
		return err
	}
	reason, err := s.reasonNotToCall(tool)
	if err != nil {
		return err
	}
	if reason == "" && s.TokenCheck != nil {
		reason = s.TokenCheck(tool)
	}
	if reason != "" {
		return s.deny(tool, arguments, "not permitted: "+reason, reason, "denied")
	}
	return nil
}

// checkRate refuses the call if the ticketing system asked this account to wait, if the
// user is over their limit, or if all users together are over theirs. Counts live in the
// state store, so every process that shares it shares them.
func (s *Service) checkRate(tool string, arguments domain.Object) error {
	now := s.Clock()
	held, everHeld, err := s.State.HeldUntil(s.holdKey())
	if err != nil {
		return err
	}
	if everHeld && held > now {
		wait := int(math.Ceil(held - now))
		return s.deny(tool, arguments,
			fmt.Sprintf("the ticketing system asked for a pause; try again in %d seconds", wait),
			fmt.Sprintf("account held by the ticketing system's Retry-After, %d s left", wait), "denied")
	}
	window := now - math.Mod(now, rateWindow)
	wait := int(math.Ceil(window + rateWindow - now))
	limits := s.Policy.Limits
	// One transaction for both counts. A user over their own limit stops the count there,
	// so they do not use up everyone else's.
	counts, err := s.State.CountCalls([]ports.RateKey{
		{Key: "user:" + s.User, Limit: limits.CallsPerMinute},
		{Key: "all-users", Limit: limits.AllUsersCallsPerMinute},
	}, window, window-rateWindow)
	if err != nil {
		return err
	}
	if len(counts) == 0 {
		return errors.New("the call was not counted")
	}
	if counts[0] > limits.CallsPerMinute {
		return s.deny(tool, arguments,
			fmt.Sprintf("rate limit reached; try again in %d seconds", wait), "rate limit exceeded", "denied")
	}
	if len(counts) < 2 || counts[1] > limits.AllUsersCallsPerMinute {
		return s.deny(tool, arguments,
			fmt.Sprintf("the server is at its limit for all users; try again in %d seconds", wait),
			"limit for all users exceeded", "denied")
	}
	return nil
}

func (s *Service) holdKey() string { return "account:" + s.Account }

// hold holds this account for as long as the ticketing system asked, and returns seconds.
func (s *Service) hold(retryAfter float64) (int, error) {
	wait := min(max(retryAfter, 1.0), maxHold)
	seconds := int(math.Ceil(wait))
	telemetry.Event(s.ctx, "ticketmcp.rate_limited", telemetry.Number("ticketmcp.hold_seconds", seconds))
	return seconds, s.State.Hold(s.holdKey(), s.Clock()+wait)
}

// guard turns a failed validation or backend step into an audited refusal. It returns
// other errors as they are, and nil for nil.
func (s *Service) guard(tool string, arguments domain.Object, err error) error {
	var invalid domain.InvalidInput
	var limited *ports.RateLimitedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &invalid):
		text := "invalid input: " + invalid.Error()
		return s.deny(tool, arguments, text, text, "denied")
	case errors.As(err, &limited):
		wait, holdErr := s.hold(limited.RetryAfter)
		if holdErr != nil {
			return holdErr
		}
		return s.deny(tool, arguments,
			fmt.Sprintf("the ticketing system is rate limiting requests; try again in %d seconds", wait),
			fmt.Sprintf("%s; account held for %d s", limited, wait), "error")
	case isBackend(err):
		return s.deny(tool, arguments, "ticketing system error: "+err.Error(), err.Error(), "error")
	}
	return err
}

// isBackend reports the errors a ticketing system's adapter returns.
func isBackend(err error) bool {
	var backend ports.BackendError
	var limited *ports.RateLimitedError
	var half *ports.HalfWrittenError
	return errors.As(err, &backend) || errors.As(err, &limited) || errors.As(err, &half)
}

// ToolName is a tool name the caller chose, made safe to store and to show on a terminal.
func ToolName(name string) string { return domain.Truncate(domain.Visible(name), 64) }

// without returns the arguments to hash for the audit log. A token is never part of them.
func without(arguments domain.Object) domain.Object {
	return slices.DeleteFunc(slices.Clone(arguments), func(f domain.Field) bool { return f.Key == "approval_token" })
}

// Reject refuses a call that never reached a tool: an unknown tool, or arguments that do
// not fit the tool's schema. It counts against the rate limit and is audited like any
// other refusal. The error is the refusal; atGate reports that the rate limit or the tool
// scope refused the call before the arguments were looked at.
func (s *Service) Reject(tool string, arguments domain.Object, reason string) (atGate bool, err error) {
	tool, arguments = ToolName(tool), without(arguments)
	if err := s.enter(tool, arguments); err != nil {
		return true, err
	}
	text := "invalid input: " + reason
	return false, s.deny(tool, arguments, text, text, "denied")
}

// Unnamed stands in the audit log for the tool of a call that names none, or not in text.
const Unnamed = "(no name)"

// RejectMalformed audits a call that the protocol layer refused before anything could look
// at the tool, and counts it against the rate limit. The caller is told what the protocol
// says, said, whatever the limit. The tool scope is not checked: the call may not even name
// a tool.
func (s *Service) RejectMalformed(tool string, arguments domain.Object, said string) error {
	tool, arguments = ToolName(tool), without(arguments)
	err := s.checkRate(tool, arguments)
	var over Denied
	if errors.As(err, &over) {
		return nil // audited as over the limit
	}
	if err != nil {
		return err
	}
	return s.audit(tool, arguments, "denied", "refused before reaching a tool: "+said)
}

// RecordCrash audits a call that failed unexpectedly. The cause stays in the server log.
func (s *Service) RecordCrash(tool string, arguments domain.Object) error {
	return s.audit(ToolName(tool), without(arguments), "error", "unexpected error; see the server log")
}

// RecordRefusal audits a call that was refused before its body was read, such as one whose
// client is told to ask for more access.
func (s *Service) RecordRefusal(tool, reason string) error {
	return s.audit(ToolName(tool), domain.Object{}, "denied", reason)
}

// MayUse says whether to offer a tool to this user. Every call is still checked. What the
// token allows is not considered, so that calling a tool can ask for a scope it lacks.
func (s *Service) MayUse(tool string) (bool, error) {
	reason, err := s.reasonNotToCall(tool)
	return reason == "", err
}

// --- read tools -------------------------------------------------------------------

func summary(t domain.Ticket) domain.Object {
	return domain.Object{
		{Key: "number", Value: t.Number},
		{Key: "short_description", Value: domain.CleanText(t.ShortDescription)},
		{Key: "state", Value: t.State},
		{Key: "assignment_group", Value: t.AssignmentGroup},
		{Key: "priority", Value: t.Priority},
	}
}

func view(t domain.Ticket) domain.Object {
	return append(summary(t), domain.Field{Key: "description", Value: domain.CleanText(t.Description)})
}

// limit applies the rule to a whole number as received, which may be larger than an int.
func limit(value json.Number) (int, error) {
	n, err := strconv.Atoi(string(value))
	if err != nil {
		n = 0 // too large to hold is as far out of range as zero
	}
	return domain.ResultLimit(n)
}

// SearchTickets searches by short description. Tickets outside scope are left out. It
// returns summaries: the model gets a description only when it opens a ticket. When more
// in-scope matches exist the result carries next_cursor, an opaque handle bound to this
// user and this search term.
func (s *Service) SearchTickets(text string, size json.Number, cursor *string) (domain.Object, error) {
	const tool = domain.SearchTickets
	arguments := domain.Object{{Key: "text", Value: text}, {Key: "limit", Value: size}}
	if cursor != nil {
		arguments = append(arguments, domain.Field{Key: "cursor", Value: *cursor})
	}
	if err := s.enter(tool, arguments); err != nil {
		return nil, err
	}
	term, err := domain.SearchTerm(text)
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	want, err := limit(size)
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	start := 0
	if cursor != nil {
		handle, err := domain.Cursor(*cursor)
		if err != nil {
			return nil, s.guard(tool, arguments, err)
		}
		if start, err = s.resume(arguments, handle, term); err != nil {
			return nil, err
		}
	}
	// The backend filters by group before it applies the limit. Filtering only here would
	// let the length of the result reveal tickets outside the scope.
	page, next, dropped, err := s.fillPage(term, want, s.Policy.Groups(s.User), start)
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	found := make([]any, len(page))
	for i, t := range page {
		found[i] = summary(t)
	}
	result := domain.Object{{Key: "handling", Value: domain.Handling}, {Key: "tickets", Value: found}}
	detail := fmt.Sprintf("%d returned", len(page))
	if start != 0 {
		detail += fmt.Sprintf(" from position %d", start)
	}
	if dropped != 0 {
		detail += fmt.Sprintf(", %d dropped: outside the user's scope", dropped)
	}
	if next != nil {
		handle, err := s.issueCursor(term, *next)
		if err != nil {
			return nil, err
		}
		result = append(result, domain.Field{Key: "next_cursor", Value: handle})
		detail += fmt.Sprintf(", cursor issued for position %d", *next)
	}
	if err := s.audit(tool, arguments, "allowed", detail); err != nil {
		return nil, err
	}
	return result, nil
}

// fillPage is one page of in-scope matches from start: the page, the position the next
// page starts at (nil when there are no more matches) and how many tickets the backend
// returned that the policy refused. One match more than the page is asked for, to learn
// whether there is a next page. Every ticket is checked again here, in case a backend
// ignores the filter.
func (s *Service) fillPage(term string, size int, groups []string, start int) ([]domain.Ticket, *int, int, error) {
	type placed struct {
		ticket domain.Ticket
		after  int // the position just after it
	}
	want := size + 1
	var kept []placed
	position, dropped, exhausted := start, 0, false
	for range fillRounds {
		found, err := s.Backend.SearchTickets(s.ctx, term, want, groups, position)
		if err != nil {
			return nil, nil, 0, err
		}
		found = found[:min(len(found), want)]
		for index, ticket := range found {
			if s.Policy.CheckTicket(s.User, ticket) == "" {
				kept = append(kept, placed{ticket, position + index + 1})
			} else {
				dropped++
			}
		}
		position += len(found)
		exhausted = len(found) < want
		if exhausted || len(kept) >= want {
			break
		}
	}
	page := make([]domain.Ticket, 0, size)
	for _, p := range kept[:min(len(kept), size)] {
		page = append(page, p.ticket)
	}
	switch {
	case len(kept) > size:
		return page, &kept[size-1].after, dropped, nil
	case exhausted:
		return page, nil, dropped, nil
	}
	return page, &position, dropped, nil
}

// resume is where a cursor's page starts.
func (s *Service) resume(arguments domain.Object, handle, term string) (int, error) {
	record, err := s.State.Cursor(domain.CursorKey(handle))
	if err != nil {
		return 0, err
	}
	if refusal := domain.CursorRefusal(record, handle, s.User, term, s.Clock()); refusal != nil {
		return 0, s.deny(domain.SearchTickets, arguments, "refused: "+refusal.Message, refusal.Detail, "refused")
	}
	return record.Position, nil
}

func (s *Service) issueCursor(term string, position int) (string, error) {
	now := s.Clock()
	handle := domain.NewCursor()
	if err := s.State.PurgeCursors(now - cursorRetention); err != nil {
		return "", err
	}
	err := s.State.AddCursor(domain.SearchCursor{
		Key: domain.CursorKey(handle), User: s.User, Binding: domain.TermBinding(handle, term),
		Position: position, CreatedAt: now,
		ExpiresAt: now + float64(s.Policy.Limits.SearchCursorMinutes*60),
	})
	return handle, err
}

func (s *Service) scopedTicket(tool string, arguments domain.Object, number string) (domain.Ticket, error) {
	var none domain.Ticket
	valid, err := s.Backend.TicketNumber(number)
	if err != nil {
		return none, s.guard(tool, arguments, err)
	}
	ticket, err := s.Backend.GetTicket(s.ctx, valid)
	if err != nil {
		return none, s.guard(tool, arguments, err)
	}
	if ticket == nil {
		return none, s.deny(tool, arguments, NotFound, fmt.Sprintf("ticket %s does not exist", valid), "denied")
	}
	if reason := s.Policy.CheckTicket(s.User, *ticket); reason != "" {
		return none, s.deny(tool, arguments, NotFound, reason, "denied")
	}
	return *ticket, nil
}

// GetTicket reads one ticket the user is scoped to.
func (s *Service) GetTicket(number string) (domain.Object, error) {
	const tool = domain.GetTicket
	arguments := domain.Object{{Key: "number", Value: number}}
	if err := s.enter(tool, arguments); err != nil {
		return nil, err
	}
	ticket, err := s.scopedTicket(tool, arguments, number)
	if err != nil {
		return nil, err
	}
	if err := s.audit(tool, arguments, "allowed", "read "+ticket.Number); err != nil {
		return nil, err
	}
	return domain.Object{{Key: "handling", Value: domain.Handling}, {Key: "ticket", Value: view(ticket)}}, nil
}

// SearchKnowledge searches published knowledge articles by title.
func (s *Service) SearchKnowledge(text string, size json.Number) (domain.Object, error) {
	const tool = domain.SearchKnowledge
	arguments := domain.Object{{Key: "text", Value: text}, {Key: "limit", Value: size}}
	if err := s.enter(tool, arguments); err != nil {
		return nil, err
	}
	term, err := domain.SearchTerm(text)
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	want, err := limit(size)
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	found, err := s.Backend.SearchKnowledge(s.ctx, term, want)
	if err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	articles := make([]any, len(found))
	for i, a := range found {
		articles[i] = domain.Object{
			{Key: "number", Value: a.Number},
			{Key: "title", Value: domain.CleanText(a.Title)},
			{Key: "text", Value: domain.CleanText(a.Text)},
		}
	}
	if err := s.audit(tool, arguments, "allowed", fmt.Sprintf("%d returned", len(found))); err != nil {
		return nil, err
	}
	return domain.Object{{Key: "handling", Value: domain.Handling}, {Key: "articles", Value: articles}}, nil
}

// --- the guarded write ------------------------------------------------------------

// PreviewChange is the dry run: it validates and scope-checks a change, stores it and
// returns a preview. No approval token is returned; an operator mints one out of band.
func (s *Service) PreviewChange(number string, workNote, state *string) (domain.Object, error) {
	const tool = domain.WriteTool
	arguments := domain.Object{
		{Key: "mode", Value: "dry_run"}, {Key: "number", Value: number},
		{Key: "work_note", Value: workNote}, {Key: "state", Value: state},
	}
	if err := s.enter(tool, arguments); err != nil {
		return nil, err
	}
	if workNote == nil && state == nil {
		return nil, s.deny(tool, arguments, "invalid input: give a work note, a state, or both",
			"invalid input: empty change", "denied")
	}
	change := domain.Change{State: state}
	if workNote != nil {
		note, err := domain.WorkNote(*workNote)
		if err == nil {
			err = s.Backend.CheckNote(note)
		}
		if err != nil {
			return nil, s.guard(tool, arguments, err)
		}
		change.WorkNote = &note
	}
	if state != nil {
		if _, err := domain.StateName(*state); err != nil {
			return nil, s.guard(tool, arguments, err)
		}
	}
	ticket, err := s.scopedTicket(tool, arguments, number)
	if err != nil {
		return nil, err
	}
	// Checked against the ticket as it is, so a rule can depend on its current state.
	if reason := s.Policy.CheckChange(s.User, change, &ticket); reason != "" {
		return nil, s.deny(tool, arguments, "not permitted: "+reason, reason, "denied")
	}
	// Only for a change that is allowed: a refusal must not say what the system would do.
	if err := s.Backend.CheckChange(s.ctx, ticket, change); err != nil {
		return nil, s.guard(tool, arguments, err)
	}
	now := s.Clock()
	risk := domain.Classify(s.Policy.Approvals, ticket, change)
	needed := domain.ApprovalsNeeded(s.Policy.Approvals, risk)
	pending := domain.PendingChange{
		ChangeID:        "chg_" + domain.Random(12),
		User:            s.User,
		TicketNumber:    ticket.Number,
		TicketSysID:     ticket.SysID,
		TicketVersion:   ticket.Version,
		Change:          change,
		Fingerprint:     domain.Fingerprint(s.User, ticket.Number, ticket.Version, change, needed),
		CreatedAt:       now,
		ExpiresAt:       now + float64(s.Policy.Limits.PendingChangeMinutes*60),
		Risk:            risk,
		ApprovalsNeeded: needed,
	}
	if err := Forget(s.State, now); err != nil {
		return nil, err
	}
	if err := s.State.PurgeReviews(now - domain.ReviewRetention); err != nil {
		return nil, err
	}
	if err := s.State.AddPending(pending); err != nil {
		return nil, err
	}
	if err := s.audit(tool, arguments, "previewed",
		fmt.Sprintf("%s on %s, %s risk: nothing written", pending.ChangeID, ticket.Number, risk)); err != nil {
		return nil, err
	}
	telemetry.Annotate(s.ctx, telemetry.Text("ticketmcp.change_id", pending.ChangeID),
		telemetry.Text("ticketmcp.risk", risk), telemetry.Number("ticketmcp.approvals_needed", needed))
	after := ticket.State
	if state != nil {
		after = *state
	}
	preview := domain.Object{
		{Key: "ticket", Value: ticket.Number},
		{Key: "state_now", Value: ticket.State},
		{Key: "state_after", Value: after},
		{Key: "work_note_to_add", Value: change.WorkNote},
		{Key: "attribution_to_add", Value: domain.Attribution(pending, approverPlaceholder)},
	}
	result := domain.Object{
		{Key: "change_id", Value: pending.ChangeID},
		{Key: "written", Value: false},
		{Key: "risk", Value: risk},
		{Key: "approvals_needed", Value: needed},
		{Key: "preview", Value: preview},
		{Key: "expires_in_minutes", Value: s.Policy.Limits.PendingChangeMinutes},
	}
	// A program has nobody watching it, so its changes always wait for a person.
	if risk == domain.Low && !s.Policy.IsService(s.User) {
		on, err := AutoApprovalOn(s.State)
		if err != nil {
			return nil, err
		}
		if on {
			token, err := autoApprove(s.ctx, s.State, pending.ChangeID, s.Policy.Limits, s.Clock)
			if err != nil {
				return nil, err
			}
			telemetry.Annotate(s.ctx, telemetry.Flag("ticketmcp.auto_approved", true))
			preview.Set("attribution_to_add", domain.Attribution(pending, AutoApprover))
			return append(result,
				domain.Field{Key: "approval_token", Value: token},
				domain.Field{Key: "next_step", Value: "Nothing has been written. This change is low risk and an operator has " +
					"switched automatic approval on, so it is approved. Commit it with this " +
					"approval_token if the user still wants it."}), nil
		}
	}
	who := "A human operator must approve"
	if risk == domain.High {
		who = fmt.Sprintf("%d different human operators, other than %s, must each approve", needed, s.User)
	}
	nextStep := fmt.Sprintf(
		"Nothing has been written. %s this change: in a terminal with ticket-mcp "+
			"approve %s, on the approval page, or in Slack where it is set "+
			"up. The approval token is shown to the operator only. Ask the user for it; do "+
			"not guess it.", who, pending.ChangeID)
	sent := s.sendPush(pending)
	if sent > 0 {
		nextStep += fmt.Sprintf(" %d operator(s) were also asked on their own device. If their approval "+
			"there completes it, no token is issued: commit with the change_id alone "+
			"once the user says it is approved.", sent)
	}
	result = append(result, domain.Field{Key: "next_step", Value: nextStep})
	if sent > 0 {
		result = append(result, domain.Field{Key: "push_sent", Value: sent})
	}
	s.tellOperators(pending)
	return result, nil
}

// ReleasesByPush reports whether a commit may come without a token, for a change approved
// by push.
func (s *Service) ReleasesByPush() bool { return s.Push != nil }

// sendPush asks operators on their own devices, where that is set up, and returns how many.
// Like a notifier, a push must never cost the preview.
func (s *Service) sendPush(pending domain.PendingChange) (sent int) {
	if s.Push == nil {
		return 0
	}
	defer func() {
		if recover() != nil { // whatever it was is not written down: it may hold the note
			slog.Error("could not push a change to operators", "change", pending.ChangeID)
		}
	}()
	return s.Push.Send(pending)
}

// tellOperators says that a change awaits approval, where there is somewhere to say it. A
// notifier must never cost the preview: whatever goes wrong in it is logged and no more.
func (s *Service) tellOperators(pending domain.PendingChange) {
	if s.Notifier == nil {
		return
	}
	defer func() {
		if recover() != nil { // whatever it was is not written down: it may hold the note
			slog.Error("could not tell operators about a change", "change", pending.ChangeID)
		}
	}()
	s.Notifier.AwaitingApproval(s.ctx, pending)
}

// CommitChange applies a previewed change, if an operator approved exactly that change.
//
// An empty token is accepted only where push approvals are set up, and matches only a
// change whose approval a push completed.
func (s *Service) CommitChange(changeID, approvalToken string) (domain.Object, error) {
	const tool = domain.WriteTool
	// The token is deliberately left out of the audited arguments.
	arguments := domain.Object{{Key: "mode", Value: "commit"}, {Key: "change_id", Value: changeID}}
	if err := s.enter(tool, arguments); err != nil {
		return nil, err
	}
	byPush := approvalToken == "" && s.Push != nil
	if byPush {
		approvalToken = s.Push.ReleaseToken(changeID)
	}
	now := s.Clock()
	pending, err := s.State.Pending(changeID)
	if err != nil {
		return nil, err
	}
	if pending != nil { // otherwise the id is whatever the caller wrote
		telemetry.Annotate(s.ctx, telemetry.Text("ticketmcp.change_id", pending.ChangeID))
	}
	// A tracker proposal is decided by a person at the tracker, and by no token.
	if pending != nil {
		if _, proposal := domain.DecodeProposal(pending.Change.WorkNote); proposal {
			pending = nil
		}
	}
	// Say that an operator rejected this user's change.
	if pending != nil && pending.User == s.User && domain.WasRejected(pending.Outcome) {
		return nil, s.denyRejected(arguments, changeID)
	}
	if domain.IsRepeat(pending, s.User, approvalToken) {
		return s.repeat(arguments, *pending)
	}
	if refusal := domain.CommitRefusal(pending, s.User, approvalToken, now); refusal != nil {
		message := refusal.Message
		if byPush {
			message = cmp.Or(s.whyNotReleased(pending, now), message)
		}
		return nil, s.deny(tool, arguments, "refused: "+message, refusal.Detail, "refused")
	}
	ticket, err := s.scopedTicket(tool, arguments, pending.TicketNumber)
	if err != nil {
		return nil, err
	}
	// Scope is checked again: it may have been narrowed since the preview.
	if reason := s.Policy.CheckChange(s.User, pending.Change, &ticket); reason != "" {
		return nil, s.deny(tool, arguments, "not permitted: "+reason, reason, "denied")
	}
	current := domain.Fingerprint(s.User, ticket.Number, ticket.Version, pending.Change, pending.ApprovalsNeeded)
	if current != pending.Fingerprint {
		return nil, s.deny(tool, arguments, "refused: the ticket changed after the preview; request a new preview",
			ticket.Number+" changed since preview (stale approval)", "refused")
	}
	// Claim the approval before writing, so it can never be used twice, even if two
	// commits race or the write fails halfway.
	claimed, err := s.State.MarkUsed(changeID, now)
	if err != nil {
		return nil, err
	}
	if !claimed {
		// It may be an operator's rejection that came first, and no commit.
		if closed, err := s.State.Pending(changeID); err == nil && closed != nil && domain.WasRejected(closed.Outcome) {
			return nil, s.denyRejected(arguments, changeID)
		}
		return nil, s.deny(tool, arguments, "refused: "+inFlight,
			"change was already claimed by another commit (lost a race)", "refused")
	}
	return s.write(arguments, *pending, ticket)
}

// denyRejected refuses to commit a change that an operator rejected.
func (s *Service) denyRejected(arguments domain.Object, changeID string) error {
	return s.deny(domain.WriteTool, arguments, "refused: "+domain.Rejected,
		changeID+" was rejected by an operator", "refused")
}

// whyNotReleased is what to tell a commit without a token about the user's own open change,
// or "" where there is nothing more to say.
func (s *Service) whyNotReleased(pending *domain.PendingChange, now float64) string {
	switch {
	case pending == nil, pending.User != s.User, pending.UsedAt != nil, now >= pending.ExpiresAt:
		return ""
	case pending.TokenHash == nil:
		return "no operator has approved this change yet; commit again once one has"
	case pending.TokenExpiresAt != nil && now >= *pending.TokenExpiresAt && s.Push.Released(*pending):
		return "the approval has expired; request a new preview"
	}
	return "this change was not released by push; commit with the operator's token"
}

// write writes a claimed change and confirms it by reading the ticket again.
func (s *Service) write(arguments domain.Object, pending domain.PendingChange, ticket domain.Ticket) (domain.Object, error) {
	const tool = domain.WriteTool
	changeID := pending.ChangeID
	approvedBy := "None" // what Python prints for a missing value
	if pending.ApprovedBy != nil {
		approvedBy = *pending.ApprovedBy
	}
	// Recorded before the write. If this fails, nothing is written. If the process dies or
	// the log fails after the write, this line remains as the evidence.
	if err := s.audit(tool, arguments, "committing",
		fmt.Sprintf("%s on %s: write starting, approved by %s", changeID, ticket.Number, approvedBy)); err != nil {
		return nil, err
	}
	signer := "?"
	if pending.ApprovedBy != nil && *pending.ApprovedBy != "" {
		signer = *pending.ApprovedBy
	}
	written := domain.AsWritten(pending.Change, domain.Attribution(pending, signer))

	updated, err := s.Backend.UpdateTicket(s.ctx, ticket, written)
	writeError, half := "", false
	var limited *ports.RateLimitedError
	var partial *ports.HalfWrittenError
	switch {
	case err == nil:
	case errors.As(err, &limited):
		// Turned away for coming too fast: nothing to read back.
		wait, holdErr := s.hold(limited.RetryAfter)
		if holdErr != nil {
			return nil, holdErr
		}
		return nil, s.settleRefusal(arguments, changeID,
			fmt.Sprintf("the ticketing system is rate limiting requests, and nothing was written. "+
				"Wait %d seconds, then ask for a new preview.", wait),
			fmt.Sprintf("%s on %s: %s; nothing written; account held for %d s", changeID, ticket.Number, limited, wait),
			"error")
	case errors.As(err, &partial):
		if _, holdErr := s.hold(partial.RetryAfter); holdErr != nil {
			return nil, holdErr
		}
		writeError, half = partial.Error(), true
	case isBackend(err):
		writeError = err.Error()
	default:
		return nil, err
	}
	failed := err != nil

	// Neither the write's success nor its error is trusted: read the ticket again. The
	// attribution line holds the change id, so the re-read can find this write.
	after, err := s.Backend.ReadBack(s.ctx, ticket, changeID)
	readError, unread := "", false
	switch {
	case err == nil:
	case errors.As(err, &limited):
		if _, holdErr := s.hold(limited.RetryAfter); holdErr != nil {
			return nil, holdErr
		}
		readError, unread = limited.Error(), true
	case isBackend(err):
		readError, unread = err.Error(), true
	default:
		return nil, err
	}
	where := fmt.Sprintf("%s on %s, approved by %s", changeID, ticket.Number, approvedBy)

	if unread {
		if half {
			return nil, s.settleRefusal(arguments, changeID,
				fmt.Sprintf("ticketing system error: %s. The ticket could not be read "+
					"again to confirm it. Check the ticket before proposing the change again.", writeError),
				fmt.Sprintf("%s: half written (%s), re-read failed (%s)", where, writeError, readError), "error")
		}
		if failed {
			return nil, s.settleRefusal(arguments, changeID,
				fmt.Sprintf("ticketing system error: %s. The ticket could not be read "+
					"again, so whether the change was written is unknown. Check the ticket "+
					"before proposing the change again.", writeError),
				fmt.Sprintf("%s: write failed (%s), re-read failed (%s): outcome unknown", where, writeError, readError),
				"error")
		}
		return s.settleResult(arguments, changeID, domain.Object{
			{Key: "written", Value: true},
			{Key: "confirmed", Value: false},
			{Key: "change_id", Value: changeID},
			{Key: "ticket", Value: summary(updated)},
			{Key: "warning", Value: "The ticketing system accepted the change, but reading the ticket " +
				"again failed, so it is not confirmed. Check the ticket before " +
				"telling the user it is done."},
		}, fmt.Sprintf("%s; not confirmed: re-read failed (%s)", where, readError))
	}
	if failed && !domain.Landed(after) {
		return nil, s.settleRefusal(arguments, changeID,
			fmt.Sprintf("ticketing system error: %s. Reading the ticket again shows no "+
				"trace of this change. To try again, ask for a new preview.", writeError),
			fmt.Sprintf("%s: write failed (%s); the re-read shows no trace of it", where, writeError), "error")
	}
	if difference := domain.Discrepancy(pending.Change, after); difference != "" {
		return nil, s.settleRefusal(arguments, changeID,
			fmt.Sprintf("not confirmed: the ticketing system answered the write, but reading the "+
				"ticket again shows that %s. Tell the user, and do not propose "+
				"the change again until someone has looked at the ticket.", difference),
			fmt.Sprintf("%s: the re-read differs: %s", where, difference), "mismatch")
	}
	result := domain.Object{
		{Key: "written", Value: true},
		{Key: "confirmed", Value: true},
		{Key: "change_id", Value: changeID},
		{Key: "ticket", Value: summary(after.Ticket)},
	}
	detail := where + "; confirmed on re-read"
	if failed {
		result = append(result, domain.Field{Key: "warning", Value: fmt.Sprintf(
			"The ticketing system reported an error (%s), but reading the "+
				"ticket again shows the change.", writeError)})
		detail = fmt.Sprintf("%s; the write reported an error (%s), the re-read shows it", where, writeError)
	}
	return s.settleResult(arguments, changeID, result, detail)
}

// settleResult keeps a commit's result for a repeat, audits it and returns it.
func (s *Service) settleResult(arguments domain.Object, changeID string, result domain.Object,
	detail string) (domain.Object, error) {
	if _, err := s.State.RecordOutcome(changeID, domain.KeptResult(result)); err != nil {
		return nil, err
	}
	if err := s.audit(domain.WriteTool, arguments, "committed", detail); err != nil {
		return nil, err
	}
	return result, nil
}

// settleRefusal keeps a commit's refusal for a repeat, audits it and returns it.
func (s *Service) settleRefusal(arguments domain.Object, changeID, message, detail, outcome string) error {
	if _, err := s.State.RecordOutcome(changeID, domain.KeptRefusal(message)); err != nil {
		return err
	}
	return s.deny(domain.WriteTool, arguments, message, detail, outcome)
}

// repeat answers a repeated commit with the first commit's outcome. Nothing is written.
func (s *Service) repeat(arguments domain.Object, pending domain.PendingChange) (domain.Object, error) {
	const tool = domain.WriteTool
	if pending.Outcome == nil {
		return nil, s.deny(tool, arguments, "refused: "+inFlight,
			pending.ChangeID+" repeated before its first commit had an outcome", "refused")
	}
	result, refusal, err := domain.ReadKept(*pending.Outcome)
	if err != nil {
		return nil, err
	}
	detail := pending.ChangeID + " repeated: returned the first commit's outcome, wrote nothing"
	if result == nil {
		return nil, s.deny(tool, arguments, refusal, detail, "repeated")
	}
	if err := s.audit(tool, arguments, "repeated", detail); err != nil {
		return nil, err
	}
	return result.Set("repeat", true), nil
}
