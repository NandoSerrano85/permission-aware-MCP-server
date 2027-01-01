package service

// What the human operator does: read a pending change and approve it. This runs outside
// the model's reach, and it is the only place an approval token is created.
//
// A change needs as many different operators as its risk says. The one exception is a
// low-risk change while an operator has switched automatic approval on.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/text/width"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

// AutoApprover is who approved a change the server approved itself. A login name cannot
// contain spaces or parentheses, so no operator can be mistaken for it.
const AutoApprover = "automatic approval (low risk)"

const autoApproveSetting = "auto_approve"

// ApprovalError means the change cannot be approved. The message says why.
type ApprovalError string

func (e ApprovalError) Error() string { return string(e) }

const noteWidth = 64 // with the 12-column label, fits an 80-column terminal

// expandTabs is Python's str.expandtabs.
func expandTabs(line string, size int) string {
	var out strings.Builder
	column := 0
	for _, r := range line {
		switch r {
		case '\t':
			spaces := size - column%size
			out.WriteString(strings.Repeat(" ", spaces))
			column += spaces
		case '\r', '\n':
			out.WriteRune(r)
			column = 0
		default:
			out.WriteRune(r)
			column++
		}
	}
	return out.String()
}

// rows splits one line into rows of at most noteWidth terminal cells.
func rows(line string) []string {
	out, used := []string{""}, 0
	for _, r := range domain.Visible(expandTabs(line, 4)) {
		cells := 1
		if kind := width.LookupRune(r).Kind(); kind == width.EastAsianWide || kind == width.EastAsianFullwidth {
			cells = 2
		}
		if used+cells > noteWidth {
			out, used = append(out, ""), 0
		}
		out[len(out)-1] += string(r)
		used += cells
	}
	return out
}

// noteLines lays the note out so that nothing in it can pass for another field. Every row
// after the first starts with a bar, whether the note broke the line or the width did.
// The closing count sits next to the question, so a note padded with blank lines to push
// its start off the screen still shows how long it is.
func noteLines(note string) []string {
	lines := strings.Split(note, "\n")
	var all []string
	for _, line := range lines {
		all = append(all, rows(line)...)
	}
	shown := []string{"Add note    " + all[0]}
	for _, row := range all[1:] {
		shown = append(shown, "          | "+row)
	}
	return append(shown, fmt.Sprintf("End of note (%d line(s), %d characters)", len(lines), domain.Length(note)))
}

// Describe is the exact change, in plain words, for the operator to read before
// approving. The agent chose this text, so every character that does not print is shown
// escaped.
func Describe(p domain.PendingChange, approvers []string) string {
	lines := []string{
		"Change      " + p.ChangeID,
		fmt.Sprintf("Requested   by the agent acting for '%s'", domain.Visible(p.User)),
		"Ticket      " + domain.Visible(p.TicketNumber),
	}
	switch {
	case p.Risk == domain.High || p.ApprovalsNeeded > 1:
		quoted := make([]string, len(approvers))
		for i, a := range approvers {
			quoted[i] = "'" + domain.Visible(a) + "'"
		}
		soFar := strings.Join(quoted, ", ")
		if soFar == "" {
			soFar = "none"
		}
		lines = append(lines, fmt.Sprintf("Risk        %s: needs %d different operators, not '%s'; so far %s",
			domain.Visible(p.Risk), p.ApprovalsNeeded, domain.Visible(p.User), soFar))
	case p.Risk == domain.Low:
		lines = append(lines, "Risk        low")
	}
	// Before the note, so the note's length stays next to the question.
	lines = append(lines, fmt.Sprintf("Signed      a note on the ticket names '%s' and you as approver", domain.Visible(p.User)))
	if p.Change.State != nil {
		lines = append(lines, "Set state   "+domain.Visible(*p.Change.State))
	}
	if p.Change.WorkNote != nil {
		lines = append(lines, noteLines(*p.Change.WorkNote)...)
	}
	return strings.Join(lines, "\n")
}

// Clock gives the time in seconds since 1970.
type Clock func() float64

// SetMode switches the server to another mode, effective on the next call, and logs it.
// It returns the mode it replaced.
func SetMode(state ports.StateStore, mode, operator string, clock Clock) (string, error) {
	if !domain.KnownMode(mode) {
		return "", ApprovalError("mode must be one of: " + strings.Join(domain.Modes, ", "))
	}
	return turned(state, "mode", mode, "normal", operator, "mode", domain.Object{{Key: "mode", Value: mode}}, clock)
}

// turned sets a setting an operator switches, and logs it as tool in the same step. It
// returns what it replaced, which is unset if nothing was set before.
func turned(state ports.StateStore, key, value, unset, operator, tool string, arguments domain.Object, clock Clock) (string, error) {
	was := func(before string) string {
		if before == "" {
			return unset
		}
		return before
	}
	before, err := state.Switch(key, value, func(before string) domain.AuditEntry {
		return domain.AuditEntry{At: clock(), Session: "operator", User: operator, Tool: tool,
			ArgsHash: domain.HashArguments(arguments), Outcome: "changed",
			Detail: domain.Visible(was(before)) + " -> " + value}
	})
	return was(before), err
}

// Progress is where a change's approval stands after one operator approved it. Token is
// the one-time token, once enough different operators have approved; else "".
type Progress struct {
	Approvers []string
	Needed    int
	Token     string
}

// asStored is the parts of a change that define it, without what approving and committing set.
func asStored(p domain.PendingChange) domain.PendingChange {
	p.TokenHash, p.TokenExpiresAt, p.ApprovedBy, p.UsedAt, p.Outcome = nil, nil, nil, nil, nil
	return p
}

// ShowTo notes that an operator was shown this change, so the time to their decision can
// be measured. Only a change still awaiting approval counts, and only the first showing.
func ShowTo(state ports.StateStore, p domain.PendingChange, operator, channel string, at float64) error {
	if p.UsedAt != nil || p.TokenHash != nil || at >= p.ExpiresAt {
		return nil
	}
	words := domain.ScreenWords(Describe(p, nil))
	return state.NoteShown(p.ChangeID, operator, channel, p.Risk, words, at)
}

// noteDecision keeps the time an approval took, and logs an alert when it tips the
// operator into rubber-stamping. Automatic approval is not a person and is not measured.
func noteDecision(ctx context.Context, state ports.StateStore, p domain.PendingChange, approver, channel string,
	now float64, limits domain.Limits) error {
	if approver == AutoApprover {
		return nil
	}
	words := domain.ScreenWords(Describe(p, nil))
	if err := state.NoteDecided(p.ChangeID, approver, channel, p.Risk, words, now); err != nil {
		return err
	}
	reviews, err := state.Reviews(now-domain.Window, approver)
	if err != nil {
		return err
	}
	for _, this := range reviews {
		if this.ChangeID == p.ChangeID && this.ShownAt != nil {
			seconds := max(0, now-*this.ShownAt)
			telemetry.Annotate(ctx, telemetry.Seconds("ticketmcp.decision_seconds", math.Round(seconds*1000)/1000),
				telemetry.Flag("ticketmcp.decision_quick", seconds < domain.ReadingSeconds(words)))
		}
	}
	lifetime := float64(limits.PendingChangeMinutes * 60)
	after := domain.Health(reviews, now, lifetime)
	before := domain.Health(slices.DeleteFunc(slices.Clone(reviews),
		func(r domain.Review) bool { return r.ChangeID == p.ChangeID }), now, lifetime)
	if len(after) == 0 || !after[0].Flagged || (len(before) > 0 && before[0].Flagged) {
		return nil
	}
	_, err = state.AppendAudit(now, "operator", approver, "approval-health",
		domain.HashArguments(domain.Object{{Key: "operator", Value: approver}}), "alert",
		"possible rubber-stamping: "+after[0].Summary())
	if err == nil {
		telemetry.Event(ctx, "ticketmcp rubber-stamp signal", telemetry.Number("ticketmcp.timed", len(after[0].Decisions)))
	}
	return err
}

// RecordApproval records one operator's approval. The token is minted when the last one
// needed is in. shown is the change as the operator was shown it, or nil: if the stored
// change differs from it, or no longer matches its own fingerprint, nothing is approved.
func RecordApproval(ctx context.Context, state ports.StateStore, changeID, approver string, limits domain.Limits,
	clock Clock, shown *domain.PendingChange, channel string) (Progress, error) {
	return recordApproval(ctx, state, changeID, approver, limits, clock, shown, channel, domain.Random(18))
}

// recordApproval is RecordApproval, with the token the change gets if this completes it.
func recordApproval(ctx context.Context, state ports.StateStore, changeID, approver string, limits domain.Limits,
	clock Clock, shown *domain.PendingChange, channel, token string) (_ Progress, err error) {
	ctx, span := telemetry.Start(ctx, "ticketmcp approve", telemetry.Internal)
	defer span.Done(&err)
	var none Progress
	pending, err := state.Pending(changeID)
	if err != nil {
		return none, err
	}
	now := clock()
	arguments := domain.HashArguments(domain.Object{{Key: "change_id", Value: changeID}})
	refuse := func(detail, message string) error {
		if _, err := state.AppendAudit(now, "operator", approver, "approve", arguments, "refused", detail); err != nil {
			return err
		}
		return ApprovalError(message)
	}
	if pending == nil {
		return none, ApprovalError("no pending change with this id")
	}
	if _, proposal := domain.DecodeProposal(pending.Change.WorkNote); proposal {
		return none, refuse(changeID+" is a tracker proposal, which no token can apply",
			"this is a proposal to the tracker: a person approves it in the tracker's own inbox")
	}
	if now >= pending.ExpiresAt {
		return none, ApprovalError("this change has expired; ask the agent for a new preview")
	}
	recomputed := domain.Fingerprint(pending.User, pending.TicketNumber, pending.TicketVersion,
		pending.Change, pending.ApprovalsNeeded)
	if recomputed != pending.Fingerprint || (shown != nil && !reflect.DeepEqual(asStored(*shown), asStored(*pending))) {
		return none, refuse(changeID+" was altered after it was stored or shown; not approved",
			"this change was altered after it was shown; nothing was approved")
	}
	if pending.UsedAt != nil || pending.TokenHash != nil {
		return none, ApprovalError("this change was already approved or committed")
	}
	if pending.Risk == domain.High && approver == pending.User {
		return none, refuse(fmt.Sprintf("%s is high risk; '%s' asked for it and cannot approve it",
			changeID, domain.Visible(approver)),
			"you asked for this change; a high-risk change needs other operators")
	}
	// From here the store itself holds each write to the change that was just checked: an
	// approval lands only on a change still stored with this fingerprint.
	altered := func() error {
		return refuse(changeID+" was altered after it was stored or shown; not approved",
			"this change was altered after it was shown; nothing was approved")
	}
	added, approvers, err := state.AddApproval(changeID, pending.Fingerprint, approver, now)
	if err != nil {
		return none, err
	}
	if !added && !slices.Contains(approvers, approver) {
		return none, altered()
	}
	if !added {
		return none, ApprovalError("you have already approved this change; it needs a different operator")
	}
	if err := noteDecision(ctx, state, *pending, approver, channel, now, limits); err != nil {
		return none, err
	}
	progress := Progress{Approvers: approvers, Needed: pending.ApprovalsNeeded}
	// Only for an approval that stands. Who gave it is in the audit log.
	stands := func(approved bool) {
		span.Set(telemetry.Text("ticketmcp.change_id", changeID), telemetry.Number("ticketmcp.approvals", len(approvers)),
			telemetry.Number("ticketmcp.approvals_needed", pending.ApprovalsNeeded),
			telemetry.Flag("ticketmcp.approved", approved))
	}
	where := fmt.Sprintf("%s on %s for '%s'", changeID, pending.TicketNumber, pending.User)
	if len(approvers) < pending.ApprovalsNeeded {
		_, err := state.AppendAudit(now, "operator", approver, "approve", arguments, "approval-recorded",
			fmt.Sprintf("%s: approval %d of %d", where, len(approvers), pending.ApprovalsNeeded))
		if err == nil {
			stands(false)
		}
		return progress, err
	}
	approved, err := state.Approve(changeID, pending.Fingerprint, domain.HashToken(token, pending.Fingerprint),
		now+float64(limits.ApprovalTokenMinutes*60), strings.Join(approvers, " and "))
	if err != nil {
		return none, err
	}
	if !approved {
		stored, err := state.Pending(changeID)
		if err != nil {
			return none, err
		}
		if stored != nil && stored.Fingerprint != pending.Fingerprint {
			return none, altered()
		}
		return none, ApprovalError("this change was already approved or committed")
	}
	detail := where
	if pending.ApprovalsNeeded != 1 {
		detail += ", by " + strings.Join(approvers, ", ")
	}
	if _, err := state.AppendAudit(now, "operator", approver, "approve", arguments, "approved", detail); err != nil {
		return none, err
	}
	stands(true)
	progress.Token = token
	return progress, nil
}

// ErrUnknownChange means that no pending change has the id.
var ErrUnknownChange = errors.New("no pending change with this id")

// ApproveAsShown records an approval given away from the terminal, of the change shown as
// fingerprint: on the approval page. The operator saw the change some time before
// approving it. If the stored change is no longer the one they saw, nothing is approved,
// and the refusal is logged under session, with channel naming where it came from.
func ApproveAsShown(ctx context.Context, state ports.StateStore, changeID, approver, fingerprint string, limits domain.Limits,
	clock Clock, channel, session string) (Progress, error) {
	return approveAsShown(ctx, state, changeID, approver, fingerprint, limits, clock, channel, session, domain.Random(18))
}

// ReleaseAsShown is ApproveAsShown for an approval with no screen to show a token on: on
// the operator's own device. If it completes the approval, the change is stored with
// release, which its server alone can compute and which is passed on to nobody. channel is
// also the session a refusal is logged under.
func ReleaseAsShown(ctx context.Context, state ports.StateStore, changeID, approver, fingerprint string, limits domain.Limits,
	clock Clock, channel, release string) error {
	_, err := approveAsShown(ctx, state, changeID, approver, fingerprint, limits, clock, channel, channel, release)
	return err
}

func approveAsShown(ctx context.Context, state ports.StateStore, changeID, approver, fingerprint string, limits domain.Limits,
	clock Clock, channel, session, token string) (Progress, error) {
	pending, err := state.Pending(changeID)
	if err != nil {
		return Progress{}, err
	}
	if pending == nil {
		return Progress{}, ErrUnknownChange
	}
	if fingerprint != pending.Fingerprint {
		if _, err := state.AppendAudit(clock(), session, approver, "approve",
			domain.HashArguments(domain.Object{{Key: "change_id", Value: changeID}}), "refused",
			channel+": "+changeID+" differs from the change shown; not approved"); err != nil {
			return Progress{}, err
		}
		return Progress{}, ApprovalError("this change differs from the one you were shown; nothing was approved")
	}
	return recordApproval(ctx, state, changeID, approver, limits, clock, pending, channel, token)
}

// Approve approves a change one operator is enough for, and returns its one-time token.
func Approve(ctx context.Context, state ports.StateStore, changeID, approver string, limits domain.Limits, clock Clock) (string, error) {
	progress, err := RecordApproval(ctx, state, changeID, approver, limits, clock, nil, "terminal")
	if err != nil {
		return "", err
	}
	if progress.Token == "" {
		return "", ApprovalError(fmt.Sprintf("approval %d of %d recorded; this change needs other operators to approve it too",
			len(progress.Approvers), progress.Needed))
	}
	return progress.Token, nil
}

// AutoApprovalOn says whether an operator has switched automatic approval of low-risk
// changes on.
func AutoApprovalOn(state ports.StateStore) (bool, error) {
	value, _, err := state.Setting(autoApproveSetting)
	return value == "on", err
}

// autoApprove approves a low-risk change without an operator, while that is switched on.
func autoApprove(ctx context.Context, state ports.StateStore, changeID string, limits domain.Limits, clock Clock) (string, error) {
	on, err := AutoApprovalOn(state)
	if err != nil {
		return "", err
	}
	pending, err := state.Pending(changeID)
	if err != nil {
		return "", err
	}
	if !on || pending == nil || pending.Risk != domain.Low {
		return "", ApprovalError("only a low-risk change, while automatic approval is on")
	}
	return Approve(ctx, state, changeID, AutoApprover, limits, clock)
}

// SetAutoApproval switches automatic approval of low-risk changes on or off, and logs it.
// It returns whether it was on. It affects changes previewed after the switch.
func SetAutoApproval(state ports.StateStore, on bool, operator string, clock Clock) (bool, error) {
	value := "off"
	if on {
		value = "on"
	}
	before, err := turned(state, autoApproveSetting, value, "off", operator, "auto-approve",
		domain.Object{{Key: "on", Value: on}}, clock)
	return before == "on", err
}
