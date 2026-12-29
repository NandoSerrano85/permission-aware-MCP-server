package service

// The operators' console: what is waiting, what happened, and how close to the limits.
//
// Everything here is read from the state store and the scope file; nothing is written. It
// is served only to operators, on the approval page. It holds counts, outcomes, change ids,
// ticket numbers and the names of users and operators, which operators already see at the
// terminal. It never holds a work note, ticket text or an approval token: the queue links
// to each change, whose screen the approval page shows.

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const (
	hour = 3600
	// At most this many decisions per operator go to the page, newest last.
	decisionsShown = 200
)

// Each range the console offers: how far back, in stretches of what length.
var ranges = []struct {
	name        string
	count, size int
}{{"24h", 24, hour}, {"7d", 7, domain.Day}, {"30d", 30, domain.Day}}

// Audit outcomes, as the console groups them. A tool call ends in one of these, and any
// other outcome counts as an error.
var (
	callGroups = map[string]string{"allowed": "completed", "previewed": "completed", "committed": "completed",
		"repeated": "completed", "denied": "denied", "refused": "refused"}
	callSeries     = []string{"completed", "denied", "refused", "error"}
	approvalGroups = map[string]string{"approved": "approved", "approval-recorded": "recorded", "refused": "refused"}
	approvalSeries = []string{"approved", "recorded", "refused"}
	// Lines an operator writes, which are not tool calls.
	operatorTools = []string{"approve", "auto-approve", "mode", "approval-health"}
)

// RangeError is a range or a time zone that the console does not offer.
type RangeError string

func (e RangeError) Error() string { return string(e) }

// RangeStart is where a range starts, the length of its stretches and how many there are.
// Stretches of a day start at the operator's own midnight: tzMinutes is minutes east of UTC.
func RangeStart(now float64, name string, tzMinutes int) (start float64, size, count int, err error) {
	at := slices.IndexFunc(ranges, func(r struct {
		name        string
		count, size int
	}) bool {
		return r.name == name
	})
	if at < 0 {
		names := make([]string, len(ranges))
		for i, r := range ranges {
			names[i] = r.name
		}
		return 0, 0, 0, RangeError("range must be one of: " + strings.Join(names, ", "))
	}
	if tzMinutes < -14*60 || tzMinutes > 14*60 {
		return 0, 0, 0, RangeError("the time zone offset is out of range")
	}
	size, count = ranges[at].size, ranges[at].count
	offset := float64(tzMinutes * 60)
	current := math.Floor((now+offset)/float64(size))*float64(size) - offset
	return current - float64((count-1)*size), size, count, nil
}

func visibleAll(names []string) []any {
	shown := make([]any, len(names))
	for i, name := range names {
		shown[i] = domain.Visible(name)
	}
	return shown
}

func queue(state ports.StateStore, now float64) ([]any, error) {
	open, err := state.OpenChanges(now)
	if err != nil {
		return nil, err
	}
	rows := make([]any, 0, len(open))
	for _, pending := range open {
		approvers, err := state.Approvals(pending.ChangeID)
		if err != nil {
			return nil, err
		}
		status := "awaiting approval"
		if pending.TokenHash != nil {
			status = "approved, not yet committed"
		}
		rows = append(rows, domain.Object{
			{Key: "change_id", Value: pending.ChangeID},
			{Key: "ticket", Value: domain.Visible(pending.TicketNumber)},
			{Key: "requested_by", Value: domain.Visible(pending.User)},
			{Key: "risk", Value: pending.Risk},
			{Key: "approvals_needed", Value: pending.ApprovalsNeeded},
			{Key: "approved_by", Value: visibleAll(approvers)},
			{Key: "status", Value: status},
			{Key: "waiting_seconds", Value: max(0, int(now-pending.CreatedAt))},
			{Key: "expires_in_seconds", Value: max(0, int(pending.ExpiresAt-now))},
		})
	}
	return rows, nil
}

// series counts the audit log's lines by stretch of time: the tool calls by how they ended,
// or the approvals. "committing" comes before every commit's own line, and is not an end.
func series(counts []ports.OutcomeCount, start float64, size, stretches int, approvals bool) domain.Object {
	names, groups := callSeries, callGroups
	if approvals {
		names, groups = approvalSeries, approvalGroups
	}
	byName := map[string][]any{}
	for _, name := range names {
		byName[name] = make([]any, stretches)
		for i := range byName[name] {
			byName[name][i] = 0
		}
	}
	for _, c := range counts {
		if (c.Tool == "approve") != approvals || (!approvals && slices.Contains(operatorTools, c.Tool)) ||
			c.Outcome == "committing" {
			continue
		}
		name, known := groups[c.Outcome]
		if !known {
			if approvals {
				continue
			}
			name = "error"
		}
		if at := int(math.RoundToEven((c.Start - start) / float64(size))); at >= 0 && at < stretches {
			byName[name][at] = byName[name][at].(int) + c.Calls
		}
	}
	made := make(domain.Object, len(names))
	for i, name := range names {
		made[i] = domain.Field{Key: name, Value: byName[name]}
	}
	return made
}

func limits(state ports.StateStore, policy *domain.ScopePolicy, now float64) (domain.Object, error) {
	window := now - math.Mod(now, rateWindow)
	counts, err := state.CallCounts(window)
	if err != nil {
		return nil, err
	}
	type usage struct {
		user  string
		calls int
	}
	var active []usage
	for key, calls := range counts {
		if user, isUser := strings.CutPrefix(key, "user:"); isUser {
			active = append(active, usage{user, calls})
		}
	}
	slices.SortFunc(active, func(a, b usage) int {
		if a.calls != b.calls {
			return b.calls - a.calls
		}
		return strings.Compare(a.user, b.user)
	})
	users := make([]any, len(active))
	for i, u := range active {
		users[i] = domain.Object{{Key: "user", Value: domain.Visible(u.user)}, {Key: "calls", Value: u.calls}}
	}
	names := make([]string, 0, len(policy.Users))
	for name := range policy.Users {
		names = append(names, name)
	}
	slices.Sort(names)
	holds := []any{}
	for _, account := range append([]string{"shared"}, names...) {
		if account != "shared" {
			account = "user:" + account
		}
		until, held, err := state.HeldUntil("account:" + account)
		if err != nil {
			return nil, err
		}
		if held && until > now {
			holds = append(holds, domain.Object{{Key: "account", Value: domain.Visible(account)},
				{Key: "seconds_left", Value: int(math.Ceil(until - now))}})
		}
	}
	return domain.Object{
		{Key: "window_seconds", Value: rateWindow},
		{Key: "window_resets_in_seconds", Value: int(math.Ceil(window + rateWindow - now))},
		{Key: "per_user", Value: policy.Limits.CallsPerMinute},
		{Key: "all_users", Value: policy.Limits.AllUsersCallsPerMinute},
		{Key: "all_users_calls", Value: counts["all-users"]},
		{Key: "users", Value: users},
		{Key: "holds", Value: holds},
	}, nil
}

// tenth rounds to one decimal place, a tie going to the even digit.
func tenth(v float64) float64 {
	rounded, _ := strconv.ParseFloat(strconv.FormatFloat(v, 'f', 1, 64), 64)
	return rounded
}

// reviews is each operator's approvals this week: how many of the changes shown they
// approved, and how each timed approval compares with the time the change takes to skim.
func reviews(state ports.StateStore, policy *domain.ScopePolicy, now float64) (domain.Object, error) {
	kept, err := state.Reviews(now-domain.Window, "")
	if err != nil {
		return nil, err
	}
	operators := []any{}
	for _, row := range domain.Health(kept, now, float64(policy.Limits.PendingChangeMinutes*60)) {
		var seconds, reading any
		if s, r, timed := row.Medians(); timed {
			seconds, reading = s, r
		}
		recent := row.Decisions[max(0, len(row.Decisions)-decisionsShown):]
		decisions := make([]any, len(recent))
		for i, d := range recent {
			// Each timed approval: seconds taken, seconds to skim, and the risk.
			decisions[i] = []any{tenth(d.Seconds), tenth(d.Reading), d.Risk}
		}
		operators = append(operators, domain.Object{
			{Key: "operator", Value: domain.Visible(row.Operator)},
			{Key: "shown", Value: row.Shown},
			{Key: "approved", Value: row.Approved},
			{Key: "untimed", Value: row.Untimed},
			{Key: "quick", Value: row.Quick()},
			{Key: "median_seconds", Value: seconds},
			{Key: "median_reading", Value: reading},
			{Key: "flagged", Value: row.Flagged},
			{Key: "decisions", Value: decisions},
		})
	}
	return domain.Object{
		{Key: "window_days", Value: domain.Window / domain.Day},
		{Key: "skim_words_per_second", Value: domain.SkimWordsPerSecond},
		{Key: "min_reading_seconds", Value: float64(domain.MinReadingSeconds)},
		{Key: "rule", Value: domain.Object{
			{Key: "min_timed", Value: domain.StampMinTimed},
			{Key: "approve_share", Value: float64(domain.StampApproveShare)},
			{Key: "quick_share", Value: float64(domain.StampQuickShare)},
		}},
		{Key: "operators", Value: operators},
	}, nil
}

// Overview is everything the console shows, for one range. It fails with a RangeError for
// a range or a time zone offset that is not offered.
func Overview(state ports.StateStore, policy *domain.ScopePolicy, now float64, rangeName string,
	tzMinutes int) (domain.Object, error) {
	start, size, stretches, err := RangeStart(now, rangeName, tzMinutes)
	if err != nil {
		return nil, err
	}
	counts, err := state.AuditCounts(start, size)
	if err != nil {
		return nil, err
	}
	mode, err := state.Mode()
	if err != nil {
		return nil, err
	}
	automatic, err := AutoApprovalOn(state)
	if err != nil {
		return nil, err
	}
	waiting, err := queue(state, now)
	if err != nil {
		return nil, err
	}
	rates, err := limits(state, policy, now)
	if err != nil {
		return nil, err
	}
	health, err := reviews(state, policy, now)
	if err != nil {
		return nil, err
	}
	starts := make([]any, stretches)
	for i := range starts {
		starts[i] = int(start) + i*size
	}
	return domain.Object{
		{Key: "generated_at", Value: now},
		{Key: "server", Value: domain.Object{{Key: "mode", Value: mode}, {Key: "auto_approval", Value: automatic}}},
		{Key: "queue", Value: waiting},
		{Key: "range", Value: rangeName},
		{Key: "bucket_seconds", Value: size},
		{Key: "buckets", Value: starts},
		{Key: "calls", Value: series(counts, start, size, stretches, false)},
		{Key: "approvals", Value: series(counts, start, size, stretches, true)},
		{Key: "limits", Value: rates},
		{Key: "reviews", Value: health},
	}, nil
}
