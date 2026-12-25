package domain

// How carefully operators read changes before approving them. A person who approves
// nearly everything, mostly faster than it can be read, is rubber-stamping. The measure
// is a signal for a person to look at; nothing here blocks an approval.

import (
	"fmt"
	"slices"
	"strings"
)

// Times, in seconds.
const (
	Day    = 86400
	Window = 7 * Day
	// ReviewRetention is how long reviews are kept: a little longer than the window.
	ReviewRetention = 14 * Day
)

// The rule by which approvals count as rubber-stamping.
const (
	SkimWordsPerSecond = 8
	MinReadingSeconds  = 2.0
	StampMinTimed      = 10
	StampApproveShare  = 0.95
	StampQuickShare    = 0.5
)

// ScreenWords is how many words the operator is shown.
func ScreenWords(screen string) int { return len(Words(screen)) }

// ReadingSeconds is the least time in which a change of that many words can be skimmed.
func ReadingSeconds(words int) float64 {
	return max(MinReadingSeconds, float64(words)/SkimWordsPerSecond)
}

// Decision is one timed approval: how long it took, and how long the change takes to skim.
type Decision struct {
	Seconds float64
	Reading float64
	Risk    string
}

// Quick means faster than the change could be skimmed.
func (d Decision) Quick() bool { return d.Seconds < d.Reading }

// OperatorHealth is one operator's approvals over the window.
type OperatorHealth struct {
	Operator  string
	Shown     int // changes shown to them whose outcome is known
	Approved  int // of those, the ones they approved
	Untimed   int // approvals with no showing to time from
	Decisions []Decision
	Flagged   bool
}

// Quick counts the approvals that came faster than the change could be skimmed.
func (h OperatorHealth) Quick() int {
	n := 0
	for _, d := range h.Decisions {
		if d.Quick() {
			n++
		}
	}
	return n
}

func median(values []float64) (float64, bool) {
	if len(values) == 0 {
		return 0, false
	}
	slices.Sort(values)
	middle := len(values) / 2
	if len(values)%2 == 1 {
		return values[middle], true
	}
	return (values[middle-1] + values[middle]) / 2, true
}

// Medians returns the median time to approve and to skim; false with no timed approval.
func (h OperatorHealth) Medians() (seconds, reading float64, ok bool) {
	var took, needed []float64
	for _, d := range h.Decisions {
		took, needed = append(took, d.Seconds), append(needed, d.Reading)
	}
	seconds, ok = median(took)
	reading, _ = median(needed)
	return seconds, reading, ok
}

// Summary is one plain sentence, for the audit log and the terminal.
func (h OperatorHealth) Summary() string {
	return fmt.Sprintf("approved %d of %d changes shown in %d days; %d of %d timed approvals came "+
		"faster than the change could be skimmed",
		h.Approved, h.Shown, Window/Day, h.Quick(), len(h.Decisions))
}

// Health summarises each operator's approvals, flagged ones first, then by name. A change
// shown and not approved counts against the approve share only once the time it could
// wait for approval has passed.
func Health(reviews []Review, now, decisionWindow float64) []OperatorHealth {
	byOperator := map[string]*OperatorHealth{}
	for _, r := range reviews {
		h := byOperator[r.Operator]
		if h == nil {
			h = &OperatorHealth{Operator: r.Operator}
			byOperator[r.Operator] = h
		}
		switch {
		case r.DecidedAt != nil:
			h.Shown++
			h.Approved++
			if r.ShownAt == nil {
				h.Untimed++
			} else {
				h.Decisions = append(h.Decisions,
					Decision{max(0, *r.DecidedAt-*r.ShownAt), ReadingSeconds(r.Words), r.Risk})
			}
		case r.ShownAt != nil && now-*r.ShownAt >= decisionWindow:
			h.Shown++
		}
	}
	result := make([]OperatorHealth, 0, len(byOperator))
	for _, h := range byOperator {
		timed := len(h.Decisions)
		h.Flagged = timed >= StampMinTimed && h.Shown > 0 &&
			float64(h.Approved)/float64(h.Shown) >= StampApproveShare &&
			float64(h.Quick())/float64(timed) >= StampQuickShare
		result = append(result, *h)
	}
	slices.SortFunc(result, func(a, b OperatorHealth) int {
		if a.Flagged != b.Flagged {
			if a.Flagged {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Operator, b.Operator)
	})
	return result
}
