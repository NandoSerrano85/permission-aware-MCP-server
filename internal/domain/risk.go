package domain

// How risky a change is, and so how many operators must approve it.

// The risk levels.
const (
	Low    = "low"
	Normal = "normal"
	High   = "high"
)

// MaxApprovers is the most operators a high-risk change may need.
const MaxApprovers = 5

// RiskRules is the scope file's [approvals] section.
type RiskRules struct {
	HighRiskStates     []string
	HighRiskPriorities []string
	LowRiskPriorities  []string
	HighRiskApprovers  int
}

func among(value string, names []string) bool {
	folded := Fold(value)
	for _, name := range names {
		if Fold(name) == folded {
			return true
		}
	}
	return false
}

// Classify gives a change's risk. High wins over low when both could apply.
func Classify(rules RiskRules, ticket Ticket, change Change) string {
	if (change.State != nil && among(*change.State, rules.HighRiskStates)) ||
		among(ticket.Priority, rules.HighRiskPriorities) {
		return High
	}
	if change.State == nil && among(ticket.Priority, rules.LowRiskPriorities) {
		return Low
	}
	return Normal
}

// ApprovalsNeeded is how many different operators must approve a change of this risk.
func ApprovalsNeeded(rules RiskRules, risk string) int {
	if risk == High {
		return rules.HighRiskApprovers
	}
	return 1
}
