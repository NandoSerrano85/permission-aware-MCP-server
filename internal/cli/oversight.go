package cli

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

// ticketsOnly refuses a command that a tracker server has no use for: there a person decides
// on every proposal, in the tracker.
func (a *App) ticketsOnly(command string) error {
	where := ""
	if a.trackerTenant {
		where = domain.TenantPrefix(a.tenant)
	} else if a.backendKind() != trackerKind {
		return nil
	}
	return problem("%s is for a ticket server, and %sTICKET_MCP_BACKEND is %s", command, where, trackerKind)
}

// autoApprove shows or switches automatic approval of low-risk changes.
func (a *App) autoApprove(positional []string) error {
	if len(positional) == 1 && positional[0] != "on" && positional[0] != "off" {
		return problem("argument switch: invalid choice: %s (choose from 'on', 'off')", domain.Repr(positional[0]))
	}
	a, err := a.selected()
	if err != nil {
		return err
	}
	if err := a.ticketsOnly("auto-approve"); err != nil {
		return err
	}
	word := map[bool]string{true: "on", false: "off"}
	if len(positional) == 0 {
		return a.show(func(state stateStore) (string, error) {
			on, err := service.AutoApprovalOn(state)
			return word[on], err
		})
	}
	return a.turn(func(state stateStore, operator string) (string, error) {
		before, err := service.SetAutoApproval(state, positional[0] == "on", operator, a.Clock)
		return fmt.Sprintf("automatic approval of low-risk changes%s: %s -> %s. Applies to changes previewed from now on.",
			a.ofTenant(), word[before], positional[0]), err
	})
}

// reviews says how carefully each operator read changes before approving them, this week.
func (a *App) reviews() error {
	a, err := a.selected()
	if err != nil {
		return err
	}
	if err := a.ticketsOnly("reviews"); err != nil {
		return err
	}
	policy, err := a.policy()
	if err != nil {
		return err
	}
	if err := a.hasState("nobody approved anything in it"); err != nil {
		return err
	}
	state, err := a.openState()
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	now := a.Clock()
	kept, err := state.Reviews(now-domain.Window, "")
	if err != nil {
		return err
	}
	rows := domain.Health(kept, now, float64(policy.Limits.PendingChangeMinutes)*60)
	fmt.Fprintf(a.Stdout, "How carefully changes were read before approval, last %d days.\n", domain.Window/domain.Day)
	fmt.Fprintf(a.Stdout, "An approval counts as quick when it came faster than the change can be skimmed "+
		"(%d words a second, at least %.0f seconds).\n\n", domain.SkimWordsPerSecond, domain.MinReadingSeconds)
	if len(rows) == 0 {
		fmt.Fprintln(a.Stdout, "No approvals by people in this time.")
		return nil
	}
	width, flagged := 0, false
	for _, row := range rows {
		width = max(width, utf8.RuneCountInString(domain.Visible(row.Operator)))
		flagged = flagged || row.Flagged
	}
	for _, row := range rows {
		fmt.Fprintf(a.Stdout, "%-*s  %s\n", width, domain.Visible(row.Operator), reviewed(row))
	}
	if flagged {
		fmt.Fprintf(a.Stdout, "\nFlagged: at least %d timed approvals, %.0f%% or more of the changes shown approved, and "+
			"%.0f%% or more of them quick. Talk to the operator; nothing is blocked.\n",
			domain.StampMinTimed, domain.StampApproveShare*100, domain.StampQuickShare*100)
	}
	return nil
}

// reviewed is one operator's approvals in a line.
func reviewed(row domain.OperatorHealth) string {
	took, toSkim := "-", "-"
	if seconds, reading, timed := row.Medians(); timed {
		took, toSkim = inSeconds(seconds), inSeconds(reading)
	}
	parts := []string{
		fmt.Sprintf("approved %d of %d shown", row.Approved, row.Shown),
		fmt.Sprintf("median %s to approve, %s to skim", took, toSkim),
		fmt.Sprintf("%d of %d quick", row.Quick(), len(row.Decisions)),
	}
	if row.Untimed > 0 {
		parts = append(parts, fmt.Sprintf("%d not timed (Slack or push)", row.Untimed))
	}
	line := strings.Join(parts, " · ")
	if row.Flagged {
		line += "  POSSIBLE RUBBER-STAMPING"
	}
	return line
}

func inSeconds(value float64) string {
	if value < 90 {
		return fmt.Sprintf("%.0f s", value)
	}
	return fmt.Sprintf("%.0f min", value/60)
}
