package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// The scope file is the security policy: one that says something else than its author meant
// must not be read as if it said nothing.
func TestAScopeFileThatIsWrongIsRefusedAndSaysWhere(t *testing.T) {
	const alice, bob = "[users.alice]\n", "[users.bob]\n"
	for _, c := range []struct{ text, says string }{
		{"users = 1", "users must be a table"},
		{"[users]\nalice = 1", "users.alice must be a table"},
		{alice + `tools = "get_ticket"`, "users.alice.tools must be a list of strings"},
		{alice + `tools = ["get_ticket", 1]`, "users.alice.tools must be a list of strings"},
		{alice + `tools = ["update_tickets", "get_ticket", "approve"]`, "users.alice.tools names unknown tools: ['approve', 'update_tickets']"},
		{alice + `assignment_groups = true`, "users.alice.assignment_groups must be a list of strings"},
		{alice + `assignment_groups = ["Service Desk", "a^ORnumber=1"]`, "users.alice.assignment_groups has an invalid group name"},
		{alice + `assignment_groups = [""]`, "users.alice.assignment_groups has an invalid group name"},
		{alice + `may_set_states = "New"`, "users.alice.may_set_states must be a list of strings"},
		{alice + `may_add_work_notes = "false"`, "users.alice.may_add_work_notes must be true or false"},
		{alice + `may_approve = 1`, "users.alice.may_approve must be true or false"},
		{alice + `service = "yes"`, "users.alice.service must be true or false"},
		{alice + `push_approvals = "no"`, "users.alice.push_approvals must be true or false"},
		{alice + `subject = ""`, "users.alice.subject must be a non-empty string"},
		{alice + `subject = 7`, "users.alice.subject must be a non-empty string"},
		{alice + "subject = \"s\"\n" + bob + `subject = "s"`, "users.bob.subject is already another user's subject"},
		{alice + `servicenow_user = " "`, "users.alice.servicenow_user must be a non-empty string"},
		{alice + `servicenow_user = "a\u0007"`, "users.alice.servicenow_user must be a non-empty string"},
		{alice + "servicenow_user = \"a\"\n" + bob + `servicenow_user = "a"`, "users.bob.servicenow_user is already another user's ServiceNow account"},
		{alice + `slack_user = "@alice"`, "users.alice.slack_user must be a Slack member id, such as U0123ABCD"},
		{alice + "slack_user = \"U0123ABCD\"\n" + bob + `slack_user = "U0123ABCD"`, "users.bob.slack_user is already another user's"},
		{alice + "service = true\nmay_approve = true", "users.alice is a service, which approves nothing: remove may_approve and slack_user"},
		{alice + "service = true\nslack_user = \"U0123ABCD\"", "users.alice is a service, which approves nothing: remove may_approve and slack_user"},
		{alice + "may_approve = true\npush_approvals = true", "users.alice.push_approvals needs may_approve and a subject"},
		{alice + "subject = \"s\"\npush_approvals = true", "users.alice.push_approvals needs may_approve and a subject"},
		{alice + `push_login_hint = "a"`, "users.alice.push_login_hint must be a non-empty string, with push_approvals"},
		{"[aprovals]\nhigh_risk_approvers = 2\n[limit]", "unknown sections: ['aprovals', 'limit'] (there are users, limits and approvals)"},
		{alice + "servise = true\nmay_set_state = [\"New\"]", "users.alice has unknown keys: ['may_set_state', 'servise']"},
		{"limits = 5", "limits must be a table"},
		{"[limits]\ncalls_per_minutes = 5", "limits.calls_per_minutes is not a known whole-number limit"},
		{"[limits]\ncalls_per_minute = 5.5", "limits.calls_per_minute is not a known whole-number limit"},
		{"[limits]\ncalls_per_minute = 0", "limits.calls_per_minute must be positive"},
		{"approvals = true", "approvals must be a table"},
		{"[approvals]\nhigh_risk_state = [\"Closed\"]\napprovers = 3", "approvals has unknown keys: ['approvers', 'high_risk_state']"},
		{"[approvals]\nhigh_risk_states = \"Closed\"", "approvals.high_risk_states must be a list of non-empty strings"},
		{"[approvals]\nlow_risk_priorities = [\" \"]", "approvals.low_risk_priorities must be a list of non-empty strings"},
		{"[approvals]\nhigh_risk_approvers = 1", "approvals.high_risk_approvers must be a whole number from 2 to 5"},
		{"[approvals]\nhigh_risk_approvers = 6", "approvals.high_risk_approvers must be a whole number from 2 to 5"},
		{"[approvals]\nhigh_risk_approvers = true", "approvals.high_risk_approvers must be a whole number from 2 to 5"},
		{"[approvals]\nhigh_risk_priorities = [\"4 - Low\"]\nlow_risk_priorities = [\"4 - LOW\"]",
			"approvals: a priority cannot be both high and low risk: ['4 - low']"},
	} {
		policy, err := domain.ParsePolicy([]byte(c.text))
		var refused domain.ScopeError
		if policy != nil || !errors.As(err, &refused) || err.Error() != c.says {
			t.Errorf("%s\n got %v\nwant %s", c.text, err, c.says)
		}
	}
	if _, err := domain.ParsePolicy([]byte("[users.alice")); err == nil {
		t.Error("text that is not TOML was read")
	}
}

func TestNothingIsAllowedThatTheScopeFileDoesNotGrant(t *testing.T) {
	policy, err := domain.ParsePolicy([]byte("[users.alice]\n[users.bob]\ntools = [\"get_ticket\"]\nassignment_groups = [\"Service Desk\"]\n" +
		"may_add_work_notes = true\nmay_set_states = [\"In Progress\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	ticket := domain.Ticket{Number: "INC0010001", AssignmentGroup: "Service Desk"}
	note, state, other := "a note", "In Progress", "Resolved"
	for _, user := range []string{"alice", "nobody", "", "BOB"} {
		for what, refusal := range map[string]string{
			"a tool": policy.CheckTool(user, "get_ticket"), "a ticket": policy.CheckTicket(user, ticket),
			"a note":  policy.CheckChange(user, domain.Change{WorkNote: &note}, &ticket),
			"a state": policy.CheckChange(user, domain.Change{State: &state}, &ticket),
		} {
			if refusal == "" {
				t.Errorf("%q may have %s", user, what)
			}
		}
		if len(policy.Groups(user)) != 0 || policy.IsService(user) {
			t.Errorf("%q has something", user)
		}
	}
	if policy.CheckTool("bob", "get_ticket") != "" || policy.CheckTicket("bob", ticket) != "" ||
		policy.CheckChange("bob", domain.Change{WorkNote: &note, State: &state}, &ticket) != "" {
		t.Error("bob may not do what the file grants")
	}
	ticket.AssignmentGroup = "Network"
	for what, refusal := range map[string]string{
		"another tool": policy.CheckTool("bob", "update_ticket"), "another group's ticket": policy.CheckTicket("bob", ticket),
		"another state": policy.CheckChange("bob", domain.Change{WorkNote: &note, State: &other}, &ticket),
	} {
		if refusal == "" || !strings.Contains(refusal, "bob") {
			t.Errorf("bob may have %s: %q", what, refusal)
		}
	}
	if policy.HasSubjects() {
		t.Error("nobody has a subject")
	}
}
