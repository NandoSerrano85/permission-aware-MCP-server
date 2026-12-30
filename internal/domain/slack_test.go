package domain

import (
	"strings"
	"testing"
)

const twoInSlack = `
[users.carol]
slack_user = "U0CAROL01"
may_approve = true
tools = []
assignment_groups = []
may_add_work_notes = false
may_set_states = []

[users.U0DANA001]
tools = []
assignment_groups = []
may_add_work_notes = false
may_set_states = []
`

// A press is matched to a user by the Slack member id the scope file gives them, exactly,
// and by nothing else about them.
func TestASlackMemberIsTheUserWhoseIdItIs(t *testing.T) {
	policy, err := ParsePolicy([]byte(twoInSlack))
	if err != nil {
		t.Fatal(err)
	}
	if user, found := policy.UserForSlack("U0CAROL01"); user != "carol" || !found {
		t.Errorf("%q %v", user, found)
	}
	for _, member := range []string{
		"", "carol", "U0DANA001", // a user's name is not their id, nor is a name that looks like one
		"u0carol01", "U0CAROL01 ", " U0CAROL01", "U0CAROL0", "U0CAROL011", "U0CAROL01\x00",
		"U0CAROL0\uff11", // a digit of another script
		"\uff350CAROL01", // and a letter of one
		"U0CAR\u039fL01", // a Greek letter that looks like O
	} {
		if user, found := policy.UserForSlack(member); found || user != "" {
			t.Errorf("%q is %q", member, user)
		}
	}
	empty, err := ParsePolicy([]byte(strings.Replace(twoInSlack, "slack_user = \"U0CAROL01\"\n", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if user, found := empty.UserForSlack(""); found || user != "" {
		t.Errorf("no id is %q", user)
	}
}
