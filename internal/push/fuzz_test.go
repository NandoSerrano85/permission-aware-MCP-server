package push

import (
	"strings"
	"testing"
	"unicode"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// Whatever is proposed, a push shows all of it or is not sent: in the binding message where
// that is all a phone shows, and otherwise in the details, with nothing left invisible.
func FuzzAPushShowsTheWholeChange(f *testing.F) {
	f.Add("INC0010001", "alice", "In Progress", true, "", false, domain.Normal)
	f.Add("INC0010001", "alice", "On Hold", true, "a note", true, domain.High)
	f.Add("HELP-12", "álice", "", false, "two\nlines\u202e", true, domain.Low)
	f.Add("1", "bob:for:carol", "Closed\n", true, "", false, domain.Normal)
	f.Fuzz(func(t *testing.T, ticket, user, state string, sets bool, note string, notes bool, risk string) {
		p := domain.PendingChange{ChangeID: "chg_1", TicketNumber: ticket, User: user, Risk: risk, ApprovalsNeeded: 1}
		if sets {
			p.Change.State = &state
		}
		if notes {
			p.Change.WorkNote = &note
		}
		if binding, details, shown := message(p, false); shown {
			if want := ticket + ":set:" + strings.ReplaceAll(state, " ", "_") + ":for:" + user; !sets || notes ||
				risk == domain.High || details != nil || binding != want || len(binding) > 64 {
				t.Errorf("%+v is pushed as %q", p, binding)
			}
		}
		binding, details, shown := message(p, true)
		if !shown {
			return
		}
		if len(binding) > 64 || !strings.HasPrefix(binding, ticket) || !strings.HasSuffix(binding, user) || len(details) != 1 {
			t.Fatalf("%+v is pushed as %q with %v", p, binding, details)
		}
		fields := details[0].(domain.Object)
		setState, _ := fields.Get("set_state")
		if (setState != nil) != sets || (sets && setState != domain.Visible(state)) {
			t.Errorf("the state %q is shown as %v", state, setState)
		}
		shownNote, _ := fields.Get("work_note")
		if (shownNote != nil) != notes {
			t.Fatalf("the note %q is shown as %v", note, shownNote)
		}
		if notes {
			said := shownNote.(string)
			if strings.Count(said, "\n") != strings.Count(note, "\n") {
				t.Errorf("the note %q is shown as %q", note, said)
			}
			for _, r := range strings.ReplaceAll(said, "\n", "") {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
					t.Errorf("the note is shown with %U in it", r)
				}
			}
		}
	})
}
