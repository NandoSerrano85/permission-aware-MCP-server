package jira_test

// What the cases of recorded/vectors.json cannot hold: where credentials go, what is shown
// when something fails, and what is refused before it reaches a path.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/jira"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

const (
	site    = "https://example.atlassian.net"
	email   = "bot@example.com"
	token   = "not-a-real-token"
	cloud   = "11111111-2222-3333-4444-555555555555"
	issue   = `{"id":"101","key":"ITS-1","fields":{"summary":"Printer","status":{"name":"Open"},"project":{"key":"ITS"},"updated":"u"}}`
	oneMove = `{"transitions":[{"id":"21","name":"Resolve","to":{"name":"Resolved"}}]}`
)

func backend(t *testing.T, system *standin.System, options jira.Options) *jira.Backend {
	t.Helper()
	options.Transport = system
	made, err := jira.New(site, email, token, options)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func refused(t *testing.T, err error, words string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), words) {
		t.Fatalf("%v, not %q", err, words)
	}
	for _, hidden := range []string{"example", "atlassian", token, "bot@", cloud, "evil"} {
		if strings.Contains(err.Error(), hidden) {
			t.Fatalf("%q is shown: %v", hidden, err)
		}
	}
}

var target = domain.Ticket{Number: "ITS-1", SysID: "101", State: "Open"}

func TestARedirectIsNotFollowed(t *testing.T) {
	// The stand-in is the transport, which never follows one. This is the client's doing.
	note, state := "n", "Resolved"
	for _, status := range []int{301, 302, 303, 307, 308} {
		system := &standin.System{Handle: func(seen standin.Sent) *standin.Answer {
			if seen.Method == http.MethodGet && strings.HasSuffix(seen.Path, "/transitions") {
				answer := standin.OK(oneMove)
				return &answer
			}
			return &standin.Answer{Status: status, Headers: map[string]string{"Location": "https://evil.example.test" + seen.Path}}
		}}
		made := backend(t, system, jira.Options{})
		_, err := made.GetTicket(context.Background(), "ITS-1")
		refused(t, err, fmt.Sprintf("ticketing system returned HTTP %d", status))
		_, err = made.UpdateTicket(context.Background(), target, domain.Change{WorkNote: &note})
		refused(t, err, fmt.Sprintf("ticketing system returned HTTP %d", status))
		_, err = made.UpdateTicket(context.Background(), target, domain.Change{State: &state})
		refused(t, err, fmt.Sprintf("ticketing system returned HTTP %d", status))
		requests := system.Sent()
		if len(requests) != 4 {
			t.Fatalf("%d requests", len(requests))
		}
		for _, request := range requests {
			if request.To != site {
				t.Fatalf("a request goes to %s", request.To)
			}
		}
	}
}

func TestAFailureToReachJiraNamesNoAddressAndNoCredential(t *testing.T) {
	told := "cannot reach " + site + " as " + email + ":" + token
	for kind, failure := range map[string]error{
		"ConnectError":        &net.OpError{Op: "dial", Net: "tcp", Err: errors.New(told)},
		"ConnectTimeout":      &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded},
		"ReadTimeout":         &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded},
		"ReadError":           &net.OpError{Op: "read", Net: "tcp", Err: errors.New(told)},
		"WriteError":          &net.OpError{Op: "write", Net: "tcp", Err: errors.New(told)},
		"RemoteProtocolError": io.ErrUnexpectedEOF,
		"NetworkError":        errors.New(told),
	} {
		made, note := backend(t, &standin.System{Fail: failure}, jira.Options{}), "n"
		_, err := made.SearchTickets(context.Background(), "x", 1, []string{"ITS"}, 0)
		if err == nil || err.Error() != "ticketing system unreachable ("+kind+")" || errors.Unwrap(err) != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		_, err = made.UpdateTicket(context.Background(), target, domain.Change{WorkNote: &note})
		if err == nil || err.Error() != "ticketing system unreachable ("+kind+")" {
			t.Fatalf("%s: %v", kind, err)
		}
		_, err = made.DescribeSite([]string{"ITS"}, true)
		if err == nil || err.Error() != "ticketing system unreachable ("+kind+")" {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

func TestCredentialsAreOnlyEverSentToAnAtlassianHostOverTLS(t *testing.T) {
	for _, address := range []string{
		"http://example.atlassian.net", "https://evil.example.test", "https://atlassian.net.evil.example.test", "",
		"ftp://example.atlassian.net", "https://example.atlassian.net.", "https://.atlassian.net", "https://atlassian.net",
		"https://example.atlassian.net@evil.example.test", "https://evil.example.test/.atlassian.net",
		"https://evil.example.test#.atlassian.net", "https://evil.example.test?x=.atlassian.net", "example.atlassian.net",
		"https://[::1]", "https://example.atlassian.net\\@evil.example.test", "https://exampleatlassian.net",
		"https://example.atlassian.com", "https://api.atlassian.com", "https://example.atlassian.net ",
		"https://example.atlassian.net\u00a0", "https://exam ple.atlassian.net",
	} {
		if _, err := jira.New(address, email, token, jira.Options{}); err == nil || err.Error() != "JIRA_SITE_URL must be an https atlassian.net address" {
			t.Fatalf("%q: %v", address, err)
		}
	}
	// A cloud id is the only other way to name where requests go, and it names no host.
	for _, id := range []string{
		"x", cloud + "/../../evil", cloud + "?x", cloud + "#x", "../" + cloud, cloud + " ", cloud + "\n", "evil.example.test",
		strings.ReplaceAll(cloud, "-", ""), strings.ReplaceAll(cloud, "1", "g"), "@evil.example.test/" + cloud,
	} {
		if _, err := jira.New(site, email, token, jira.Options{CloudID: id}); err == nil || err.Error() != "JIRA_CLOUD_ID must be the site's cloud id" {
			t.Fatalf("%q: %v", id, err)
		}
	}
	// Whatever else the address holds, requests go to the host and nowhere else.
	for address, options := range map[string]jira.Options{
		"https://EXAMPLE.Atlassian.net/":            {},
		"https://example.atlassian.net:8443/x?y#z":  {},
		" https://example.atlassian.net\n":          {},
		"https://evil.example.test":                 {CloudID: cloud},
		"":                                          {CloudID: strings.ToUpper(cloud)},
		"https://example.atlassian.net/wiki/spaces": {CloudID: cloud},
	} {
		system := &standin.System{Answers: []standin.Answer{standin.OK(issue)}}
		options.Transport = system
		made, err := jira.New(address, email, token, options)
		if err != nil {
			t.Fatalf("%q: %v", address, err)
		}
		if _, err := made.GetTicket(context.Background(), "ITS-1"); err != nil {
			t.Fatal(err)
		}
		request, to, path := system.Sent()[0], site, "/rest/api/2/issue/ITS-1"
		if options.CloudID != "" {
			to, path = "https://api.atlassian.com", "/ex/jira/"+options.CloudID+path
		}
		if request.To != to || request.Raw != path {
			t.Fatalf("%q: the request goes to %s%s", address, request.To, request.Raw)
		}
	}
}

func TestMissingCredentialsAreRefusedAndNothingPrintsWhatIsHidden(t *testing.T) {
	for _, pair := range [][2]string{{email, ""}, {"", token}, {"", ""}} {
		if _, err := jira.New(site, pair[0], pair[1], jira.Options{}); err == nil || err.Error() != "JIRA_EMAIL and JIRA_API_TOKEN must both be set" {
			t.Fatal(err)
		}
	}
	system := &standin.System{Answers: []standin.Answer{standin.OK(issue)}}
	for _, made := range []*jira.Backend{
		backend(t, system, jira.Options{}),
		backend(t, system, jira.Options{CloudID: cloud, Transitions: map[string]string{"resolved": "Resolve quietly"}}),
	} {
		if _, err := made.GetTicket(context.Background(), "ITS-1"); err != nil {
			t.Fatal(err)
		}
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			shown := fmt.Sprintf(format, made)
			for _, hidden := range []string{"not-a-real", "example", "bot@", cloud, "quietly"} {
				if strings.Contains(shown, hidden) {
					t.Fatalf("%s shows %q: %s", format, hidden, shown)
				}
			}
		}
	}
}

func TestWhatIsNotAnIssuesKeyOrIdReachesNoPath(t *testing.T) {
	system := &standin.System{Answers: []standin.Answer{standin.OK(oneMove)}}
	made, note, state := backend(t, system, jira.Options{}), "n", "Resolved"
	for _, odd := range []string{
		"ITS-1/../../user", "ITS-1?expand=x", "ITS-1#x", "ITS 1", "ITS-1%2F2", "..", "", "its-1", "ITS-0", "ITS-01",
		"ITS-1\n", "ITS-1/comment", "ITS-１", "I-1", "ITS-12345678901", "101",
	} {
		if _, err := made.GetTicket(context.Background(), odd); err == nil {
			t.Fatalf("%q is read", odd)
		}
		_, err := made.UpdateTicket(context.Background(), domain.Ticket{Number: odd, SysID: "101"}, domain.Change{WorkNote: &note})
		refused(t, err, "ticketing system returned an unexpected response")
		_, err = made.ReadBack(context.Background(), domain.Ticket{Number: odd, SysID: "101"}, "chg_1")
		refused(t, err, "ticketing system returned an unexpected response")
	}
	// An issue's id is Jira's own, and is read from its answer: it is checked all the same.
	for _, odd := range []string{
		"101/../../user", "101/transitions", "a/b", "101?x=1", "101#x", "1 1", "1%2F1", "..", "", "101\n", "1.1", "é",
	} {
		moved := domain.Ticket{Number: "ITS-1", SysID: odd, State: "Open"}
		refused(t, made.CheckChange(context.Background(), moved, domain.Change{State: &state}), "ticketing system returned an unexpected response")
		_, err := made.UpdateTicket(context.Background(), moved, domain.Change{WorkNote: &note, State: &state})
		refused(t, err, "ticketing system returned an unexpected response")
	}
	if sent := system.Sent(); len(sent) != 0 {
		t.Fatalf("%+v", sent)
	}
	// Nor is the key Jira gives for an issue trusted in the next path: its comments are not
	// read.
	for _, odd := range []string{"ITS-1/../../../api/2/myself", "ITS-1?expand=x", "its-1", "", "ITS-1/comment"} {
		moved := &standin.System{Answers: []standin.Answer{standin.OK(strings.Replace(issue, `"key":"ITS-1"`, `"key":"`+odd+`"`, 1))}}
		_, err := backend(t, moved, jira.Options{}).ReadBack(context.Background(), domain.Ticket{Number: "ITS-1", SysID: "101"}, "chg_1")
		refused(t, err, "ticketing system returned an unexpected response")
		if sent := moved.Sent(); len(sent) != 1 || sent[0].Path != "/rest/api/2/issue/ITS-1" {
			t.Fatalf("%q: %+v", odd, sent)
		}
	}
	// A project that is not a key is not asked about.
	described, err := made.DescribeSite([]string{"its", "ITS/../x", "I", "ITS?x", ""}, false)
	if err != nil || len(described.BadGroups) != 0 || len(system.Sent()) != 0 {
		t.Fatalf("%+v %v %+v", described, err, system.Sent())
	}
}

func TestAnAnswerThatIsTooLongOrHoldsTooMuchIsRefused(t *testing.T) {
	for _, body := range []string{
		`{"padding":"` + strings.Repeat("x", httpcall.LongestAnswer) + `",` + issue[1:],
		issue + strings.Repeat(" ", httpcall.LongestAnswer),
		`{"issues":[` + strings.Repeat("0,", 1<<20) + `0]}`,
	} {
		made := backend(t, &standin.System{Answers: []standin.Answer{standin.OK(body)}}, jira.Options{})
		_, err := made.GetTicket(context.Background(), "ITS-1")
		refused(t, err, "ticketing system returned an unexpected response")
		_, err = made.SearchTickets(context.Background(), "x", 1, []string{"ITS"}, 0)
		refused(t, err, "ticketing system returned an unexpected response")
	}
	made := backend(t, &standin.System{Answers: []standin.Answer{standin.OK(issue + strings.Repeat(" ", 1<<20))}}, jira.Options{})
	if found, err := made.GetTicket(context.Background(), "ITS-1"); err != nil || found == nil {
		t.Fatal(err)
	}
}

func TestTheNoteIsWrittenBeforeTheStateAndAnImpossibleStateWritesNothing(t *testing.T) {
	note, state := "n", "Resolved"
	system := &standin.System{Handle: func(seen standin.Sent) *standin.Answer {
		answer := standin.OK(oneMove)
		if seen.Method == http.MethodPost {
			answer = standin.Answer{Status: 204}
		}
		return &answer
	}}
	made := backend(t, system, jira.Options{})
	after, err := made.UpdateTicket(context.Background(), target, domain.Change{WorkNote: &note, State: &state})
	if err != nil || after.State != "Resolved" {
		t.Fatalf("%+v %v", after, err)
	}
	var order []string
	for _, request := range system.Sent() {
		order = append(order, request.Method+" "+request.Path)
	}
	standin.Same(t, order, []string{
		"GET /rest/api/2/issue/101/transitions", "POST /rest/servicedeskapi/request/ITS-1/comment", "POST /rest/api/2/issue/101/transitions",
	})
	elsewhere := "Cancelled"
	_, err = made.UpdateTicket(context.Background(), target, domain.Change{WorkNote: &note, State: &elsewhere})
	refused(t, err, "this ticket has no transition to 'Cancelled' now")
	if sent := system.Sent(); len(sent) != 4 || sent[3].Method != http.MethodGet {
		t.Fatalf("%d requests", len(sent))
	}
}

func TestAPageTokenThatIsNotOneIsNotSentBack(t *testing.T) {
	system := &standin.System{Answers: []standin.Answer{standin.OK(`{"issues":[` + issue + `],"nextPageToken":true}`)}}
	_, err := backend(t, system, jira.Options{}).SearchTickets(context.Background(), "x", 5, []string{"ITS"}, 0)
	refused(t, err, "ticketing system returned an unexpected response")
	if sent := system.Sent(); len(sent) != 1 {
		t.Errorf("%d requests", len(sent))
	}
}
