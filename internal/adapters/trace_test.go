package adapters_test

// Each request to a ticketing system or to Slack is a span that names what was called: never
// the address, the ticket, the search or the credentials.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/jira"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/servicenow"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/slack"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/zendesk"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry/tracetest"
)

const (
	canary = "CANARY7731"
	word   = "not-a-real-token"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// names is each client span in the order they ended: its name, its status and how it failed.
// It fails the test for one that says more, or that is not under the span outer.
func names(t *testing.T, spans *tracetest.Spans, outer string, extra string) []string {
	t.Helper()
	parent := spans.One(outer)
	var all []string
	for _, span := range spans.All() {
		if span.Name == outer {
			continue
		}
		if span.Kind != "client" || span.Parent != parent.ID || span.Trace != parent.Trace || span.Events != nil || span.Description != "" {
			t.Errorf("%+v", span)
		}
		line, words := span.Name, strings.Fields(span.Name)
		for _, said := range strings.Fields(span.Says) {
			name, value, _ := strings.Cut(said, "=")
			switch {
			case name == "http.response.status_code" || name == "error.type":
				line += " " + value
			case name == "http.request.method" && value == words[1], extra != "" && name == extra && value == words[2]:
			default:
				t.Errorf("%s says %s", span.Name, said)
			}
		}
		all = append(all, line)
	}
	return all
}

func sameLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func outer(do func(ctx context.Context)) {
	ctx, span := telemetry.Start(context.Background(), "outer", telemetry.Server)
	do(ctx)
	span.End()
}

func TestAServiceNowRequestIsASpanThatNamesItsTableOnly(t *testing.T) {
	spans := tracetest.Record(t)
	statuses := []int{200, 200, 200, 429, 500, 200}
	backend, err := servicenow.New("https://dev00000.service-now.com", "svc_user", word, servicenow.Options{
		Transport: transport(func(*http.Request) (*http.Response, error) {
			status := 0
			if len(statuses) > 0 {
				status, statuses = statuses[0], statuses[1:]
			}
			if status == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			text := `{"result":[{"number":"INC0010001","sys_id":"a1","short_description":"` + canary + `"}]}`
			if len(statuses) == 0 {
				text = canary
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Retry-After": {"5"}},
				Body: io.NopCloser(strings.NewReader(text))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	outer(func(ctx context.Context) {
		_, _ = backend.GetTicket(ctx, "INC0010001")
		_, _ = backend.SearchKnowledge(ctx, canary, 3)
		_, _ = backend.UpdateTicket(ctx, domain.Ticket{SysID: strings.Repeat("a1", 16), Number: "INC0010001"}, domain.Change{WorkNote: ptr(canary)})
		_, _ = backend.GetTicket(ctx, "INC0010001") // told to slow down
		_, _ = backend.GetTicket(ctx, "INC0010001") // in trouble
		_, _ = backend.GetTicket(ctx, "INC0010001") // not JSON
		_, _ = backend.GetTicket(ctx, "INC0010001") // no answer
	})
	sameLines(t, names(t, spans, "outer", "ticketmcp.servicenow.table"),
		"ServiceNow GET incident 200", "ServiceNow GET kb_knowledge 200", "ServiceNow PATCH incident 200",
		"ServiceNow GET incident RateLimitedError 429", "ServiceNow GET incident BackendError 500",
		"ServiceNow GET incident BackendError 200", "ServiceNow GET incident BackendError")
	spans.Hold(canary, word, "svc_user", "service-now", "INC0010001", "a1a1")
}

func TestARequestThatPanicsIsMarked(t *testing.T) {
	spans := tracetest.Record(t)
	broken := transport(func(*http.Request) (*http.Response, error) { panic(canary) })
	backend, err := servicenow.New("https://dev00000.service-now.com", "svc_user", word, servicenow.Options{Transport: broken})
	if err != nil {
		t.Fatal(err)
	}
	caller := &httpcall.Caller{System: "Example", Base: "https://site.example", Client: httpcall.NewClient(broken), Sign: httpcall.Bearer(word)}
	chat := slack.NewClient(word, broken)
	for name, call := range map[string]func(){
		"ServiceNow GET incident": func() { _, _ = backend.GetTicket(context.Background(), "INC0010001") },
		"Example GET ticket": func() {
			_, _ = caller.JSON(context.Background(), "ticket", "GET", "/", nil, nil, false)
		},
		"Slack chat.postMessage": func() { _ = chat.Post(context.Background(), "C0", domain.Object{}) },
		"Slack response_url": func() {
			_ = chat.Respond(context.Background(), "https://hooks.slack.com/actions/T0/1/x", domain.Object{})
		},
	} {
		func() {
			defer func() {
				if got := recover(); got != canary {
					t.Errorf("%s: the panic went on as %v", name, got)
				}
			}()
			call()
		}()
		if span := spans.One(name); !span.Failed || !strings.HasPrefix(span.Says, "error.type=panic ") {
			t.Errorf("%+v", span)
		}
	}
	spans.Hold(canary)
}

func ptr(s string) *string { return &s }

// handled answers each path of a site with the first of its answers whose key is in it.
func handled(answers ...string) *standin.System {
	return &standin.System{Handle: func(sent standin.Sent) *standin.Answer {
		for i := 0; i < len(answers); i += 2 {
			if strings.Contains(sent.Path, answers[i]) {
				return &standin.Answer{Status: 200, Body: answers[i+1]}
			}
		}
		return &standin.Answer{Status: 404}
	}}
}

func TestAJiraRequestIsASpanThatNamesItsOperationOnly(t *testing.T) {
	spans := tracetest.Record(t)
	issue := `{"id":"10001","key":"ITS-1","fields":{"summary":"` + canary + `","description":"d","status":{"name":"Open"},` +
		`"project":{"key":"ITS"},"updated":"u"}}`
	system := handled("/search/jql", `{"issues":[`+issue+`],"isLast":true}`,
		"/transitions", `{"transitions":[{"id":"5","name":"start","to":{"name":"Done"}}]}`,
		"/comment", `{"values":[],"isLastPage":true}`, "/issue/", issue, "/knowledgebase/", `{"values":[]}`,
		"/statuses", `[]`, "/project/", `{"key":"ITS","projectTypeKey":"service_desk"}`, "/priority", `[]`)
	backend, err := jira.New("https://example.atlassian.net", "bot@example.com", word, jira.Options{Transport: system})
	if err != nil {
		t.Fatal(err)
	}
	outer(func(ctx context.Context) {
		found, err := backend.SearchTickets(ctx, canary, 5, []string{"ITS"}, 0)
		if err != nil || len(found) != 1 {
			t.Fatal(found, err)
		}
		_, _ = backend.SearchKnowledge(ctx, canary, 3)
		change := domain.Change{WorkNote: ptr(canary), State: ptr("Done")}
		if err := backend.CheckChange(ctx, found[0], change); err != nil {
			t.Fatal(err)
		}
		_, _ = backend.UpdateTicket(ctx, found[0], change)
		_, _ = backend.ReadBack(ctx, found[0], canary)
	})
	sameLines(t, names(t, spans, "outer", "ticketmcp.backend.operation"),
		"Jira GET search 200", "Jira GET knowledge 200", "Jira GET transitions 200", "Jira GET transitions 200",
		"Jira POST comment 200", "Jira POST transition 200", "Jira GET issue 200", "Jira GET comments 200")
	spans.Hold(canary, word, "atlassian", "bot@", "ITS", "10001")

	spans = tracetest.Record(t) // the check at startup is in no call's trace
	if _, err := backend.DescribeSite([]string{"ITS"}, true); err != nil {
		t.Fatal(err)
	}
	var asked []string
	for _, span := range spans.All() {
		asked = append(asked, span.Name)
	}
	sameLines(t, asked, "Jira GET project", "Jira GET statuses", "Jira GET priorities")
}

func TestAZendeskRequestIsASpanThatNamesItsOperationOnly(t *testing.T) {
	spans := tracetest.Record(t)
	row := `{"id":1234,"subject":"` + canary + `","description":"d","status":"open","group_id":11,"updated_at":"u"}`
	system := handled("/oauth/tokens", `{"access_token":"`+word+`","expires_in":3600}`,
		"/groups", `{"groups":[{"id":11,"name":"Support"}],"next_page":null}`,
		"/help_center/", `{"results":[]}`, "/search", `{"results":[`+row+`],"next_page":null}`,
		"/comments", `{"comments":[]}`, "/tickets/", `{"ticket":`+row+`}`)
	backend, err := zendesk.New("https://example.zendesk.com", "", zendesk.Options{Transport: system, ClientID: "client-0001", ClientSecret: word})
	if err != nil {
		t.Fatal(err)
	}
	outer(func(ctx context.Context) {
		found, err := backend.SearchTickets(ctx, canary, 5, []string{"Support"}, 0)
		if err != nil || len(found) != 1 {
			t.Fatal(found, err)
		}
		_, _ = backend.SearchKnowledge(ctx, canary, 3)
		_, _ = backend.UpdateTicket(ctx, found[0], domain.Change{WorkNote: ptr(canary)})
		_, _ = backend.ReadBack(ctx, found[0], canary)
	})
	// The request for a token is part of the one it is for.
	sameLines(t, names(t, spans, "outer", "ticketmcp.backend.operation"),
		"Zendesk GET groups 200", "Zendesk GET search 200", "Zendesk GET knowledge 200",
		"Zendesk PUT update 200", "Zendesk GET ticket 200", "Zendesk GET comments 200")
	spans.Hold(canary, word, "zendesk.com", "client-0001", "Support", "1234")
}

func TestEachTryOfARequestIsASpan(t *testing.T) {
	spans := tracetest.Record(t)
	system := &standin.System{Answers: []standin.Answer{{Status: 503}, {Status: 200, Body: `{"groups":[]}`}}}
	backend, err := zendesk.New("https://example.zendesk.com", word, zendesk.Options{Transport: system})
	if err != nil {
		t.Fatal(err)
	}
	backend.Retrying(func(error, int) bool { return true })
	if _, err := backend.DescribeSite(nil, false); err != nil {
		t.Fatal(err)
	}
	if tries := spans.Named("Zendesk GET groups"); len(tries) != 2 || !tries[0].Failed || tries[1].Failed {
		t.Errorf("%+v", tries)
	}
}

func TestWhatIsSentToSlackIsInTheTraceOfWhatAskedForIt(t *testing.T) {
	spans := tracetest.Record(t)
	answers := []string{`{"ok":true}`, `{"ok":false,"error":"` + canary + `"}`, canary, "", "ok", "no"}
	client := slack.NewClient("xoxb-"+word, transport(func(*http.Request) (*http.Response, error) {
		text := answers[0]
		answers = answers[1:]
		if text == "" {
			return nil, io.ErrUnexpectedEOF
		}
		status := 200
		if text == "no" {
			status = 404
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(text))}, nil
	}))
	message := domain.Object{{Key: "text", Value: canary}}
	const answerAt = "https://hooks.slack.com/actions/" + canary
	outer(func(ctx context.Context) {
		notifier := slack.NewNotifier(client, "C0"+canary, slog.New(slog.DiscardHandler))
		// It is posted beside the call, which may have been answered and be gone.
		gone, leave := context.WithCancel(ctx)
		leave()
		notifier.AwaitingApproval(gone, domain.PendingChange{ChangeID: "chg_1", Change: domain.Change{WorkNote: ptr(canary)}})
		notifier.Wait()
		for range 3 {
			if client.Post(ctx, "C0"+canary, message) == nil {
				t.Error("a post that failed did not say so")
			}
		}
		_ = client.Respond(ctx, answerAt, message)
		_ = client.Respond(ctx, answerAt, message)
		_ = client.Respond(ctx, "https://elsewhere.example/"+canary, message) // which is not called
	})
	var got []string
	for _, span := range spans.All() {
		got = append(got, span.Name+" | "+span.Says)
		if span.Name != "outer" && (span.Parent != spans.One("outer").ID || span.Kind != "client" || span.Failed != strings.Contains(span.Says, "error.type")) {
			t.Errorf("%+v", span)
		}
	}
	const post, respond = "Slack chat.postMessage | ", "Slack response_url | "
	const method = "http.request.method=POST"
	sameLines(t, got, post+method+" http.response.status_code=200",
		post+method+" http.response.status_code=200", // Slack's answer is that it did not
		post+"error.type=SlackError "+method, post+"error.type=SlackError "+method,
		respond+method+" http.response.status_code=200", respond+method+" http.response.status_code=404", "outer | ")
	spans.Hold(canary, word, "xoxb", "hooks.slack")
}

var _ ports.ApprovalNotifier = (*slack.Notifier)(nil)
