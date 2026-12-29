package remote_test

// What the approval page must hold to whatever is sent to it, each stated here on its own
// and not by comparison with another server: who counts as an operator, what one operator
// pressing many times comes to, what a request costs before anyone has signed in, what a
// refusal may carry, and the rules every recorded answer keeps.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
)

const changePath = "/approve/api/changes/"

// riskRig is a page on which a change to "On Hold" is high risk, and alice, whose agent
// asks for the changes, is an operator too.
func riskRig(t *testing.T) *rig {
	t.Helper()
	r := newRigWith(t, operators+"\n[approvals]\nhigh_risk_states = [\"On Hold\"]\n", func(c *remote.Config) {
		c.ApprovalClientID = pageClient
	})
	asked := r.policy.Users["alice"]
	asked.MayApprove = true
	r.policy.Users["alice"] = asked
	return r
}

func (r *rig) highRisk(note string) (change, body string) {
	r.Helper()
	change = r.preview(map[string]any{"number": "INC0010001", "work_note": note, "state": "On Hold"})
	return change, r.shownBody(change)
}

// shownBody is what the page's script sends to approve the change as it is stored.
func (r *rig) shownBody(change string) string {
	r.Helper()
	return string(must(json.Marshal(map[string]any{"fingerprint": must(r.state.Pending(change)).Fingerprint})))
}

// --- one operator, many times ----------------------------------------------------------

func TestOneOperatorPressingManyTimesAtOnceCountsOnce(t *testing.T) {
	r := riskRig(t)
	for round := range 6 {
		change, body := r.highRisk(fmt.Sprint("Round ", round))
		before := len(r.audit())
		var together sync.WaitGroup
		answers := make(chan reply, 8)
		for range 8 {
			together.Add(1)
			go func() {
				defer together.Done()
				got, _ := r.page("POST", changePath+change, operatorToken(carol), body)
				answers <- got
			}()
		}
		together.Wait()
		close(answers)
		taken := 0
		for got := range answers {
			switch {
			case got.status == 200 && strings.Contains(got.body, `"approved_by":["carol"],"approvals_needed":2,"token":null`):
				taken++
			case got.status == 409 && strings.Contains(got.body, "you have already approved this change"):
			default:
				t.Fatalf("round %d: %d %s", round, got.status, got.body)
			}
		}
		stored := must(r.state.Pending(change))
		if approvers := must(r.state.Approvals(change)); taken != 1 || !slices.Equal(approvers, []string{"carol"}) ||
			stored.TokenHash != nil || stored.ApprovedBy != nil {
			t.Fatalf("round %d: %d approvals taken, by %q, token %v", round, taken, approvers, stored.TokenHash)
		}
		outcomes := map[string]int{}
		for _, e := range r.audit()[before:] {
			outcomes[e.Outcome]++
		}
		equal(t, fmt.Sprint(outcomes), "map[approval-recorded:1]")
		// It still takes another operator, and then it is approved.
		_, second := r.page("POST", changePath+change, operatorToken(dana), body)
		if text, _ := second["token"].(string); text == "" || fmt.Sprint(second["approved_by"]) != "[carol dana]" {
			t.Fatalf("round %d: %v", round, second)
		}
	}
}

// --- who an operator is ----------------------------------------------------------------

// An operator is the scope-file user whose subject is the token's, to the byte. Nothing is
// trimmed, folded or cut, so a subject that only looks like an operator's is nobody's: it
// can approve nothing, and least of all a change its look-alike asked for.
func TestASubjectThatOnlyLooksLikeAnOperatorsIsNobody(t *testing.T) {
	r := riskRig(t)
	change, body := r.highRisk("Waiting on the vendor.")
	for _, person := range []string{carol, alice} {
		for name, subject := range map[string]string{
			"a space before":          " " + person,
			"a space after":           person + " ",
			"a tab before":            "\t" + person,
			"a line break after":      person + "\n",
			"a no-break space after":  person + "\u00a0",
			"in capitals":             strings.ToUpper(person),
			"a zero-width space":      person + "\u200b",
			"a byte order mark":       "\ufeff" + person,
			"a Cyrillic letter":       strings.Replace(person, "a", "\u0430", 1),
			"a domain after":          person + "@idp.example.test",
			"a NUL after":             person + "\x00",
			"all but the last letter": person[:len(person)-1],
			"given twice":             person + person,
		} {
			before := len(r.audit())
			for _, method := range []string{"GET", "POST"} {
				got, said := r.page(method, changePath+change, operatorToken(subject), body)
				if got.status != 403 || said["error"] != "you are not an operator on this server" {
					t.Errorf("%s, %s: %d %s", name, method, got.status, got.body)
				}
			}
			for _, e := range r.audit()[before:] {
				if e.Outcome != "refused" || !strings.HasPrefix(e.User, "unmapped:") || e.Detail != "approval page: not an operator" {
					t.Errorf("%s: %+v", name, e)
				}
			}
			equal(t, len(r.audit())-before, 2)
		}
	}
	// Nor is a name in the scope file a subject, or any other claim a subject.
	for _, named := range []claims{
		{"sub": "carol"}, {"sub": "users.carol"},
		{"sub": "00u-someone", "preferred_username": carol}, {"sub": "00u-someone", "email": carol},
		{"sub": "00u-someone", "name": "carol"}, {"sub": "00u-someone", "username": carol},
		{"sub": "00u-someone", "upn": carol}, {"sub": "00u-someone", "uid": carol}, {"sub": "00u-someone", "oid": carol},
	} {
		named["scope"], named["client_id"] = approve, pageClient
		got, _ := r.page("POST", changePath+change, signed(with(named)), body)
		equal(t, got.status, 403)
	}
	equal(t, len(must(r.state.Approvals(change))), 0)
	// The one who asked is refused as that, under their own subject and no other.
	asked, said := r.page("POST", changePath+change, operatorToken(alice), body)
	equal(t, asked.status, 409)
	contains(t, said["error"].(string), "you asked for this change")
}

// One person is one user: a scope file that gave two names the same subject would let one
// sign-in count as two operators, and it is refused.
func TestNoTwoOperatorsShareASubject(t *testing.T) {
	_, err := domain.ParsePolicy([]byte("[users.carol]\nsubject = \"" + carol + "\"\nmay_approve = true\n" +
		"[users.carla]\nsubject = \"" + carol + "\"\nmay_approve = true\n"))
	if err == nil || !strings.Contains(err.Error(), "users.carla.subject is already another user's subject") {
		t.Fatal(err)
	}
}

// --- before anyone has signed in -------------------------------------------------------

// send writes a request to the address and returns what came back, reading as it writes: a
// server that stops listening part of the way through has still answered.
func send(t *testing.T, address, text string) string {
	t.Helper()
	connection := must(net.Dial("tcp", address))
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
	answered := make(chan string, 1)
	go func() {
		answer, _ := io.ReadAll(connection)
		answered <- string(answer)
	}()
	_, _ = io.WriteString(connection, text)
	return <-answered
}

// A request from someone who has not signed in is answered from its first line and its
// Authorization header alone. Whatever its size, it costs a bounded answer and a bounded
// line or two of log, nothing in the audit log, and nothing is read of its query or body.
func TestWhatASignedOutRequestCostsIsBounded(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	front := httptest.NewUnstartedServer(nil)
	front.Config = remote.NewServer(r.handler) // with the limits the server runs with
	front.Start()
	defer front.Close()
	address := front.Listener.Addr().String()
	junk := strings.Repeat("Aa0-", 10<<10) // forty thousand letters
	for name, request := range map[string]struct{ line, header, status string }{
		"a long bearer":           {"GET /approve/api/overview", "Authorization: Bearer " + junk, "401 Unauthorized"},
		"a token of many parts":   {"GET /approve/api/overview", "Authorization: Bearer " + strings.Repeat("a.", 20<<10), "401 Unauthorized"},
		"a long scheme":           {"GET /approve/api/overview", "Authorization: " + junk + " x", "401 Unauthorized"},
		"a long query":            {"GET /approve/api/overview?range=24h&tz=" + junk, "", "401 Unauthorized"},
		"many queries":            {"GET /approve/api/overview?" + strings.Repeat("tz=1&", 8<<10), "", "401 Unauthorized"},
		"a long change id":        {"GET " + changePath + "chg_" + junk, "", "401 Unauthorized"},
		"a long change to post":   {"POST " + changePath + "chg_" + junk, "Content-Length: 0", "401 Unauthorized"},
		"a long path":             {"GET /approve/" + junk, "", "404 Not Found"},
		"a long method":           {junk[:4000] + " " + changePath + change, "", "405 Method Not Allowed"},
		"a body that never comes": {"POST " + changePath + change, "Content-Length: 4096", "401 Unauthorized"},
		// More than the server reads of any request's headers: it is refused unread.
		"headers past the limit": {"GET /approve/api/overview", "Authorization: Bearer " + strings.Repeat(junk, 2), "431 Request Header Fields Too Large"},
	} {
		logged, audited := len(r.logs.String()), len(r.audit())
		began := time.Now()
		header := "Host: 127.0.0.1:8000\r\nConnection: close\r\n"
		if request.header != "" {
			header += request.header + "\r\n"
		}
		answer := send(t, address, request.line+" HTTP/1.1\r\n"+header+"\r\n")
		if !strings.HasPrefix(answer, "HTTP/1.1 "+request.status+"\r\n") {
			t.Errorf("%s: answered %.80q", name, answer)
		}
		if len(answer) > 1024 || strings.Contains(answer, junk[:32]) {
			t.Errorf("%s: an answer of %d bytes, or with what was sent in it", name, len(answer))
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("%s: answered after %s", name, took)
		}
		// The line about a request is written after its answer. A path is in it, cut short.
		time.Sleep(20 * time.Millisecond)
		if lines := r.logs.String()[logged:]; len(lines) > 1024 || strings.Count(lines, "\n") > 2 || strings.Contains(lines, junk[:256]) ||
			strings.Contains(lines, "tz=") {
			t.Errorf("%s: logged %d bytes:\n%.400s", name, len(lines), lines)
		}
		equal(t, len(r.audit()), audited)
	}
	equal(t, len(must(r.state.Approvals(change))), 0)
}

// --- what a refusal may carry ----------------------------------------------------------

// No answer but the two that are meant to carries a note, a fingerprint or an approval
// token: not a refusal of any kind, not a failure, not the console. A refusal is one
// sentence under "error", and nothing the request sent is repeated in it.
func TestNoRefusalCarriesANoteATokenOrAFingerprint(t *testing.T) {
	r := newPageRig(t, "")
	first := r.preview(map[string]any{"number": "INC0010001", "work_note": "The first note, for operators only."})
	firstBody := r.shownBody(first)
	_, issued := r.page("POST", changePath+first, operatorToken(carol), firstBody)
	second := r.preview(map[string]any{"number": "INC0010001", "work_note": "The second note, for operators only."})
	right := r.shownBody(second)
	bearer := operatorToken(carol)
	echo := "echo" + strings.Repeat("7", 40)
	secrets := []string{"The first note", "The second note", issued["token"].(string),
		must(r.state.Pending(first)).Fingerprint, must(r.state.Pending(second)).Fingerprint,
		bearer, strings.Split(bearer, ".")[2], echo}
	if len(issued["token"].(string)) != 24 {
		t.Fatal(issued)
	}
	clean := func(what string, got reply, status int) {
		t.Helper()
		if got.status != status {
			t.Errorf("%s: %d %s", what, got.status, got.body)
		}
		said := got.body + fmt.Sprint(got.header)
		for _, secret := range secrets {
			if strings.Contains(said, secret) {
				t.Errorf("%s: the answer holds %q", what, secret)
			}
		}
		if strings.HasPrefix(got.header.Get("Content-Type"), "application/json") {
			var fields map[string]string
			if err := json.Unmarshal([]byte(got.body), &fields); err != nil || len(fields) != 1 || fields["error"] == "" {
				t.Errorf("%s: a refusal of more than one sentence: %s", what, got.body)
			}
			equal(t, got.header.Get("Cache-Control"), "no-store")
		}
	}
	path := changePath + second
	for _, ask := range []struct {
		method, path, bearer, body string
		status                     int
	}{
		{"GET", path, "", "", 401},
		{"POST", path, "", right, 401},
		{"GET", path, "not.a.token", "", 401},
		{"GET", path, signed(with(claims{"sub": carol, "scope": approve, "client_id": pageClient, "exp": now() - 600})), "", 401},
		{"GET", path, signed(with(claims{"sub": carol, "scope": "tickets:read", "client_id": pageClient})), "", 403},
		{"GET", path, signed(with(claims{"sub": carol, "scope": approve, "client_id": "agent-" + echo})), "", 403},
		{"GET", path, operatorToken(erin), "", 403},
		{"POST", path, operatorToken(erin), right, 403},
		{"POST", path, operatorToken("00u-" + echo), right, 403},
		{"GET", "/approve/api/overview", operatorToken(erin), "", 403},
		{"GET", changePath + "chg_" + echo, bearer, "", 404},
		{"POST", changePath + "chg_" + echo, bearer, right, 404},
		{"GET", changePath + echo, bearer, "", 404},
		{"GET", "/approve/" + echo, bearer, "", 404},
		{"PUT", path, bearer, right, 405},
		{"DELETE", path, bearer, "", 405},
		{"OPTIONS", path, bearer, "", 405},
		{"POST", "/approve/api/overview", bearer, right, 405},
		{"POST", path, bearer, "", 400},
		{"POST", path, bearer, `{"fingerprint": 5, "note": "` + echo + `"}`, 400},
		{"POST", path, bearer, `{"` + echo + `": "` + echo + `"}`, 400},
		{"POST", path, bearer, `{"fingerprint": "` + echo + `"}`, 409},
		{"POST", path, bearer, `{"fingerprint": "` + strings.Repeat(echo, 200) + `"}`, 413},
		{"POST", changePath + first, bearer, firstBody, 409},              // approved already
		{"POST", changePath + first, operatorToken(dana), firstBody, 409}, // and by anyone
		{"GET", "/approve/api/overview?tz=" + echo, bearer, "", 400},
		{"GET", "/approve/api/overview?range=" + echo, bearer, "", 400},
		{"GET", "/approve/api/overview?tz=99999", bearer, "", 400},
	} {
		got, _ := r.page(ask.method, ask.path, ask.bearer, ask.body)
		clean(fmt.Sprint(ask.method, " ", ask.path, " ", ask.status), got, ask.status)
	}
	// The console is for operators, and still has none of them.
	console, _ := r.page("GET", "/approve/api/overview?range=24h", bearer, "")
	equal(t, console.status, 200)
	for _, secret := range secrets[:5] {
		if strings.Contains(console.body, secret) {
			t.Errorf("the console holds %q", secret)
		}
	}
	// Nor does the store's own failure say anything.
	if err := r.state.Close(); err != nil {
		t.Fatal(err)
	}
	for _, ask := range [][2]string{{"GET", path}, {"POST", path}, {"GET", "/approve/api/overview"}} {
		got, _ := r.page(ask[0], ask[1], bearer, right)
		clean(ask[0]+" "+ask[1]+" with no store", got, 500)
		equal(t, got.body, "Internal Server Error")
	}
	// And what was logged along the way has no note, token, fingerprint or sign-in in it.
	for _, secret := range secrets[:7] {
		if strings.Contains(r.logs.String(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

func TestTheAuditLogOfThePageHoldsNoNoteTokenOrFingerprint(t *testing.T) {
	r := riskRig(t)
	change, body := r.highRisk("A note for operators only.")
	fingerprint := must(r.state.Pending(change)).Fingerprint
	r.page("GET", changePath+change, operatorToken(erin), "")
	r.page("POST", changePath+change, operatorToken(alice), body)
	r.page("POST", changePath+change, operatorToken(carol), `{"fingerprint": "`+strings.Repeat("0", 64)+`"}`)
	r.page("POST", changePath+change, operatorToken(carol), body)
	_, issued := r.page("POST", changePath+change, operatorToken(dana), body)
	token := issued["token"].(string)
	entries := r.audit()
	equal(t, len(entries), 6) // the preview, and one for each of those
	for _, e := range entries {
		line := fmt.Sprintf("%+v", e)
		for _, secret := range []string{"A note for operators", token, fingerprint, operatorToken(carol)} {
			if strings.Contains(line, secret) {
				t.Errorf("the audit log holds %q: %s", secret, line)
			}
		}
	}
}

// --- other sites -----------------------------------------------------------------------

// The API is called with a bearer token that only the page's own script holds, and sets no
// cookie. It gives no other site leave to call it: a browser's question before a call from
// another origin is refused, and no answer names an origin that may read it.
func TestNoOtherSiteIsGivenLeaveToCallTheAPI(t *testing.T) {
	r := newPageRig(t, "")
	change := r.preview(aNote)
	body := r.shownBody(change)
	elsewhere := map[string]string{"Origin": "https://elsewhere.example.test", "Access-Control-Request-Method": "POST",
		"Access-Control-Request-Headers": "authorization, content-type"}
	for _, path := range []string{changePath + change, "/approve/api/overview", "/approve/config.json", "/approve"} {
		asked := r.send("OPTIONS", path, "", elsewhere)
		equal(t, asked.status, 405)
		for _, ask := range []struct{ method, body string }{{"GET", ""}, {"POST", body}} {
			header := map[string]string{"Origin": "https://elsewhere.example.test", "Authorization": "Bearer " + operatorToken(dana)}
			for _, got := range []reply{asked, r.send(ask.method, path, ask.body, header)} {
				for name := range got.header {
					if strings.HasPrefix(name, "Access-Control-") || name == "Set-Cookie" {
						t.Errorf("%s %s: answered with %s", ask.method, path, name)
					}
				}
			}
		}
	}
	// The page's own origin, which a browser names when the script posts, is no reason to refuse.
	own := map[string]string{"Origin": "http://127.0.0.1:8000", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors",
		"Content-Type": "application/json", "Authorization": "Bearer " + operatorToken(carol)}
	other := r.preview(map[string]any{"number": "INC0010001", "work_note": "Another."})
	equal(t, r.send("POST", changePath+other, r.shownBody(other), own).status, 200)
}

// --- what the page's own script sends --------------------------------------------------

// This server takes less than the Python one does for a time zone and for an approval. It
// takes everything the page itself sends: the browser's offset from UTC in whole minutes,
// with a minus sign and no plus, and an approval that is JSON in UTF-8.
func TestWhatThePagesOwnScriptSendsIsTaken(t *testing.T) {
	script := string(must(os.ReadFile("assets/app.js")))
	contains(t, script, "const tz = -new Date().getTimezoneOffset();",
		`call(OVERVIEW + "?range=" + encodeURIComponent(range) + "&tz=" + tz, { method: "GET" })`,
		"body: JSON.stringify({ fingerprint: shown.fingerprint }),")
	r := newPageRig(t, "")
	bearer := operatorToken(carol)
	// Every offset in use is a multiple of a quarter of an hour, from twelve hours behind
	// UTC to fourteen ahead: among them +5:30, +5:45, -3:30 and +12:45.
	for minutes := -720; minutes <= 840; minutes += 15 {
		for _, span := range []string{"24h", "7d", "30d"} {
			got, said := r.page("GET", fmt.Sprintf("/approve/api/overview?range=%s&tz=%d", span, minutes), bearer, "")
			if got.status != 200 || said["range"] != span {
				t.Fatalf("%s at %d minutes: %d %s", span, minutes, got.status, got.body)
			}
		}
	}
	// One minute past either end is refused in words, and is no failure of the server's.
	for _, minutes := range []int{-841, 841} {
		got, said := r.page("GET", fmt.Sprintf("/approve/api/overview?tz=%d", minutes), bearer, "")
		equal(t, got.status, 400)
		equal(t, said["error"], any("the time zone offset is out of range"))
	}
	change := r.preview(aNote)
	fingerprint := must(r.state.Pending(change)).Fingerprint
	sent := `{"fingerprint":"` + fingerprint + `"}` // as JSON.stringify writes it
	got := r.send("POST", changePath+change, sent, map[string]string{
		"Authorization": "Bearer " + bearer, "Content-Type": "application/json", "Origin": "http://127.0.0.1:8000"})
	equal(t, got.status, 200)
	contains(t, got.body, `"approved_by":["carol"]`)
}

// --- rules every recorded answer keeps -------------------------------------------------

// What the Python server's page answered is what this server is compared with, so a fault
// of that page's would be copied faithfully. These rules are checked on the recording
// itself. They come from what the page is for, not from either server's code: who may be
// answered, what an answer may carry, and what it takes to approve.
func TestTheRecordedAnswersKeepThePagesRules(t *testing.T) {
	vectors := recorded(t)
	policy := must(domain.ParsePolicy([]byte(vectors.Scopes)))
	// operatorOf is the operator a request is from, by the simplest reading of its header.
	operatorOf := func(authorization *string) (string, bool) {
		if authorization == nil {
			return "", false
		}
		parts := strings.Fields(*authorization)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
			return "", false
		}
		who, known := vectors.Tokens[parts[1]]
		if !known || who.Machine || who.Client != vectors.ClientID || !slices.Contains(who.Scopes, approve) {
			return "", false
		}
		user, found := policy.UserForSubject(who.Subject)
		return user, found && policy.Users[user].MayApprove
	}
	type change struct {
		ChangeID        string  `json:"change_id"`
		User            string  `json:"user"`
		WorkNote        *string `json:"work_note"`
		Fingerprint     string  `json:"fingerprint"`
		Risk            string  `json:"risk"`
		ApprovalsNeeded int     `json:"approvals_needed"`
	}
	fields := map[string]bool{}
	var shape func(value any, at string)
	shape = func(value any, at string) {
		switch value := value.(type) {
		case map[string]any:
			for name, inner := range value {
				shape(inner, at+"."+name)
			}
		case []any:
			for _, inner := range value {
				shape(inner, at+"[]")
			}
		default:
			fields[at] = true
		}
	}
	answers, tokens := 0, 0
	for _, c := range vectors.Cases {
		if !c.Page {
			continue
		}
		changes := map[string]change{}
		approvers := map[string][]string{}
		var private []string // what only an operator looking at one change may be sent
		for _, step := range c.Seed {
			switch read[string](t, step[0]) {
			case "pending":
				made := read[change](t, step[1])
				changes[made.ChangeID] = made
				private = append(private, made.Fingerprint)
				if made.WorkNote != nil && len(*made.WorkNote) >= 12 && !strings.ContainsFunc(*made.WorkNote, func(r rune) bool { return r < ' ' || r > '~' }) {
					private = append(private, *made.WorkNote)
				}
			case "approval":
				id := read[string](t, step[1])
				approvers[id] = append(approvers[id], read[string](t, step[2]))
			}
		}
		issued := map[string]bool{}
		for i, step := range c.Steps {
			answers++
			said := fmt.Sprintf("%s, step %d, %s %s", c.Name, i, step.Method, step.Path)
			answer := step.Answer
			body := ""
			if answer.Body != nil {
				body = *answer.Body
			}
			api := strings.HasPrefix(step.Path, "/approve/api/")
			operator, isOperator := operatorOf(step.Authorization)
			id, aboutChange := strings.CutPrefix(step.Path, changePath)
			looking := api && aboutChange && step.Method == "GET" && answer.Status == 200

			// No cookie, and no leave for another site.
			for name := range answer.Headers {
				if name == "set-cookie" || strings.HasPrefix(name, "access-control-") {
					t.Errorf("%s: answered with %s", said, name)
				}
			}
			// The API answers only operators, and nothing it says may be kept.
			if api && answer.Status == 200 && !isOperator {
				t.Errorf("%s: answered someone who is not an operator", said)
			}
			if api && answer.Headers["content-type"] == "application/json" && answer.Headers["cache-control"] != "no-store" {
				t.Errorf("%s: an answer that may be kept: %q", said, answer.Headers["cache-control"])
			}
			if answer.Status == 401 && api && !strings.HasPrefix(answer.Headers["www-authenticate"], "Bearer ") {
				t.Errorf("%s: asked to sign in without being told how", said)
			}
			// The page's files come with a policy that runs no script but the page's own.
			if !api && answer.Status == 200 && step.Method == "GET" && !strings.HasSuffix(step.Path, "/config.json") {
				policy := answer.Headers["content-security-policy"]
				for _, part := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "base-uri 'none'",
					"form-action 'none'", "frame-ancestors 'none'"} {
					if !slices.Contains(strings.Split(policy, "; "), part) {
						t.Errorf("%s: the policy lacks %s: %q", said, part, policy)
					}
				}
				if strings.Contains(policy, "unsafe") || strings.Contains(policy, "data:") ||
					answer.Headers["x-content-type-options"] != "nosniff" || answer.Headers["x-frame-options"] != "DENY" ||
					answer.Headers["referrer-policy"] != "no-referrer" {
					t.Errorf("%s: %v", said, answer.Headers)
				}
			}
			// A refusal is one sentence, and repeats nothing private.
			var sent map[string]any
			if strings.HasPrefix(body, "{") {
				if err := json.Unmarshal([]byte(body), &sent); err != nil {
					t.Fatalf("%s: %v", said, err)
				}
			}
			if api && answer.Status != 200 && sent != nil {
				if text, _ := sent["error"].(string); len(sent) != 1 || text == "" {
					t.Errorf("%s: a refusal of more than one sentence: %s", said, body)
				}
			}
			if !looking {
				for _, secret := range private {
					if strings.Contains(body, secret) {
						t.Errorf("%s: the answer holds %q", said, secret)
					}
				}
			}
			if answer.Status == 200 && sent != nil {
				kind := "change"
				switch {
				case !api:
					kind = "config"
				case !aboutChange:
					kind = "console"
				case step.Method == "POST":
					kind = "approval"
				}
				shape(sent, kind)
			}
			// An approval is an operator's, of a change that is there, and is counted once.
			if !api || !aboutChange || step.Method != "POST" || answer.Status != 200 {
				if strings.Contains(body, `"token":"`) {
					t.Errorf("%s: a token where none is given", said)
				}
				continue
			}
			made, stored := changes[id]
			if !stored || slices.Contains(approvers[id], operator) {
				t.Errorf("%s: approved a change that is not there, or twice by %s", said, operator)
			}
			if made.Risk == "high" && operator == made.User {
				t.Errorf("%s: %s approved a high-risk change they asked for", said, operator)
			}
			approvers[id] = append(approvers[id], operator)
			if token, _ := sent["token"].(string); token != "" {
				tokens++
				if issued[id] || len(approvers[id]) < made.ApprovalsNeeded || (made.Risk == "high" && made.ApprovalsNeeded < 2) {
					t.Errorf("%s: a token after %d of %d approvals, or a second one", said, len(approvers[id]), made.ApprovalsNeeded)
				}
				issued[id] = true
			} else if len(approvers[id]) >= made.ApprovalsNeeded {
				t.Errorf("%s: the last approval needed gave no token", said)
			}
		}
		// Nobody is recorded as an approver who was not seeded as one or answered as one.
		for id, recorded := range c.Approvals {
			got, want := slices.Clone(recorded), slices.Clone(approvers[id])
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("%s: %s was approved by %q, and the answers say %q", c.Name, id, got, want)
			}
		}
	}
	if answers < 300 || tokens < 5 {
		t.Fatalf("%d answers and %d tokens were checked", answers, tokens)
	}
	// Every field any answer carries is listed here. One more is a decision, made here.
	allowed := strings.Fields(`
		config.client_id config.issuer config.resource config.scope
		change.change_id change.ticket change.requested_by change.risk change.approvals_needed change.approved_by[]
		change.status change.by_push change.expires_in_seconds change.screen change.fingerprint change.you
		approval.approved_by[] approval.approvals_needed approval.token approval.token_minutes
		console.generated_at console.range console.bucket_seconds console.buckets[] console.you
		console.server.mode console.server.auto_approval
		console.queue[].change_id console.queue[].ticket console.queue[].requested_by console.queue[].risk
		console.queue[].approvals_needed console.queue[].approved_by[] console.queue[].status
		console.queue[].waiting_seconds console.queue[].expires_in_seconds
		console.calls.completed[] console.calls.denied[] console.calls.refused[] console.calls.error[]
		console.approvals.approved[] console.approvals.recorded[] console.approvals.refused[]
		console.limits.window_seconds console.limits.window_resets_in_seconds console.limits.per_user
		console.limits.all_users console.limits.all_users_calls console.limits.users[].user console.limits.users[].calls
		console.limits.holds[].account console.limits.holds[].seconds_left
		console.reviews.window_days console.reviews.min_reading_seconds console.reviews.skim_words_per_second
		console.reviews.rule.approve_share console.reviews.rule.min_timed console.reviews.rule.quick_share
		console.reviews.operators[].operator console.reviews.operators[].shown console.reviews.operators[].approved
		console.reviews.operators[].untimed console.reviews.operators[].quick console.reviews.operators[].flagged
		console.reviews.operators[].median_seconds console.reviews.operators[].median_reading
		console.reviews.operators[].decisions[][]`)
	var sent []string
	for field := range fields {
		sent = append(sent, field)
	}
	slices.Sort(sent)
	slices.Sort(allowed)
	if !slices.Equal(sent, allowed) {
		t.Errorf("the answers carry\n%q\nand what is allowed is\n%q", sent, allowed)
	}
}
